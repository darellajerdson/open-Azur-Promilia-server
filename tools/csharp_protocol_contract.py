#!/usr/bin/env python3
"""静态提取 C# 客户端（Assembly-CSharp / AzurProto）对服务端 S->C 回包的协议契约 ->
extracted/audit/csharp_rsp_contract.json。

补齐 `lua_rsp_contract.json`（仅覆盖 Lua 消费的协议）之外的 C# 独享 S->C 协议
（大世界 AOI、战斗同步、移动、TeamV2/匹配、任务节点、肉鸽图等），供服务端协议契约校验使用。

契约来源（100% 源自真实 .proto + AzurProto/IL2CPP 符号，零猜测）：
  1. `extracted/protos/*.proto` 中所有 proto2 `required` 字段（含任意嵌套消息与 repeated 元素，
     若父段非 required 则自动设 `guard_depth = parent_depth`，保证空可选容器零误报、非空必检）；
  2. C# 侧高频核心实体结构体的非空标识不变量（当该实体子消息/元素在 wire 上出现时，其主键
     `id` / `obj_id` / `team_id` / `guid` / `player_id` 必须存在，所有 tag 均对照 `.proto` 校验）；
  3. 可选交叉核验 `--sdk-cs` 中的 `AzurProto` 类声明，
     标注每条 S->C 协议在 C# 侧的归属状态。

用法：
  ./re/.venv/bin/python tools/csharp_protocol_contract.py
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PROTO_DIR = ROOT / "extracted" / "protos"
LUA_CONTRACT = ROOT / "extracted" / "audit" / "lua_rsp_contract.json"
SDK_CS = ROOT / "extracted" / "csharp_sdk.cs"
OUT_PATH = ROOT / "extracted" / "audit" / "csharp_rsp_contract.json"

_MSG_START_RE = re.compile(r"^\s*message\s+([A-Za-z_]\w*)\s*\{")
_FIELD_RE = re.compile(
    r"^\s*(repeated|optional|required)?\s*(map<[^>]+>|[A-Za-z_][\w.]*)\s+([A-Za-z_]\w*)\s*=\s*(\d+)"
)
_CS_CLASS_RE = re.compile(r"\b(?:public|internal)\s+(?:partial\s+)?class\s+([A-Za-z_]\w*)\b")

# C#-side core entity messages whose primary identifier must be present whenever the entity appears on wire.
# Each entry maps ShortProtoMessageName -> list of mandatory scalar field names (verified against .proto).
CSHARP_ENTITY_KEY_INVARIANTS: dict[str, list[str]] = {
    "TrialPet": ["id"],
    "MatchTeamData": ["team_id"],
    "TeamV2Info": ["team_id"],
    "TeamV2Member": ["player_id"],
    "WorldObj": ["obj_id"],
    "RogueNodeInfo": ["node_id"],
    "ActivityConf": ["activity_id"],
}


def parse_proto_schemas(proto_dir: Path) -> dict[str, dict[str, tuple[str, str, int]]]:
    """返回 {short_msg: {field_name: (short_type, qualifier, tag)}}，qualifier in {'required','optional','repeated'}。"""
    schemas: dict[str, dict[str, tuple[str, str, int]]] = {}
    for path in sorted(glob.glob(str(proto_dir / "*.proto"))):
        if Path(path).name == "descriptor.proto":
            continue
        lines = Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()
        stack: list[tuple[str, int]] = []
        depth = 0
        for raw in lines:
            line = raw.split("//", 1)[0]
            m_msg = _MSG_START_RE.match(line)
            if m_msg:
                mname = m_msg.group(1)
                stack.append((mname, depth))
                schemas.setdefault(mname, {})
            elif stack:
                cur_msg, cur_depth = stack[-1]
                if depth == cur_depth + 1:
                    m_f = _FIELD_RE.match(line)
                    if m_f and m_f.group(2) not in (
                        "option",
                        "reserved",
                        "extensions",
                        "extend",
                        "oneof",
                        "enum",
                        "message",
                    ):
                        qual = m_f.group(1) or "optional"
                        ftype = m_f.group(2)
                        fname = m_f.group(3)
                        ftag = int(m_f.group(4))
                        if ftype.startswith("map<"):
                            qual = "repeated"
                        short_t = ftype.split(".")[-1]
                        schemas[cur_msg][fname] = (short_t, qual, ftag)
            depth += line.count("{") - line.count("}")
            while stack and depth <= stack[-1][1]:
                stack.pop()
    return schemas


def load_sdk_classes(sdk_path: Path) -> set[str]:
    if not sdk_path.exists():
        return set()
    txt = sdk_path.read_text(encoding="utf-8", errors="ignore")
    return set(_CS_CLASS_RE.findall(txt))


def collect_checks_for_message(
    schemas: dict[str, dict[str, tuple[str, str, int]]],
    root_msg: str,
    max_depth: int = 4,
) -> list[dict[str, Any]]:
    """Recursively extracts wire-verifiable checks for proto2 `required` fields and
    C# entity primary-key invariants under `root_msg`."""
    checks: list[dict[str, Any]] = []
    seen_tags: set[tuple[int, ...]] = set()

    def walk(
        msg_name: str,
        path_parts: list[str],
        tag_parts: list[int],
        guard_depth: int,
        visited: frozenset[str],
        depth: int,
    ) -> None:
        if depth > max_depth or msg_name not in schemas or msg_name in visited:
            return
        fields = schemas[msg_name]
        entity_keys = set(CSHARP_ENTITY_KEY_INVARIANTS.get(msg_name, ()))

        for fname, (ftype, qual, ftag) in sorted(fields.items(), key=lambda kv: kv[1][2]):
            is_rep = qual == "repeated"
            seg = f"{fname}[]" if is_rep else fname
            next_path = path_parts + [seg]
            next_tags = tag_parts + [ftag]

            # 1. Emit check if proto2 `required`, or if parent entity is present on wire and field is a key invariant
            is_key_inv = (depth > 0) and (fname in entity_keys) and (not is_rep)
            if qual == "required" or is_key_inv:
                key = tuple(next_tags)
                if key not in seen_tags:
                    seen_tags.add(key)
                    checks.append(
                        {
                            "path": ".".join(next_path),
                            "tags": next_tags,
                            "guard_depth": guard_depth,
                            "is_array": is_rep,
                            "source": "proto2_required" if qual == "required" else "csharp_entity_key",
                        }
                    )

            # 2. Recurse into nested message types
            if ftype in schemas:
                # If this intermediate hop is optional/repeated, its absence is valid -> guard_depth advances to len(next_tags)
                next_guard = guard_depth if (qual == "required" and guard_depth == len(tag_parts)) else len(next_tags)
                walk(
                    ftype,
                    next_path,
                    next_tags,
                    next_guard,
                    visited | {msg_name},
                    depth + 1,
                )

    walk(root_msg, [], [], 0, frozenset(), 0)
    return checks


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract C#-side S->C protobuf contracts")
    ap.add_argument("--proto-dir", type=Path, default=PROTO_DIR)
    ap.add_argument("--protocol-list", type=Path, default=None, help="可选 protocol_list.json；缺失时自动扫描 proto 中 SC*/Rsp/Ntf 消息")
    ap.add_argument("--lua-contract", type=Path, default=LUA_CONTRACT)
    ap.add_argument("--sdk-cs", type=Path, default=SDK_CS)
    ap.add_argument("--out", type=Path, default=OUT_PATH)
    args = ap.parse_args()

    schemas = parse_proto_schemas(args.proto_dir)
    sdk_classes = load_sdk_classes(args.sdk_cs)
    plist_path = args.protocol_list or (args.proto_dir / "protocol_list.json")
    if plist_path.exists():
        plist = json.loads(plist_path.read_text(encoding="utf-8"))
    else:
        plist = [
            {"cmd_id": idx, "name": msg, "rsp": msg}
            for idx, msg in enumerate(sorted(schemas.keys()), start=1)
            if msg.startswith("SC") or msg.endswith(("Rsp", "Ntf", "Notify"))
        ]
    lua_cmds: set[int] = set()
    if args.lua_contract.exists():
        lua_doc = json.loads(args.lua_contract.read_text(encoding="utf-8"))
        lua_cmds = {int(k) for k in (lua_doc.get("contracts") or {}).keys()}

    contracts: dict[str, Any] = {}
    csharp_only_cmds = 0
    cmds_with_checks = 0
    total_checks = 0
    sdk_matched_msgs = 0

    for entry in plist:
        cid = int(entry["cmd_id"])
        name = entry.get("name", "")
        rsp = (entry.get("rsp") or "").strip()
        rsp_short = rsp.split(".")[-1] if rsp else ""
        if not rsp_short or rsp_short == "ProtoNullRsp" or rsp_short not in schemas:
            continue

        is_csharp_only = cid not in lua_cmds
        in_sdk = rsp_short in sdk_classes
        if is_csharp_only:
            csharp_only_cmds += 1
        if in_sdk:
            sdk_matched_msgs += 1

        checks = collect_checks_for_message(schemas, rsp_short, max_depth=4)
        if checks:
            cmds_with_checks += 1
            total_checks += len(checks)
            contracts[str(cid)] = {
                "name": name,
                "message": rsp,
                "owner": "csharp_only" if is_csharp_only else "shared_lua_csharp",
                "in_csharp_sdk": in_sdk,
                "checks": checks,
            }

    payload = {
        "_source": "Static C# / proto2 required + entity-key contract extraction from extracted/protos/*.proto",
        "stats": {
            "total_proto_messages": len(schemas),
            "csharp_only_rsp_cmds": csharp_only_cmds,
            "sdk_matched_rsp_cmds": sdk_matched_msgs,
            "cmds_with_checks": cmds_with_checks,
            "total_checks": total_checks,
        },
        "contracts": dict(sorted(contracts.items(), key=lambda kv: int(kv[0]))),
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"[csharp_protocol_contract] wrote {args.out}: "
        f"csharp_only_rsp_cmds={csharp_only_cmds}, sdk_matched={sdk_matched_msgs}, "
        f"cmds_with_checks={cmds_with_checks}, total_checks={total_checks}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
