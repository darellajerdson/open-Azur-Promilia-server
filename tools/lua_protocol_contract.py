#!/usr/bin/env python3
"""静态提取 Lua 客户端对服务端回包字段的读取契约 -> extracted/audit/lua_rsp_contract.json。

扫描范围：
  1. `L_Net:addListener(MsgGenCode.X, handler)`（含 `serverListener.lua` 及跨文件 `playerParser` / `L_*Store:rsp_*` 调用链）
  2. `L_Net:sendMessage(MsgGenCode.X, req, function(rspData, errorCode) ... end)` 回调闭包

输出分类：
  - `required_paths`: 未经 `if x` / `table.isEmpty(x)` / `x or ...` 守卫的直接访问路径（缺字段/nil 高风险崩溃）
  - `optional_paths`: 有显式 nil/空表守卫的访问路径
  - `arrays`        : 作为数组/表迭代或取长度的路径（`ipairs` / `pairs` / `#x` / `[1]`）
  所有路径均与 `extracted/protos/*.proto` 真实消息结构逐段校验，过滤非协议字段。

用法：
  ./re/.venv/bin/python tools/lua_protocol_contract.py [--lua-dir extracted/lua_src/src] [--proto-dir extracted/protos]
"""
import argparse
import collections
import glob
import json
import os
import re
import time


# ============================================================================
# 1. Protobuf schema parser (`extracted/protos/*.proto` + optional `protocol_list.json`)
# ============================================================================

_MSG_START_RE = re.compile(r"^\s*message\s+([A-Za-z_]\w*)\s*\{")
_FIELD_RE = re.compile(
    r"^\s*(repeated|optional|required)?\s*(map<[^>]+>|[A-Za-z_][\w.]*)\s+([A-Za-z_]\w*)\s*=\s*(\d+)"
)


def parse_proto_schemas(proto_dir: str) -> dict:
    """解析 extracted/protos/*.proto，返回 {short_msg_name: {field: (type_short, is_repeated, tag_num)}}。"""
    schemas = {}
    for path in sorted(glob.glob(os.path.join(proto_dir, "*.proto"))):
        lines = open(path, encoding="utf-8", errors="ignore").read().splitlines()
        stack = []  # [(msg_name, brace_depth)]
        depth = 0
        for raw in lines:
            line = raw.split("//", 1)[0]
            m_msg = _MSG_START_RE.match(line)
            if m_msg:
                mname = m_msg.group(1)
                stack.append((mname, depth))
                schemas.setdefault(mname, {})
            elif stack:
                # 仅记录当前最内层 message 的字段
                cur_msg, cur_depth = stack[-1]
                if depth == cur_depth + 1:
                    m_f = _FIELD_RE.match(line)
                    if m_f and m_f.group(2) not in ("option", "reserved", "extensions", "extend", "oneof", "enum", "message"):
                        qual, ftype, fname, ftag = m_f.group(1), m_f.group(2), m_f.group(3), int(m_f.group(4))
                        is_rep = (qual == "repeated") or ftype.startswith("map<")
                        short_t = ftype.split(".")[-1]
                        schemas[cur_msg][fname] = (short_t, is_rep, ftag)
            depth += line.count("{") - line.count("}")
            while stack and depth <= stack[-1][1]:
                stack.pop()
    return schemas


def load_protocol_map(proto_dir: str, lua_dir: str) -> tuple:
    """返回 (name_to_cmd_id, cmd_id_to_info)。"""
    plist_path = os.path.join(proto_dir, "protocol_list.json")
    name_to_cmd = {}
    cmd_info = {}
    if os.path.exists(plist_path):
        for r in json.load(open(plist_path, encoding="utf-8")):
            cid = int(r["cmd_id"])
            name = r["name"]
            rsp = (r.get("rsp") or "").strip()
            name_to_cmd[name] = cid
            cmd_info[cid] = {"name": name, "rsp": rsp, "rsp_short": rsp.split(".")[-1] if rsp else ""}

    # 补充 MsgGenCode.lua 中可能存在的别名
    mgc = os.path.join(lua_dir, "proto", "MsgGenCode.lua")
    if os.path.exists(mgc):
        txt = open(mgc, encoding="utf-8", errors="ignore").read()
        for m in re.finditer(r"\bM\.([A-Za-z_]\w*)\s*=\s*(\d+)", txt):
            nm, cid = m.group(1), int(m.group(2))
            name_to_cmd.setdefault(nm, cid)
        for m in re.finditer(r'\bM\.rsp\[(\d+)\]\s*=\s*"([^"]*)"', txt):
            cid, rsp = int(m.group(1)), m.group(2)
            if cid not in cmd_info:
                cmd_info[cid] = {"name": "", "rsp": rsp, "rsp_short": rsp.split(".")[-1] if rsp else ""}
            elif not cmd_info[cid]["rsp"] and rsp:
                cmd_info[cid]["rsp"] = rsp
                cmd_info[cid]["rsp_short"] = rsp.split(".")[-1]
    return name_to_cmd, cmd_info


def validate_proto_path(schemas: dict, root_msg: str, path: str) -> tuple:
    """逐段校验点分路径（如 'data.basic_info' 或 'items[].item_id'）是否属于 root_msg。
    返回 (is_valid, is_repeated_leaf, tag_numbers_list)。
    """
    if not root_msg or root_msg not in schemas or not path:
        return (False, False, [])
    cur_msg = root_msg
    is_rep = False
    tags = []
    parts = [p for p in path.split(".") if p]
    for idx, seg in enumerate(parts):
        elem_access = seg.endswith("[]")
        fname = seg[:-2] if elem_access else seg
        fields = schemas.get(cur_msg)
        if not fields or fname not in fields:
            return (False, False, [])
        ftype, rep, ftag = fields[fname]
        tags.append(ftag)
        is_rep = rep and not elem_access
        if idx + 1 < len(parts):
            if ftype not in schemas:
                return (False, False, [])
            cur_msg = ftype
    return (True, is_rep, tags)


# ============================================================================
# 2. Lua file / function indexer
# ============================================================================

_FUNC_DEF_RE = re.compile(
    r"^\s*(?:local\s+)?function\s+([A-Za-z_]\w*(?:[.:][A-Za-z_]\w*)?)\s*\(([^)]*)\)"
)
_REQ_RE = re.compile(r'local\s+([A-Za-z_]\w*)\s*=\s*require\(\s*"([^"]+)"\s*\)')
_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|--[^\n]*|\b(?:function|if|for|while|repeat|do|end|until|then|else|elseif)\b')


def extract_block_end(lines: list, start_idx: int) -> int:
    """给定以 function/if/for/while 开头的行下标，返回匹配 end 的行下标（含）。"""
    depth = 0
    for i in range(start_idx, len(lines)):
        line = lines[i]
        for m in _TOKEN_RE.finditer(line):
            tok = m.group(0)
            if tok.startswith(("--", '"', "'")):
                continue
            if tok in ("function", "if", "for", "while", "repeat"):
                depth += 1
            elif tok in ("end", "until"):
                depth -= 1
                if depth <= 0:
                    return i
    return min(start_idx + 120, len(lines) - 1)


def index_lua_codebase(lua_dir: str) -> dict:
    """扫描所有 .lua 文件，索引模块函数、全局 L_*Store 方法及 require 映射。"""
    files = {}          # rel_path -> list[str]
    file_funcs = {}     # rel_path -> {func_name: (params_list, start_line, body_lines)}
    file_requires = {}  # rel_path -> {local_alias: target_rel_path}
    store_methods = collections.defaultdict(list)  # (store_key_lower, method_name) -> [(rel_path, params, start_line, body_lines)]
    global_methods = collections.defaultdict(list) # method_name -> [(rel_path, params, start_line, body_lines)]

    for root, _, fnames in os.walk(lua_dir):
        for fn in sorted(fnames):
            if not fn.endswith(".lua"):
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, lua_dir).replace("\\", "/")
            lines = open(full, encoding="utf-8", errors="ignore").read().splitlines()
            files[rel] = lines
            reqs = {}
            funcs = {}
            # 从路径推断所属 Store 目录（如 ui/store/shop/shopAction.lua -> shop）
            store_dir = None
            m_st = re.match(r"ui/store/([^/]+)/", rel)
            if m_st:
                store_dir = m_st.group(1).lower()

            for i, line in enumerate(lines):
                mr = _REQ_RE.match(line.strip())
                if mr:
                    reqs[mr.group(1)] = mr.group(2).replace(".", "/") + ".lua"
                mf = _FUNC_DEF_RE.match(line)
                if mf:
                    full_fn = mf.group(1)
                    params = [p.strip() for p in mf.group(2).split(",") if p.strip()]
                    end_i = extract_block_end(lines, i)
                    body = lines[i + 1 : end_i]
                    short_fn = full_fn.split(".")[-1].split(":")[-1]
                    # 去掉 self 以便统一位置参数索引
                    eff_params = params[1:] if (params and params[0] == "self") or ":" in full_fn else params
                    entry = (rel, eff_params, i + 1, body)
                    funcs[full_fn] = entry
                    funcs[short_fn] = entry
                    if store_dir:
                        store_methods[(store_dir, short_fn)].append(entry)
                    if short_fn.startswith(("rsp_", "socket_", "scoket_", "onSync", "sync")):
                        global_methods[short_fn].append(entry)
            file_requires[rel] = reqs
            file_funcs[rel] = funcs

    return {
        "files": files,
        "file_funcs": file_funcs,
        "file_requires": file_requires,
        "store_methods": store_methods,
        "global_methods": global_methods,
    }


# ============================================================================
# 3. Path & guard analyzer (intra- and inter-procedural)
# ============================================================================

_LOCAL_ALIAS_RE = re.compile(r"^\s*local\s+([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)\s*$")
_FOR_PAIR_RE = re.compile(
    r"^\s*for\s+([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s+in\s+(ipairs|pairs)\(\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\)"
)
_IF_GUARD_RE = re.compile(r"^\s*(?:if|elseif)\s+(.+?)\s+then\b")
_FIELD_CHAIN_RE = re.compile(r"\b([A-Za-z_]\w*)((?:\.[A-Za-z_]\w*)+)")
_HASH_LEN_RE = re.compile(r"#([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)")
_INDEX_NUM_RE = re.compile(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\[\s*(\d+|i|k|idx|index)\s*\]")
_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*([.:])\s*([A-Za-z_]\w*)\s*\(([^()]*)\)")


def _strip_comment_and_strings(line: str) -> str:
    line = line.split("--", 1)[0]
    line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
    line = re.sub(r"'(?:\\.|[^'\\])*'", "''", line)
    return line


def _resolve_chain(var: str, suffix: str, aliases: dict) -> str:
    if var not in aliases:
        return ""
    base = aliases[var]
    sub = suffix.lstrip(".")
    if not base:
        return sub
    return f"{base}.{sub}" if sub else base


def _extract_guarded_paths(cond: str, aliases: dict) -> set:
    """从 if 条件中提取被判空保护的路径集合。"""
    guarded = set()
    # table.isEmpty(x.y) / not table.isEmpty(x.y)
    for m in re.finditer(r"table\.isEmpty\(\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\)", cond):
        expr = m.group(1)
        parts = expr.split(".", 1)
        if parts[0] in aliases:
            p = _resolve_chain(parts[0], parts[1] if len(parts) > 1 else "", aliases)
            if p:
                guarded.add(p)
    # 裸变量或链式属性存在性判断：`if x.y then` / `if x.y ~= nil`
    for m in re.finditer(r"\b([A-Za-z_]\w*)((?:\.[A-Za-z_]\w*)*)", cond):
        v, suf = m.group(1), m.group(2)
        if v in aliases:
            p = _resolve_chain(v, suf, aliases)
            if p:
                guarded.add(p)
    return guarded


def analyze_body(
    idx_data: dict,
    rel_path: str,
    body_lines: list,
    init_aliases: dict,
    out_req: set,
    out_opt: set,
    out_arr: set,
    visited: set,
    depth: int = 0,
) -> None:
    if depth > 4:
        return
    aliases = dict(init_aliases)  # var_name -> proto_path ("" for root rsp)
    guard_stack = []              # list of (block_depth, set_of_guarded_paths)
    early_return_guards = set()   # `if not x or table.isEmpty(x) then return end`
    block_depth = 0

    def is_guarded(path: str) -> bool:
        if path in early_return_guards:
            return True
        # 检查任意前缀是否处于守卫作用域（例如 `if data.info then ... data.info.id` 保护 `data.info` 本身）
        all_g = set(early_return_guards)
        for _, gs in guard_stack:
            all_g.update(gs)
        if path in all_g:
            return True
        # 仅当完整路径自身被守卫时才算 optional；若只守卫了父级 `data`，`data.x` 仍需判是否守卫了 `data.x`
        return False

    for li, raw in enumerate(body_lines):
        line = _strip_comment_and_strings(raw).strip()
        if not line:
            continue

        # 识别 `if not x then return end` 或 `if table.isEmpty(x) then return end` 提前返回守卫
        m_if = _IF_GUARD_RE.match(line)
        if m_if:
            cond = m_if.group(1)
            gs = _extract_guarded_paths(cond, aliases)
            # 简单提前返回判定：下一行是 return
            next_line = _strip_comment_and_strings(body_lines[li + 1]).strip() if li + 1 < len(body_lines) else ""
            if next_line.startswith("return") and ("not " in cond or "isEmpty" in cond or "== nil" in cond):
                early_return_guards.update(gs)
                # 条件本身读取了 gs，记为 optional
                for p in gs:
                    out_opt.add(p)
                    if "isEmpty" in cond:
                        out_arr.add(p)
            else:
                guard_stack.append((block_depth, gs))
                for p in gs:
                    out_opt.add(p)
                    if "isEmpty" in cond:
                        out_arr.add(p)

        # local alias: `local info = data.shop_info`（仅绑定别名，不直接判为必填；后续若无守卫解引用才计入 required）
        m_al = _LOCAL_ALIAS_RE.match(line)
        if m_al:
            lhs, rhs = m_al.group(1), m_al.group(2)
            root_v, suf = rhs.split(".", 1)
            if root_v in aliases:
                p = _resolve_chain(root_v, suf, aliases)
                if p:
                    aliases[lhs] = p
                    out_opt.add(p)
            continue

        # for _, v in ipairs(data.items) do
        m_for = _FOR_PAIR_RE.match(line)
        if m_for:
            _, val_var, iter_fn, target_expr = m_for.groups()
            parts = target_expr.split(".", 1)
            if parts[0] in aliases:
                arr_p = _resolve_chain(parts[0], parts[1] if len(parts) > 1 else "", aliases)
                if arr_p:
                    out_arr.add(arr_p)
                    (out_opt if is_guarded(arr_p) else out_req).add(arr_p)
                    aliases[val_var] = arr_p + "[]"
                else:
                    # 直接遍历根包
                    aliases[val_var] = ""

        # `#data.list`
        for m_h in _HASH_LEN_RE.finditer(line):
            parts = m_h.group(1).split(".", 1)
            if parts[0] in aliases:
                p = _resolve_chain(parts[0], parts[1] if len(parts) > 1 else "", aliases)
                if p:
                    out_arr.add(p)
                    (out_opt if is_guarded(p) else out_req).add(p)

        # `data.list[1]`
        for m_ix in _INDEX_NUM_RE.finditer(line):
            parts = m_ix.group(1).split(".", 1)
            if parts[0] in aliases:
                p = _resolve_chain(parts[0], parts[1] if len(parts) > 1 else "", aliases)
                if p:
                    out_arr.add(p)
                    (out_opt if is_guarded(p) else out_req).add(p)

        # 普通链式字段访问 `var.a.b`（排除单纯出现在 if 条件头部已处理为 optional 的路径）
        if not m_if:
            for m_fc in _FIELD_CHAIN_RE.finditer(line):
                v, suf = m_fc.group(1), m_fc.group(2)
                if v in aliases:
                    # 检查 `x.y or default` 视为 optional
                    tail_after = line[m_fc.end() : m_fc.end() + 12].lstrip()
                    p = _resolve_chain(v, suf, aliases)
                    if p:
                        if is_guarded(p) or tail_after.startswith(("or ", "== nil", "~= nil")):
                            out_opt.add(p)
                        else:
                            out_req.add(p)

        # 跨函数追踪：`self:fn(...)` / `this.fn(...)` / `L_XxxStore:fn(...)` / `parser.fn(...)`
        for m_c in _CALL_RE.finditer(line):
            recv, sep, meth, arg_str = m_c.groups()
            args = [a.strip() for a in arg_str.split(",") if a.strip()]
            tainted_args = {}
            for ai, aexpr in enumerate(args):
                parts = aexpr.split(".", 1)
                if parts[0] in aliases and re.match(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$", aexpr):
                    tainted_args[ai] = _resolve_chain(parts[0], parts[1] if len(parts) > 1 else "", aliases)
            if not tainted_args:
                continue
            target_entry = resolve_callee(idx_data, rel_path, recv, meth)
            if not target_entry:
                continue
            t_rel, t_params, t_line, t_body = target_entry
            callee_aliases = {}
            for ai, tpath in tainted_args.items():
                if ai < len(t_params):
                    callee_aliases[t_params[ai]] = tpath
            if not callee_aliases:
                continue
            vkey = (t_rel, t_line, tuple(sorted(callee_aliases.items())))
            if vkey in visited:
                continue
            visited.add(vkey)
            analyze_body(idx_data, t_rel, t_body, callee_aliases, out_req, out_opt, out_arr, visited, depth + 1)

        # 维护块深度以弹出过期守卫
        for m_tok in _TOKEN_RE.finditer(line):
            tok = m_tok.group(0)
            if tok in ("function", "if", "for", "while", "repeat"):
                block_depth += 1
            elif tok in ("end", "until"):
                block_depth = max(0, block_depth - 1)
                while guard_stack and guard_stack[-1][0] >= block_depth:
                    guard_stack.pop()


def resolve_callee(idx_data: dict, caller_rel: str, recv: str, meth: str):
    """解析 `self:meth` / `this.meth` / `L_ShopStore:meth` / `playerParser.meth` 到目标函数条目。"""
    if recv in ("self", "this"):
        fn = idx_data["file_funcs"].get(caller_rel, {}).get(meth)
        if fn:
            return fn
        # 同目录 Store 拆分（shopStore.lua <-> shopAction.lua）
        m_st = re.match(r"ui/store/([^/]+)/", caller_rel)
        if m_st:
            cands = idx_data["store_methods"].get((m_st.group(1).lower(), meth))
            if cands:
                return cands[0]
        return None
    # L_XxxStore -> ui/store/xxx/
    m_ls = re.match(r"^L_([A-Za-z0-9_]+)Store$", recv)
    if m_ls:
        skey = m_ls.group(1).lower()
        cands = idx_data["store_methods"].get((skey, meth))
        if cands:
            return cands[0]
    # local alias = require(...)
    req_rel = idx_data["file_requires"].get(caller_rel, {}).get(recv)
    if req_rel:
        fn = idx_data["file_funcs"].get(req_rel, {}).get(meth)
        if fn:
            return fn
    # 全局唯一 rsp_*/socket_* 方法兜底
    cands = idx_data["global_methods"].get(meth)
    if cands and len(cands) == 1:
        return cands[0]
    return None


# ============================================================================
# 4. Entry-point discovery: addListener & sendMessage
# ============================================================================

_ADD_LISTENER_RE = re.compile(
    r"L_Net:addListener\(\s*MsgGenCode\.([A-Za-z_]\w*)\s*,\s*([^)]+)\)"
)
_SEND_MSG_RE = re.compile(r"L_Net:sendMessage\(\s*MsgGenCode\.([A-Za-z_]\w*)\b")
_INLINE_FN_RE = re.compile(r"function\s*\(([^)]*)\)")


def extract_contracts(lua_dir: str, proto_dir: str) -> dict:
    schemas = parse_proto_schemas(proto_dir)
    name_to_cmd, cmd_info = load_protocol_map(proto_dir, lua_dir)
    idx_data = index_lua_codebase(lua_dir)

    per_cmd = collections.defaultdict(lambda: {
        "req": set(),
        "opt": set(),
        "arr": set(),
        "sources": set(),
        "entry_kinds": set(),
    })

    for rel, lines in idx_data["files"].items():
        for i, raw in enumerate(lines):
            # 1) L_Net:addListener(MsgGenCode.X, handler)
            for m in _ADD_LISTENER_RE.finditer(raw):
                pname, h_expr = m.group(1), m.group(2).strip()
                cid = name_to_cmd.get(pname)
                if cid is None:
                    continue
                bucket = per_cmd[cid]
                bucket["sources"].add(f"{rel}:{i + 1}")
                bucket["entry_kinds"].add("addListener")
                if h_expr.startswith("function"):
                    mf = _INLINE_FN_RE.search(h_expr)
                    params = [p.strip() for p in mf.group(1).split(",") if p.strip()] if mf else []
                    if params:
                        end_i = extract_block_end(lines, i)
                        analyze_body(idx_data, rel, lines[i + 1 : end_i], {params[0]: ""}, bucket["req"], bucket["opt"], bucket["arr"], set())
                else:
                    # `this.socket_6072` / `playerParser.socket_5001`
                    parts = re.split(r"[.:]", h_expr.split(",")[0].strip())
                    if len(parts) == 2:
                        entry = resolve_callee(idx_data, rel, parts[0], parts[1])
                        if entry and entry[1]:
                            t_rel, t_params, t_line, t_body = entry
                            analyze_body(idx_data, t_rel, t_body, {t_params[0]: ""}, bucket["req"], bucket["opt"], bucket["arr"], {(t_rel, t_line)})

            # 2) L_Net:sendMessage(MsgGenCode.X, req, function(rspData, errorCode) ... end)
            m_sm = _SEND_MSG_RE.search(raw)
            if m_sm:
                pname = m_sm.group(1)
                cid = name_to_cmd.get(pname)
                if cid is None:
                    continue
                # 同一行或随后 4 行内查找回调闭包 `function(rspData, ...)`
                window_idx = None
                mf = None
                for j in range(i, min(i + 5, len(lines))):
                    # 从 sendMessage 之后开始找 function(
                    seg = lines[j][m_sm.end():] if j == i else lines[j]
                    cand = _INLINE_FN_RE.search(seg)
                    if cand:
                        window_idx = j
                        mf = cand
                        break
                bucket = per_cmd[cid]
                bucket["sources"].add(f"{rel}:{i + 1}")
                bucket["entry_kinds"].add("sendMessage")
                if mf is not None and window_idx is not None:
                    params = [p.strip() for p in mf.group(1).split(",") if p.strip()]
                    if params:
                        end_i = extract_block_end(lines, window_idx)
                        if end_i == window_idx:
                            # 单行闭包 `function(rspData) ... end`
                            inline_body = lines[window_idx][mf.end():]
                            inline_body = re.sub(r"\bend\b\s*\)?\s*$", "", inline_body)
                            body = [s.strip() for s in inline_body.split(";") if s.strip()]
                        else:
                            body = lines[window_idx + 1 : end_i]
                        analyze_body(idx_data, rel, body, {params[0]: ""}, bucket["req"], bucket["opt"], bucket["arr"], set())

    # 校验并整理每个协议的契约
    contracts = {}
    stats = {"total_cmds_seen": len(per_cmd), "cmds_with_fields": 0, "total_required": 0, "total_optional": 0, "total_arrays": 0}
    for cid in sorted(per_cmd):
        info = cmd_info.get(cid, {"name": "", "rsp": "", "rsp_short": ""})
        rsp_short = info["rsp_short"]
        b = per_cmd[cid]

        req_valid, opt_valid, arr_valid = set(), set(), set()
        path_meta = {}
        for p in b["req"]:
            ok, is_rep, tags = validate_proto_path(schemas, rsp_short, p)
            if ok:
                req_valid.add(p)
                path_meta[p] = (tags, is_rep)
                if is_rep:
                    arr_valid.add(p)
        for p in b["opt"]:
            ok, is_rep, tags = validate_proto_path(schemas, rsp_short, p)
            if ok:
                opt_valid.add(p)
                path_meta.setdefault(p, (tags, is_rep))
                if is_rep:
                    arr_valid.add(p)
        for p in b["arr"]:
            ok, is_rep, tags = validate_proto_path(schemas, rsp_short, p)
            if ok and is_rep:
                arr_valid.add(p)
                path_meta.setdefault(p, (tags, is_rep))

        # 若某路径在任何入口被无守卫读取，保留在 required；否则在 optional
        opt_only = sorted(opt_valid - req_valid)
        req_sorted = sorted(req_valid)
        arr_sorted = sorted(arr_valid)
        # 编译每条 required 路径的 protobuf tag 序列与 guard_depth（父段被守卫或为 repeated 时仅在父段存在时校验子段）
        checks = []
        for p in req_sorted:
            tags, is_rep = path_meta[p]
            segs = p.split(".")
            guard_depth = 0
            for si in range(len(segs) - 1):
                pref = ".".join(segs[: si + 1])
                pref_clean = pref[:-2] if pref.endswith("[]") else pref
                if segs[si].endswith("[]") or pref_clean in opt_valid or pref_clean in arr_valid:
                    guard_depth = si + 1
            checks.append({
                "path": p,
                "tags": tags,
                "guard_depth": guard_depth,
                "is_array": is_rep,
            })
        if req_sorted or opt_only or arr_sorted:
            stats["cmds_with_fields"] += 1
        stats["total_required"] += len(req_sorted)
        stats["total_optional"] += len(opt_only)
        stats["total_arrays"] += len(arr_sorted)

        contracts[str(cid)] = {
            "name": info["name"],
            "message": info["rsp"],
            "entry_kinds": sorted(b["entry_kinds"]),
            "sources": sorted(b["sources"]),
            "required_paths": req_sorted,
            "optional_paths": opt_only,
            "arrays": arr_sorted,
            "checks": checks,
        }

    lua_rel = os.path.relpath(lua_dir, os.getcwd()).replace("\\", "/") if os.path.isabs(lua_dir) else lua_dir
    proto_rel = os.path.relpath(proto_dir, os.getcwd()).replace("\\", "/") if os.path.isabs(proto_dir) else proto_dir
    return {
        "_source": f"Static Lua contract extraction from {lua_rel} validated against {proto_rel}/*.proto",
        "stats": stats,
        "contracts": contracts,
    }


def main() -> None:
    t0 = time.time()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lua-dir", default="extracted/lua_src/src")
    ap.add_argument("--proto-dir", default="extracted/protos")
    ap.add_argument("--out", default="extracted/audit/lua_rsp_contract.json")
    args = ap.parse_args()

    doc = extract_contracts(args.lua_dir, args.proto_dir)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    st = doc["stats"]
    print(
        f"[lua_protocol_contract] cmds={st['total_cmds_seen']} with_fields={st['cmds_with_fields']} "
        f"required={st['total_required']} optional={st['total_optional']} arrays={st['total_arrays']} "
        f"-> {args.out} ({time.time() - t0:.2f}s)"
    )


if __name__ == "__main__":
    main()
