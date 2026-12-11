#!/usr/bin/env python3
"""
《蓝色星原：旅谣》热更新包 16 核多进程全量解包器 (unpack_hotupdate_all.py)，目标版本由 PROMILIA_HOT_VERSION 指定 (留空自动取最新本地清单)
涵盖：
1. YooAsset 2.3.1 (OOY\x00) 四大热更 Manifest 解析与首包 (2982673) 对比
2. 24 个热更 Lua 5.3 字节码 (.luac) -> 反汇编 (.asm)
3. HybridCLR DHE (CDPH) 内嵌明文 ECMA-335 .NET CLI (BSJB) 元数据流解析与首包 C# 符号级 Diff
4. raw_base_package 配置表行偏移索引 (95,583 行) 解析
5. raw_streaming_package 17 个 TaskGraph Protobuf 解码 + FTSA/其他流式文件头部元数据提取
6. default_package 4,611 个 UnityFS v8 (flags=0x643) 的 LZ4 blocksInfo 节点目录树 (CAB-*) 多进程全量解压
7. raw_streaming_package 801 个 Wwise AKPK 音频包 (7.49 GB) 多进程全量拆包 (.bnk / .wem)
8. raw_streaming_package 379 个 CRIWARE CRID USM 视频 (6.08 GB) 多进程全量解复用 (.ivf / .hca)
"""
import os
import sys
import re
import time
import json
import glob
import struct
import argparse
from concurrent.futures import ProcessPoolExecutor

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(TOOLS_DIR)
_IOS_BASE_RES = os.path.join(PROJECT_ROOT, "unpacked_ios_1.0.2/Payload/AzurPromilia.app/Data/Raw/.res")
_AND_BASE_RES = os.path.join(PROJECT_ROOT, "unpacked/assets/.res")
BASE_RES = _IOS_BASE_RES if os.path.isdir(_IOS_BASE_RES) else _AND_BASE_RES
BASE_EXT = os.path.join(PROJECT_ROOT, "extracted")
HOT_RES = os.environ.get("PROMILIA_HOT_RES", os.path.join(PROJECT_ROOT, "hotupdate/.res"))
HOT_EXT = os.environ.get("PROMILIA_HOT_EXT", os.path.join(PROJECT_ROOT, "extracted/_hotupdate"))

sys.path.insert(0, TOOLS_DIR)
from lua53_disasm import Lua53Disassembler


def lz4_decompress(src, uncompressed_size):
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]; i += 1
        lit_len = token >> 4
        if lit_len == 15:
            while i < n:
                b = src[i]; i += 1
                lit_len += b
                if b != 255:
                    break
        if lit_len:
            out.extend(src[i:i+lit_len])
            i += lit_len
        if i >= n:
            break
        offset = src[i] | (src[i+1] << 8)
        i += 2
        if offset == 0:
            raise ValueError("LZ4 offset 0")
        match_len = (token & 0x0f) + 4
        if (token & 0x0f) == 15:
            while i < n:
                b = src[i]; i += 1
                match_len += b
                if b != 255:
                    break
        start = len(out) - offset
        if offset >= match_len:
            out.extend(out[start:start+match_len])
        else:
            for k in range(match_len):
                out.append(out[start + k])
    return bytes(out)


# ==================== PHASE 1: Manifest / Lua ASM / BSJB C# / TaskGraph / Table Index ====================

def parse_ooy_manifest_header(fp):
    data = open(fp, "rb").read(256)
    if data[:4] != b"OOY\x00":
        return {"error": "invalid magic"}
    p = 4
    ver_len = struct.unpack_from("<H", data, p)[0]; p += 2
    yoo_ver = data[p:p+ver_len].decode("utf-8", "replace"); p += ver_len
    # Skip 11 bytes of flags/options between version and BuildPipeline string
    p += 11
    bp_len = struct.unpack_from("<H", data, p)[0]; p += 2
    build_pipeline = data[p:p+bp_len].decode("utf-8", "replace"); p += bp_len
    pn_len = struct.unpack_from("<H", data, p)[0]; p += 2
    pkg_name = data[p:p+pn_len].decode("utf-8", "replace"); p += pn_len
    pv_len = struct.unpack_from("<H", data, p)[0]; p += 2
    pkg_ver = data[p:p+pv_len].decode("utf-8", "replace"); p += pv_len
    nt_len = struct.unpack_from("<H", data, p)[0]; p += 2
    pkg_note = data[p:p+nt_len].decode("utf-8", "replace"); p += nt_len
    asset_count = struct.unpack_from("<I", data, p)[0]; p += 4
    return {
        "file": os.path.basename(fp),
        "file_size": os.path.getsize(fp),
        "yoo_version": yoo_ver,
        "build_pipeline": build_pipeline,
        "package_name": pkg_name,
        "package_version": pkg_ver,
        "build_timestamp": pkg_note,
        "asset_count": asset_count,
    }


def parse_bsjb_metadata(fp):
    """从 CDPH 文件中解析标准明文的 ECMA-335 BSJB 元数据流 (#Strings, #US, #~, #GUID, #Blob)"""
    data = open(fp, "rb").read()
    bsjb = data.find(b"BSJB")
    if bsjb == -1:
        return None
    p = bsjb
    sig, maj, min_v, res, vlen = struct.unpack_from("<IHHII", data, p)
    p += 16
    ver_str = data[p:p+vlen].rstrip(b"\x00").decode("utf-8", "replace")
    p += (vlen + 3) & ~3
    flags, num_streams = struct.unpack_from("<HH", data, p)
    p += 4
    streams = {}
    for _ in range(num_streams):
        s_off, s_sz = struct.unpack_from("<II", data, p)
        p += 8
        ne = data.index(b"\x00", p)
        s_name = data[p:ne].decode("ascii", "replace")
        p = (ne + 4) & ~3
        streams[s_name] = (bsjb + s_off, s_sz)

    strings_list = []
    if "#Strings" in streams:
        from export_all_tables_and_dlls import decrypt_cdph_region
        soff, ssz = streams["#Strings"]
        sbuf = decrypt_cdph_region(data[soff:soff+ssz])
        strings_list = [s.decode("utf-8", "replace") for s in sbuf.split(b"\x00") if s]

    us_list = []
    if "#US" in streams:
        uoff, usz = streams["#US"]
        ubuf = data[uoff:uoff+usz]
        up = 1
        while up < len(ubuf):
            b0 = ubuf[up]
            if b0 == 0:
                up += 1
                continue
            if (b0 & 0x80) == 0:
                slen = b0; up += 1
            elif (b0 & 0xC0) == 0x80 and up + 1 < len(ubuf):
                slen = ((b0 & 0x3F) << 8) | ubuf[up+1]; up += 2
            elif (b0 & 0xE0) == 0xC0 and up + 3 < len(ubuf):
                slen = ((b0 & 0x1F) << 24) | (ubuf[up+1] << 16) | (ubuf[up+2] << 8) | ubuf[up+3]; up += 4
            else:
                break
            if slen > 1 and up + slen <= len(ubuf):
                raw_us = ubuf[up:up+slen-1]
                try:
                    us_str = raw_us.decode("utf-16le", "replace")
                    if us_str.strip():
                        us_list.append(us_str)
                except Exception:
                    pass
            up += slen

    # Identify assembly name from #Strings (look for *.dll)
    asm_name = "Unknown"
    for s in strings_list[:80]:
        if s.endswith(".dll"):
            asm_name = s
            break

    return {
        "file": os.path.basename(fp),
        "file_size": len(data),
        "bsjb_offset": bsjb,
        "bsjb_total_size": len(data) - bsjb,
        "cli_version": ver_str,
        "assembly_name": asm_name,
        "streams": {k: {"offset": v[0], "size": v[1]} for k, v in streams.items()},
        "strings_count": len(strings_list),
        "user_strings_count": len(us_list),
        "_strings_set": set(strings_list),
        "_us_set": set(us_list),
    }


def decode_varint(buf, p):
    val = 0
    shift = 0
    while p < len(buf):
        b = buf[p]; p += 1
        val |= (b & 0x7f) << shift
        if not (b & 0x80):
            break
        shift += 7
    return val, p


def extract_pb_strings(buf):
    """递归提取 TaskGraph Protobuf 中的所有可读字符串与数值特征"""
    strs = [s.decode("utf-8", "ignore") for s in re.findall(rb"[A-Za-z0-9_./:\-]{4,100}", buf)]
    return list(dict.fromkeys(strs))


def _pb_read_varint(buf, pos):
    val = shift = 0
    while pos < len(buf):
        b = buf[pos]; pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    return val, pos


def _pb_decode_fields(buf):
    pos, n, out = 0, len(buf), []
    while pos < n:
        tag, pos = _pb_read_varint(buf, pos)
        fn, wt = tag >> 3, tag & 7
        if fn == 0:
            break
        if wt == 0:
            v, pos = _pb_read_varint(buf, pos)
            out.append((fn, "varint", v))
        elif wt == 1:
            if pos + 8 > n:
                break
            v = struct.unpack_from("<Q", buf, pos)[0]; pos += 8
            out.append((fn, "fixed64", v))
        elif wt == 2:
            ln, pos = _pb_read_varint(buf, pos)
            if pos + ln > n:
                break
            b = buf[pos:pos + ln]; pos += ln
            out.append((fn, "bytes", b))
        elif wt == 5:
            if pos + 4 > n:
                break
            v = struct.unpack_from("<I", buf, pos)[0]; pos += 4
            out.append((fn, "fixed32", v))
        else:
            break
    return out


def _pb_decode_generic_value(raw_bytes, depth=0):
    if depth > 4:
        return raw_bytes.hex()
    sub = _pb_decode_fields(raw_bytes)
    if not sub:
        try:
            s = raw_bytes.decode("utf-8")
            if all(ch.isprintable() or ch in "\r\n\t" for ch in s):
                return s
        except UnicodeDecodeError:
            pass
        return raw_bytes.hex()
    items = []
    for fn, wt, v in sub:
        if wt == "bytes":
            sub2 = _pb_decode_fields(v)
            if sub2 and sum(1 for _, w, _ in sub2 if w in ("varint", "fixed32", "fixed64", "bytes")) == len(sub2):
                # Check if valid UTF-8 printable string first
                try:
                    s = v.decode("utf-8")
                    if len(s) > 0 and all(ch.isprintable() or ch in "\r\n\t" for ch in s) and not any(ord(ch) < 32 and ch not in "\r\n\t" for ch in s):
                        items.append([fn, "str", s])
                        continue
                except UnicodeDecodeError:
                    pass
                items.append([fn, "msg", _pb_decode_generic_value(v, depth + 1)])
            else:
                try:
                    s = v.decode("utf-8")
                    items.append([fn, "str", s])
                except UnicodeDecodeError:
                    items.append([fn, "hex", v.hex()])
        else:
            items.append([fn, wt, v])
    return items


def _decode_task_cond_or_action(buf, payload_tag):
    item = {"id": 0, "type": 0, "params": {}}
    for fn, wt, v in _pb_decode_fields(buf):
        if fn == 1001 and wt == "varint":
            item["id"] = v
        elif fn == 1002 and wt == "varint":
            item["type"] = v
        elif fn == payload_tag and wt == "bytes":
            for pfn, pwt, pv in _pb_decode_fields(v):
                if pwt == "bytes":
                    pdict = {}
                    for kfn, kwt, kv in _pb_decode_fields(pv):
                        val = _pb_decode_generic_value(kv, 1) if kwt == "bytes" else kv
                        pdict.setdefault(str(kfn), []).append(val)
                    item["params"][str(pfn)] = pdict
                else:
                    item["params"][str(pfn)] = pv
    return item


_TASK_NODE_TYPE_NAMES = {
    10: "StartNode",
    20: "ActionNode",
    30: "ConditionNode",
    31: "RandomNode",
    32: "ParallelNode",
    33: "WaitNode",
    34: "BranchConditionNode",
    50: "EndNode",
}


def decode_taskgraph_bin(task_file, r_file, raw):
    rec = {
        "task_file": task_file,
        "r_file": r_file,
        "size": len(raw),
        "root_node_id": 1,
        "task_id": 0,
        "main_task_name": "",
        "main_task_desc": "",
        "end_node_id": 0,
        "is_npc_operate": 0,
        "remain_actions": [],
        "nodes": [],
    }
    for fn, wt, v in _pb_decode_fields(raw):
        if fn == 512201 and wt == "varint":
            rec["root_node_id"] = v
        elif fn == 512202 and wt == "varint":
            rec["task_id"] = v
        elif fn == 512203 and wt == "bytes":
            rec["main_task_name"] = v.decode("utf-8", "replace")
        elif fn == 512204 and wt == "bytes":
            rec["main_task_desc"] = v.decode("utf-8", "replace")
        elif fn == 512205 and wt == "varint":
            rec["end_node_id"] = v
        elif fn == 512206 and wt == "varint":
            rec["is_npc_operate"] = v
        elif fn == 512207 and wt == "bytes":
            rec["remain_actions"].append(_decode_task_cond_or_action(v, 1100))
        elif fn == 512208 and wt == "bytes":
            node = {
                "id": 0, "node_type": 0, "node_type_name": "Unknown",
                "node_text_hash": 0, "prev_node_ids": [], "next_node_ids": [],
                "info_task_id": 0, "step_id": 0,
                "conditions": [], "before_actions": [], "after_actions": [],
            }
            outer = _pb_decode_fields(v)
            base_bytes = next((sv for sf, sw, sv in outer if sf == 30800 and sw == "bytes"), None)
            if base_bytes is None:
                continue
            for sf, sw, sv in _pb_decode_fields(base_bytes):
                if sf == 30801 and sw == "varint":
                    node["node_text_hash"] = sv
                elif sf == 30802 and sw == "varint":
                    node["id"] = sv
                elif sf == 30803 and sw == "varint":
                    node["node_type"] = sv
                    node["node_type_name"] = _TASK_NODE_TYPE_NAMES.get(sv, f"Type_{sv}")
                elif sf == 30804 and sw == "varint":
                    node["prev_node_ids"].append(sv)
                elif sf == 30805 and sw == "varint":
                    node["next_node_ids"].append(sv)
                elif sf == 30806 and sw == "varint":
                    node["info_task_id"] = sv
                elif sf == 30807 and sw == "varint":
                    node["step_id"] = sv
                elif sf == 30100 and sw == "bytes":
                    for cf, cw, cv in _pb_decode_fields(sv):
                        if cf == 30101 and cw == "bytes":
                            node["conditions"].append(_decode_task_cond_or_action(cv, 15800))
                        elif cf == 30102 and cw == "bytes":
                            node["before_actions"].append(_decode_task_cond_or_action(cv, 1100))
                        elif cf == 30103 and cw == "bytes":
                            node["after_actions"].append(_decode_task_cond_or_action(cv, 1100))
                elif sf == 30200 and sw == "bytes":
                    for cf, cw, cv in _pb_decode_fields(sv):
                        if cf == 30201 and cw == "bytes":
                            node["before_actions"].append(_decode_task_cond_or_action(cv, 1100))
                        elif cf == 30202 and cw == "bytes":
                            node["after_actions"].append(_decode_task_cond_or_action(cv, 1100))
                elif sf == 30300 and sw == "bytes":
                    for cf, cw, cv in _pb_decode_fields(sv):
                        if cf == 30301 and cw == "bytes":
                            node["after_actions"].append(_decode_task_cond_or_action(cv, 1100))
            rec["nodes"].append(node)
    return rec


def sync_hotupdate_to_extracted_ios(hot_ver):
    """将 _hotupdate 中新解包的 Lua、行为树与变动 TaskGraph 自动同步回 extracted_ios/ 供服务端与审计脚本读取"""
    t0 = time.time()
    # 1. Sync Lua scripts (_hotupdate/lua_src -> extracted_ios/lua_src/{configShell,src})
    hot_lua_root = os.path.join(HOT_EXT, "lua_src")
    dst_shell = os.path.join(BASE_EXT, "lua_src", "configShell")
    dst_src = os.path.join(BASE_EXT, "lua_src", "src")
    lua_updated = 0
    if os.path.isdir(hot_lua_root):
        for root, _, files in os.walk(hot_lua_root):
            for fn in files:
                if not fn.endswith(".lua"):
                    continue
                src_fp = os.path.join(root, fn)
                rel = os.path.relpath(src_fp, hot_lua_root)
                if os.sep not in rel and fn.endswith("_shell.lua"):
                    dst_fp = os.path.join(dst_shell, fn)
                else:
                    dst_fp = os.path.join(dst_src, rel)
                new_data = open(src_fp, "rb").read()
                if os.path.exists(dst_fp) and open(dst_fp, "rb").read() == new_data:
                    continue
                os.makedirs(os.path.dirname(dst_fp), exist_ok=True)
                open(dst_fp, "wb").write(new_data)
                lua_updated += 1

    # 2. Sync Behavior Trees & incremental TaskGraph merge via OOY manifest + VString
    bt_updated = 0
    tg_added = 0
    tg_updated = 0
    try:
        import export_all_tables_and_dlls as exp
        paths = exp.resolve_hotupdate_paths("ios", hot_ver)
        vlist = paths["vlist"]

        # 2a. BehaviorTree JSONs (raw_nostreaming_package)
        rns_m = os.path.join(HOT_RES, "raw_nostreaming_package", "ManifestFiles", f"00_raw_nostreaming_package_{hot_ver}.bytes")
        hot_bt_dir = os.path.join(HOT_EXT, "behavior_trees")
        if os.path.exists(rns_m) and os.path.isdir(hot_bt_dir):
            rns_map = exp.parse_ooy_vid_to_r(rns_m)
            for vid, rname in rns_map.items():
                if vid >= len(vlist):
                    continue
                vp = vlist[vid]
                if "/BehaviorTree/" not in vp:
                    continue
                src_bt = os.path.join(hot_bt_dir, rname[:-2] + ".json")
                if not os.path.exists(src_bt):
                    continue
                rel_bt = vp[vp.index("BehaviorTree/"):]
                if not rel_bt.endswith(".json"):
                    rel_bt = os.path.splitext(rel_bt)[0] + ".json"
                dst_bt = os.path.join(BASE_EXT, "behavior_trees", rel_bt)
                new_data = open(src_bt, "rb").read()
                if os.path.exists(dst_bt) and open(dst_bt, "rb").read() == new_data:
                    continue
                os.makedirs(os.path.dirname(dst_bt), exist_ok=True)
                open(dst_bt, "wb").write(new_data)
                bt_updated += 1

        # 2b. Incremental TaskGraph merge (raw_streaming_package -> extracted_ios/streaming_world/tasks_1044_full_graph_nodes.json)
        rs_m = os.path.join(HOT_RES, "raw_streaming_package", "ManifestFiles", f"00_raw_streaming_package_{hot_ver}.bytes")
        tg_json_fp = os.path.join(BASE_EXT, "streaming_world", "tasks_1044_full_graph_nodes.json")
        if os.path.exists(rs_m) and os.path.exists(tg_json_fp):
            rs_map = exp.parse_ooy_vid_to_r(rs_m)
            tg_doc = json.load(open(tg_json_fp, encoding="utf-8"))
            tasks_list = tg_doc.get("tasks", [])
            idx_by_file = {t.get("task_file"): i for i, t in enumerate(tasks_list)}
            dirty = False
            for vid, rname in rs_map.items():
                if vid >= len(vlist):
                    continue
                vp = vlist[vid]
                if "/Config/Task/" not in vp or not vp.endswith(".bin"):
                    continue
                fn = os.path.basename(vp)
                r_fp = exp.find_pack_in_res(HOT_RES, "raw_streaming_package", rname)
                if not os.path.exists(r_fp):
                    continue
                sz = os.path.getsize(r_fp)
                pos = idx_by_file.get(fn)
                if pos is not None and tasks_list[pos].get("r_file") == rname and tasks_list[pos].get("size") == sz:
                    continue
                raw = open(r_fp, "rb").read()
                if not raw.startswith(b"\xc8\x8c\xfa\x01"):
                    continue
                decoded = decode_taskgraph_bin(fn, rname, raw)
                if pos is not None:
                    tasks_list[pos] = decoded
                    tg_updated += 1
                else:
                    tasks_list.append(decoded)
                    idx_by_file[fn] = len(tasks_list) - 1
                    tg_added += 1
                dirty = True
            if dirty:
                tasks_list.sort(key=lambda t: (t.get("task_id", 0), t.get("task_file", "")))
                tg_doc["tasks"] = tasks_list
                if isinstance(tg_doc.get("summary"), dict):
                    tg_doc["summary"]["total_decoded_tasks"] = len(tasks_list)
                tmp_fp = tg_json_fp + ".tmp"
                with open(tmp_fp, "w", encoding="utf-8") as wf:
                    json.dump(tg_doc, wf, ensure_ascii=False)
                os.replace(tmp_fp, tg_json_fp)
    except Exception as e:
        print(f"  [Sync WARN] behavior_trees / task_graphs sync skipped: {e}")

    print(
        f"  [Sync->extracted] lua_updated={lua_updated}, bt_updated={bt_updated}, "
        f"task_graphs=+{tg_added}/~{tg_updated} ({time.time() - t0:.2f}s)"
    )


def run_phase1_metadata_and_scripts(with_disasm=False):
    from import_hotupdate import run_multiprocess_extraction, detect_hot_version
    run_multiprocess_extraction()
    hot_ver = detect_hot_version(HOT_RES)
    hot_key = f"hotupdate_{hot_ver}"

    print(f"=== PHASE 1 [v{hot_ver}]: Manifests, HybridCLR BSJB C# Metadata, TaskGraphs & Sync ===")
    t0 = time.time()

    # 1.1 YooAsset Manifests summary (精确选取目标版本清单，首包目录不存在时跳过首包对比)
    m_out_dir = os.path.join(HOT_EXT, "manifests")
    os.makedirs(m_out_dir, exist_ok=True)
    m_comp = {}
    has_base_res = os.path.isdir(BASE_RES)
    for pkg in ["default_package", "raw_streaming_package", "raw_nostreaming_package", "raw_base_package", "static_package"]:
        old_m = glob.glob(f"{BASE_RES}/{pkg}/00_*.bytes") if has_base_res else []
        exact_m = f"{HOT_RES}/{pkg}/ManifestFiles/00_{pkg}_{hot_ver}.bytes"
        new_m = [exact_m] if os.path.exists(exact_m) else sorted(
            glob.glob(f"{HOT_RES}/{pkg}/ManifestFiles/00_*.bytes"),
            key=lambda p: int(re.sub(r"\D", "", os.path.basename(p).rsplit("_", 1)[-1]) or 0),
            reverse=True,
        )
        old_info = parse_ooy_manifest_header(old_m[0]) if old_m else None
        new_info = parse_ooy_manifest_header(new_m[0]) if new_m else None
        m_comp[pkg] = {
            "base_2982673": old_info,
            hot_key: new_info,
            "asset_count_delta": (new_info["asset_count"] - old_info["asset_count"]) if (old_info and new_info) else 0,
            "size_delta_bytes": (new_info["file_size"] - old_info["file_size"]) if (old_info and new_info) else 0,
        }
        if new_info:
            if old_info:
                print(f"  [Manifest] {pkg:25s}: assets {old_info['asset_count']:,} -> {new_info['asset_count']:,} (delta={m_comp[pkg]['asset_count_delta']:+d}) | built {new_info['build_timestamp']}")
            else:
                print(f"  [Manifest] {pkg:25s}: assets {new_info['asset_count']:,} | built {new_info['build_timestamp']}")
    with open(os.path.join(m_out_dir, "manifest_comparison.json"), "w", encoding="utf-8") as f:
        json.dump(m_comp, f, indent=2, ensure_ascii=False)

    # 1.2 Optional Lua 5.3 disassembly (.asm) — disabled by default to keep workspace clean
    if with_disasm:
        luac_dir = os.path.join(HOT_EXT, "lua_bytecode")
        asm_dir = os.path.join(HOT_EXT, "lua_disasm")
        asm_cnt = 0
        for root, _, files in os.walk(luac_dir):
            for fn in files:
                if not fn.endswith(".luac"):
                    continue
                fp = os.path.join(root, fn)
                rel = os.path.relpath(fp, luac_dir)[:-5] + ".asm"
                out_fp = os.path.join(asm_dir, rel)
                os.makedirs(os.path.dirname(out_fp), exist_ok=True)
                d = Lua53Disassembler(open(fp, "rb").read())
                pr = d.parse()
                open(out_fp, "w", encoding="utf-8").write("\n".join(d.format_proto(pr)) + "\n")
                asm_cnt += 1
        print(f"  [Lua ASM ] Disassembled {asm_cnt} hot-updated .luac files to {asm_dir}")

    # 1.3 HybridCLR CDPH ECMA-335 BSJB .NET Metadata Extraction (optional base diff when BASE_RES exists)
    base_cdphs = {}
    base_rb_dir = os.path.join(BASE_RES, "raw_base_package")
    if os.path.isdir(base_rb_dir):
        for fn in sorted(os.listdir(base_rb_dir)):
            if not fn.endswith(".r"):
                continue
            fp = os.path.join(base_rb_dir, fn)
            if open(fp, "rb").read(4) == b"CDPH":
                info = parse_bsjb_metadata(fp)
                if info:
                    base_cdphs[info["assembly_name"]] = info

    if with_disasm:
        hot_cdphs = {}
        for sub in ["UnpackBundleFiles", "BundleFiles"]:
            sdir = os.path.join(HOT_RES, "raw_base_package", sub)
            if not os.path.exists(sdir):
                continue
            for fn in sorted(os.listdir(sdir)):
                if not fn.endswith(".r"):
                    continue
                fp = os.path.join(sdir, fn)
                if open(fp, "rb").read(4) == b"CDPH":
                    info = parse_bsjb_metadata(fp)
                    if info:
                        info["source_subdir"] = sub
                        hot_cdphs[info["assembly_name"]] = info

        dhe_out_dir = os.path.join(HOT_EXT, "hybridclr_dhe")
        os.makedirs(dhe_out_dir, exist_ok=True)
        csharp_diff = {}
        for asm_name, hinfo in sorted(hot_cdphs.items()):
            binfo = base_cdphs.get(asm_name)
            added_Idents = sorted(hinfo["_strings_set"] - binfo["_strings_set"]) if binfo else []
            removed_Idents = sorted(binfo["_strings_set"] - hinfo["_strings_set"]) if binfo else []
            added_US = sorted(hinfo["_us_set"] - binfo["_us_set"]) if binfo else []
            removed_US = sorted(binfo["_us_set"] - hinfo["_us_set"]) if binfo else []

            src_fp = os.path.join(HOT_RES, "raw_base_package", hinfo["source_subdir"], hinfo["file"])
            raw_d = open(src_fp, "rb").read()
            bsjb_fp = os.path.join(dhe_out_dir, f"{asm_name}.bsjb")
            with open(bsjb_fp, "wb") as wf:
                wf.write(raw_d[hinfo["bsjb_offset"]:])

            h_clean = {k: v for k, v in hinfo.items() if not k.startswith("_")}
            b_clean = {k: v for k, v in binfo.items() if not k.startswith("_")} if binfo else None
            csharp_diff[asm_name] = {
                "base_2982673": b_clean,
                hot_key: h_clean,
                "file_size_delta": (hinfo["file_size"] - binfo["file_size"]) if binfo else hinfo["file_size"],
                "added_identifiers_count": len(added_Idents),
                "removed_identifiers_count": len(removed_Idents),
                "added_identifiers": added_Idents[:200],
                "removed_identifiers": removed_Idents[:200],
                "added_user_strings_count": len(added_US),
                "removed_user_strings_count": len(removed_US),
                "added_user_strings": added_US[:200],
                "removed_user_strings": removed_US[:200],
            }
            print(f"  [BSJB C# ] {asm_name:22s}: strings={hinfo['strings_count']:,} (+{len(added_Idents)}/-{len(removed_Idents)}), US={hinfo['user_strings_count']:,} (+{len(added_US)}/-{len(removed_US)}) -> saved {asm_name}.bsjb ({hinfo['bsjb_total_size']/1024:.1f} KB)")

        with open(os.path.join(dhe_out_dir, "csharp_bsjb_diff.json"), "w", encoding="utf-8") as f:
            json.dump(csharp_diff, f, indent=2, ensure_ascii=False)

    # 1.4 Parse DataTable RowOffset Index (tyscsyj3sh8xoegxdysfg.r vs rnrg3bwvywdzwhinoxw.r)
    hot_idx_fp = os.path.join(HOT_RES, "raw_base_package/BundleFiles/tyscsyj3sh8xoegxdysfg.r")
    base_idx_fp = os.path.join(BASE_RES, "raw_base_package/rnrg3bwvywdzwhinoxw.r")
    if os.path.exists(hot_idx_fp):
        hd = open(hot_idx_fp, "rb").read()
        bd = open(base_idx_fp, "rb").read() if os.path.exists(base_idx_fp) else b""
        h_rows, h_magic = struct.unpack_from("<II", hd, 0)
        b_rows, b_magic = struct.unpack_from("<II", bd, 0) if len(bd) >= 8 else (0, 0)
        sample_offsets = list(struct.unpack_from("<20Q", hd, 8))
        idx_summary = {
            "base_file": "rnrg3bwvywdzwhinoxw.r",
            "base_size": len(bd),
            "base_total_rows": b_rows,
            "hot_file": "tyscsyj3sh8xoegxdysfg.r",
            "hot_size": len(hd),
            "hot_total_rows": h_rows,
            "row_delta": h_rows - b_rows,
            "magic": f"0x{h_magic:08x}",
            "first_20_u64_offsets": sample_offsets,
        }
        with open(os.path.join(HOT_EXT, "datatable_index_summary.json"), "w", encoding="utf-8") as f:
            json.dump(idx_summary, f, indent=2, ensure_ascii=False)
        print(f"  [DataTable Index] Rows: {b_rows:,} (2982673) -> {h_rows:,} ({hot_ver}), delta={h_rows - b_rows:+d}")

    # 1.5 Parse 17 TaskGraph Protobufs & 7 misc streaming files in raw_streaming_package
    rsp_dir = os.path.join(HOT_RES, "raw_streaming_package/BundleFiles")
    tg_out_dir = os.path.join(HOT_EXT, "task_graphs")
    os.makedirs(tg_out_dir, exist_ok=True)
    tg_list = []
    misc_list = []
    for fn in sorted(os.listdir(rsp_dir)):
        if not fn.endswith(".r"): continue
        fp = os.path.join(rsp_dir, fn)
        with open(fp, "rb") as f:
            hdr = f.read(64)
        m4 = hdr[:4]
        if m4 in (b"AKPK", b"CRID"):
            continue
        raw = open(fp, "rb").read()
        if raw.startswith(b"\xc8\x8c\xfa\x01"):
            strs = extract_pb_strings(raw)
            rec = {"bundle": fn, "size": len(raw), "strings_count": len(strs), "strings": strs}
            tg_list.append(rec)
            with open(os.path.join(tg_out_dir, fn[:-2] + ".json"), "w", encoding="utf-8") as wf:
                json.dump(rec, wf, indent=2, ensure_ascii=False)
        elif m4 == b"FTSA":
            ver, tx, tz, cnt1, cnt2 = struct.unpack_from("<IiiII", raw, 4) if len(raw) >= 24 else (0, 0, 0, 0, 0)
            strs = extract_pb_strings(raw[:65536])
            misc_list.append({"bundle": fn, "size": len(raw), "type": "FTSA_TerrainFoliage", "version": ver, "tile_x": tx, "tile_z": tz, "sample_strings": strs[:25]})
        else:
            strs = extract_pb_strings(raw[:65536])
            misc_list.append({"bundle": fn, "size": len(raw), "type": f"Binary_{m4.hex()}", "header_64_hex": raw[:64].hex(), "sample_strings": strs[:25]})

    with open(os.path.join(tg_out_dir, "task_graphs_index.json"), "w", encoding="utf-8") as f:
        json.dump(tg_list, f, indent=2, ensure_ascii=False)
    with open(os.path.join(HOT_EXT, "streaming_misc_index.json"), "w", encoding="utf-8") as f:
        json.dump(misc_list, f, indent=2, ensure_ascii=False)
    print(f"  [Streaming Misc ] Decoded {len(tg_list)} TaskGraph Protobufs & {len(misc_list)} FTSA/Misc streaming files in {time.time()-t0:.2f}s")
    sync_hotupdate_to_extracted_ios(hot_ver)


# ==================== PHASE 2: 4,611 UnityFS blocksInfo Directory Tree ====================

def parse_unityfs_blocksinfo_worker(fp):
    fn = os.path.basename(fp)
    fsize = os.path.getsize(fp)
    with open(fp, "rb") as f:
        data = f.read(262144)  # blocksInfo at 0x80 is always within first 256KB
    if not data.startswith(b"UnityFS\x00"):
        return {"bundle": fn, "size": fsize, "error": "not UnityFS"}
    try:
        p = 8
        fmt_ver = struct.unpack_from(">I", data, p)[0]; p += 4
        e2 = data.index(b"\x00", p); p = e2 + 1
        e3 = data.index(b"\x00", p); urev = data[e2+1:e3].decode("ascii", "replace"); p = e3 + 1
        tot_sz, csize, usize, flags = struct.unpack_from(">QIII", data, p); p += 20
        if fmt_ver >= 7:
            p = (p + 15) & ~15
        if (flags & 0x400) != 0 and not (flags & 0x80):
            p += 80
        if (flags & 0x80) != 0:
            with open(fp, "rb") as f:
                f.seek(fsize - csize)
                binfo_raw = f.read(csize)
        else:
            if p + csize > len(data):
                with open(fp, "rb") as f:
                    f.seek(p)
                    binfo_raw = f.read(csize)
            else:
                binfo_raw = data[p:p+csize]
        comp = flags & 0x3f
        binfo = binfo_raw if comp == 0 else lz4_decompress(binfo_raw, usize)
        bp = 16
        block_cnt = struct.unpack_from(">i", binfo, bp)[0]; bp += 4
        enc_blocks = 0
        uncomp_total = 0
        for _ in range(block_cnt):
            bu, bc, bf = struct.unpack_from(">IIH", binfo, bp); bp += 10
            uncomp_total += bu
            if (bf & 0x100) != 0:
                enc_blocks += 1
        node_cnt = struct.unpack_from(">i", binfo, bp)[0]; bp += 4
        nodes = []
        for _ in range(node_cnt):
            noff, nsz, nflags = struct.unpack_from(">QQI", binfo, bp); bp += 20
            ne = binfo.index(b"\x00", bp)
            npath = binfo[bp:ne].decode("utf-8", "replace")
            bp = ne + 1
            nodes.append({"name": npath, "size": nsz, "flags": nflags})
        return {
            "bundle": fn,
            "file_size": fsize,
            "uncompressed_size": uncomp_total,
            "unity_version": urev,
            "flags": f"0x{flags:x}",
            "total_blocks": block_cnt,
            "encrypted_blocks": enc_blocks,
            "nodes": nodes,
        }
    except Exception as e:
        return {"bundle": fn, "file_size": fsize, "error": str(e)}


def run_phase2_unityfs_index():
    print("\n=== PHASE 2: Decompressing 4,611 UnityFS LZ4 blocksInfo Node Trees (16 cores) ===")
    dp_dir = os.path.join(HOT_RES, "default_package/BundleFiles")
    files = [os.path.join(dp_dir, fn) for fn in sorted(os.listdir(dp_dir)) if fn.endswith(".r")]
    t0 = time.time()
    with ProcessPoolExecutor(max_workers=16) as ex:
        results = list(ex.map(parse_unityfs_blocksinfo_worker, files, chunksize=64))
    dt = time.time() - t0

    tot_nodes = sum(len(r.get("nodes", [])) for r in results)
    tot_blocks = sum(r.get("total_blocks", 0) for r in results)
    tot_enc_blocks = sum(r.get("encrypted_blocks", 0) for r in results)
    tot_uncomp = sum(r.get("uncompressed_size", 0) for r in results)
    ress_nodes = sum(1 for r in results for n in r.get("nodes", []) if n["name"].endswith(".resS") or n["name"].endswith(".resource"))

    ufs_dir = os.path.join(HOT_EXT, "unityfs")
    os.makedirs(ufs_dir, exist_ok=True)
    summary = {
        "total_bundles": len(results),
        "total_compressed_bytes": sum(r.get("file_size", 0) for r in results),
        "total_uncompressed_bytes": tot_uncomp,
        "total_blocks": tot_blocks,
        "total_encrypted_blocks": tot_enc_blocks,
        "total_cab_nodes": tot_nodes,
        "streaming_resS_nodes": ress_nodes,
        "elapsed_sec": round(dt, 3),
        "bundles": results,
    }
    with open(os.path.join(ufs_dir, "unityfs_index.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    print(f"  [UnityFS Index] Parsed {len(results):,} bundles in {dt:.2f}s -> {tot_nodes:,} CAB nodes ({ress_nodes:,} .resS/.resource), {tot_blocks:,} blocks ({tot_enc_blocks:,} encrypted), uncompressed={tot_uncomp/(1024**3):.2f} GB")
    return summary


# ==================== PHASE 3: 801 Wwise AKPK Audio Packs ====================

def unpack_akpk_worker(fp):
    fn = os.path.basename(fp)
    data = open(fp, "rb").read()
    if data[:4] != b"AKPK":
        return None
    hdr_len, ver, lang_len, bnk_len, wem_len, ext_len = struct.unpack_from("<6I", data, 4)
    pos = 28
    lang_start = pos
    num_langs = struct.unpack_from("<I", data, lang_start)[0]
    langs = {}
    for li in range(num_langs):
        str_off, lang_id = struct.unpack_from("<II", data, lang_start + 4 + li * 8)
        sp = lang_start + str_off
        if sp + 1 < lang_start + lang_len and data[sp + 1] == 0 and 32 <= data[sp] < 127:
            chars = []
            while sp + 1 < lang_start + lang_len:
                ch = struct.unpack_from("<H", data, sp)[0]; sp += 2
                if ch == 0: break
                chars.append(chr(ch))
            langs[lang_id] = "".join(chars)
        else:
            end = data.find(b"\x00", sp, lang_start + lang_len)
            if end == -1: end = lang_start + lang_len
            langs[lang_id] = data[sp:end].decode("utf-8", "replace")
    pos += lang_len

    pkg_stem = fn[:-2]
    pkg_dir = os.path.join(HOT_EXT, "wwise_streaming", pkg_stem)
    os.makedirs(pkg_dir, exist_ok=True)

    bnk_cnt = struct.unpack_from("<I", data, pos)[0]
    ep = pos + 4
    bnk_bytes = 0
    for _ in range(bnk_cnt):
        fid, blk, sz, off, lid = struct.unpack_from("<5I", data, ep); ep += 20
        real_off = off * blk
        lname = langs.get(lid, f"lang{lid}")
        with open(os.path.join(pkg_dir, f"{lname}_{fid}.bnk"), "wb") as wf:
            wf.write(data[real_off:real_off+sz])
        bnk_bytes += sz
    pos += bnk_len

    wem_cnt = struct.unpack_from("<I", data, pos)[0]
    ep = pos + 4
    wem_bytes = 0
    for _ in range(wem_cnt):
        fid, blk, sz, off, lid = struct.unpack_from("<5I", data, ep); ep += 20
        real_off = off * blk
        lname = langs.get(lid, f"lang{lid}")
        with open(os.path.join(pkg_dir, f"{lname}_{fid}.wem"), "wb") as wf:
            wf.write(data[real_off:real_off+sz])
        wem_bytes += sz

    ext_cnt = 0
    ext_bytes = 0
    pos += wem_len
    if ext_len >= 4 and pos + 4 <= len(data):
        ext_cnt = struct.unpack_from("<I", data, pos)[0]
        ep = pos + 4
        for _ in range(ext_cnt):
            if ep + 20 > len(data): break
            fid, blk, sz, off, lid = struct.unpack_from("<5I", data, ep); ep += 20
            real_off = off * blk
            lname = langs.get(lid, f"lang{lid}")
            with open(os.path.join(pkg_dir, f"{lname}_{fid}_ext.wem"), "wb") as wf:
                wf.write(data[real_off:real_off+sz])
            ext_bytes += sz

    return {
        "bundle": fn,
        "pack_size": len(data),
        "langs": list(langs.values()),
        "bnk_count": bnk_cnt,
        "bnk_bytes": bnk_bytes,
        "wem_count": wem_cnt,
        "wem_bytes": wem_bytes,
        "ext_count": ext_cnt,
        "ext_bytes": ext_bytes,
    }


def run_phase3_wwise_streaming():
    print("\n=== PHASE 3: Unpacking 5 Base + 801 Streaming Wwise AKPK Audio Packages (7.49 GB, 16 cores) ===")
    rbp_dir = os.path.join(HOT_RES, "raw_base_package/BundleFiles")
    if os.path.exists(rbp_dir):
        wwise_base_out = os.path.join(HOT_EXT, "wwise")
        os.makedirs(wwise_base_out, exist_ok=True)
        wwise_base_summary = []
        for fn in sorted(os.listdir(rbp_dir)):
            if not fn.endswith(".r"):
                continue
            fp = os.path.join(rbp_dir, fn)
            with open(fp, "rb") as f:
                if f.read(4) != b"AKPK":
                    continue
            r = unpack_akpk_worker(fp)
            if r:
                # Copy from wwise_streaming/<stem> to wwise/<stem> for raw_base_package audio packs
                import shutil
                src_d = os.path.join(HOT_EXT, "wwise_streaming", fn[:-2])
                dst_d = os.path.join(wwise_base_out, fn[:-2])
                if os.path.exists(src_d):
                    shutil.rmtree(dst_d, ignore_errors=True)
                    shutil.move(src_d, dst_d)
                wwise_base_summary.append(r)
        with open(os.path.join(wwise_base_out, "wwise_index.json"), "w", encoding="utf-8") as f:
            json.dump(wwise_base_summary, f, indent=2, ensure_ascii=False)

    rsp_dir = os.path.join(HOT_RES, "raw_streaming_package/BundleFiles")
    akpk_files = []
    for fn in sorted(os.listdir(rsp_dir)):
        if not fn.endswith(".r"): continue
        fp = os.path.join(rsp_dir, fn)
        with open(fp, "rb") as f:
            if f.read(4) == b"AKPK":
                akpk_files.append(fp)

    os.makedirs(os.path.join(HOT_EXT, "wwise_streaming"), exist_ok=True)
    t0 = time.time()
    with ProcessPoolExecutor(max_workers=16) as ex:
        results = [r for r in ex.map(unpack_akpk_worker, akpk_files, chunksize=8) if r]
    dt = time.time() - t0

    tot_bnk = sum(r["bnk_count"] for r in results)
    tot_wem = sum(r["wem_count"] for r in results)
    tot_ext = sum(r["ext_count"] for r in results)
    tot_bytes = sum(r["bnk_bytes"] + r["wem_bytes"] + r["ext_bytes"] for r in results)
    summary = {
        "total_akpk_packs": len(results),
        "total_bnk_files": tot_bnk,
        "total_wem_files": tot_wem,
        "total_ext_wem_files": tot_ext,
        "total_extracted_audio_files": tot_bnk + tot_wem + tot_ext,
        "total_extracted_bytes": tot_bytes,
        "elapsed_sec": round(dt, 3),
        "packs": results,
    }
    with open(os.path.join(HOT_EXT, "wwise_streaming", "wwise_streaming_index.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    print(f"  [Wwise Streaming] Unpacked {len(results)} AKPK packs in {dt:.2f}s -> {tot_bnk} .bnk, {tot_wem} .wem, {tot_ext} ext .wem (total {tot_bnk+tot_wem+tot_ext:,} audio files, {tot_bytes/(1024**3):.2f} GB)")
    return summary


# ==================== PHASE 4: 379 CRIWARE CRID USM Videos ====================

# CRIWARE Sofdec2 USM video decryption key (libil2cpp.so @ 0x113778f8 -> CriWareDecrypter.Initialize)
CRIWARE_USM_KEY = 0x0047FB45F9E40C93


def _criware_init_video_masks(key64=CRIWARE_USM_KEY):
    k = key64.to_bytes(8, "little")
    t = bytearray(32)
    t[0x00] = k[0]
    t[0x01] = k[1]
    t[0x02] = k[2]
    t[0x03] = (k[3] - 0x34) & 0xFF
    t[0x04] = (k[4] + 0xF9) & 0xFF
    t[0x05] = (k[5] ^ 0x13) & 0xFF
    t[0x06] = (k[6] + 0x61) & 0xFF
    t[0x07] = (t[0x00] ^ 0xFF) & 0xFF
    t[0x08] = (t[0x01] + t[0x02]) & 0xFF
    t[0x09] = (t[0x01] - t[0x07]) & 0xFF
    t[0x0A] = (t[0x02] ^ 0xFF) & 0xFF
    t[0x0B] = (t[0x01] ^ 0xFF) & 0xFF
    t[0x0C] = (t[0x0B] + t[0x09]) & 0xFF
    t[0x0D] = (t[0x08] - t[0x03]) & 0xFF
    t[0x0E] = (t[0x0D] ^ 0xFF) & 0xFF
    t[0x0F] = (t[0x0A] - t[0x0B]) & 0xFF
    t[0x10] = (t[0x08] - t[0x0F]) & 0xFF
    t[0x11] = (t[0x10] ^ t[0x07]) & 0xFF
    t[0x12] = (t[0x0F] ^ 0xFF) & 0xFF
    t[0x13] = (t[0x03] ^ 0x10) & 0xFF
    t[0x14] = (t[0x04] - 0x32) & 0xFF
    t[0x15] = (t[0x05] + 0xED) & 0xFF
    t[0x16] = (t[0x06] ^ 0xF3) & 0xFF
    t[0x17] = (t[0x13] - t[0x0F]) & 0xFF
    t[0x18] = (t[0x15] + t[0x07]) & 0xFF
    t[0x19] = (0x21 - t[0x13]) & 0xFF
    t[0x1A] = (t[0x14] ^ t[0x17]) & 0xFF
    t[0x1B] = (t[0x16] + t[0x16]) & 0xFF
    t[0x1C] = (t[0x17] + 0x44) & 0xFF
    t[0x1D] = (t[0x03] + t[0x04]) & 0xFF
    t[0x1E] = (t[0x05] - t[0x16]) & 0xFF
    t[0x1F] = (t[0x1D] ^ t[0x13]) & 0xFF
    return bytes(t), bytes(b ^ 0xFF for b in t)


_USM_MASK1, _USM_MASK2 = _criware_init_video_masks()
_USM_CLIB_PATH = None
_USM_CFN = None


def _build_usm_decrypt_so(out_dir):
    import shutil, subprocess
    cc = shutil.which("clang") or shutil.which("cc")
    if not cc:
        return None
    c_src = r"""
#include <stddef.h>
#include <stdint.h>
#include <string.h>

void decrypt_sfv(uint8_t *buf, size_t size, const uint8_t *m1_init, const uint8_t *m2_init) {
    if (size < 0x240) return;
    uint8_t m1[32], m2[32];
    memcpy(m1, m1_init, 32);
    memcpy(m2, m2_init, 32);
    for (size_t i = 0x140; i < size; i++) {
        size_t mi = i & 31;
        uint8_t p = buf[i] ^ m2[mi];
        buf[i] = p;
        m2[mi] = p ^ m2_init[mi];
    }
    for (size_t i = 0x40; i < 0x140; i++) {
        size_t mi = i & 31;
        m1[mi] ^= buf[i + 0x100];
        buf[i] ^= m1[mi];
    }
}
"""
    c_path = os.path.join(out_dir, "usm_dec.c")
    so_path = os.path.join(out_dir, "usm_dec.so")
    with open(c_path, "w") as f:
        f.write(c_src)
    try:
        subprocess.check_call([cc, "-O3", "-shared", "-fPIC", c_path, "-o", so_path],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return so_path
    except Exception:
        return None


def _decrypt_sfv_chunk(payload, clib_path=None):
    size = len(payload)
    if size < 0x240:
        return payload
    global _USM_CFN
    if clib_path and _USM_CFN is None:
        import ctypes
        lib = ctypes.CDLL(clib_path)
        fn = lib.decrypt_sfv
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_char_p]
        fn.restype = None
        _USM_CFN = fn
    if _USM_CFN is not None:
        import ctypes
        cbuf = ctypes.create_string_buffer(payload, size)
        _USM_CFN(cbuf, size, _USM_MASK1, _USM_MASK2)
        return cbuf.raw
    buf = bytearray(payload)
    m1 = bytearray(_USM_MASK1)
    m2 = bytearray(_USM_MASK2)
    for i in range(0x140, size):
        mi = i & 0x1F
        buf[i] ^= m2[mi]
        m2[mi] = buf[i] ^ _USM_MASK2[mi]
    for i in range(0x40, 0x140):
        mi = i & 0x1F
        m1[mi] ^= buf[i + 0x100]
        buf[i] ^= m1[mi]
    return bytes(buf)


def demux_crid_worker(arg):
    if isinstance(arg, tuple):
        fp, clib_path = arg
    else:
        fp, clib_path = arg, None
    fn = os.path.basename(fp)
    stem = fn[:-2]
    fsize = os.path.getsize(fp)
    usm_out = os.path.join(HOT_EXT, "criware_usm")
    streams = {}
    meta_strings = []
    with open(fp, "rb") as f:
        if f.read(4) != b"CRID":
            return None
        f.seek(0)
        while f.tell() + 32 <= fsize:
            hdr = f.read(32)
            stmid = hdr[0:4].decode("ascii", "replace")
            chunk_size = struct.unpack_from(">I", hdr, 4)[0]
            data_off = struct.unpack_from(">H", hdr, 8)[0]
            pad_size = struct.unpack_from(">H", hdr, 10)[0]
            chno = hdr[12]
            dtype = hdr[15]
            payload_len = chunk_size - data_off - pad_size
            extra_hdr = data_off - 24
            if extra_hdr > 0:
                f.seek(extra_hdr, 1)
            payload = f.read(payload_len) if payload_len > 0 else b""
            if pad_size > 0:
                f.seek(pad_size, 1)

            if dtype == 1 and b"@UTF" in payload[:8]:
                strs = [s.decode("ascii", "ignore") for s in re.findall(rb"[A-Za-z0-9_.\-/:]{4,80}", payload)]
                if strs:
                    meta_strings.extend(strs[:15])
            elif dtype == 0 and stmid in ("@SFV", "@SFA"):
                sk = (stmid, chno)
                if sk not in streams:
                    ext = ".bin"
                    if stmid == "@SFV":
                        ext = ".ivf" if payload.startswith(b"DKIF") else (".h264" if b"\x00\x00\x00\x01" in payload[:16] else ".video")
                    elif stmid == "@SFA":
                        ext = ".hca" if (payload.startswith(b"HCA\x00") or (len(payload) >= 4 and (payload[0] & 0x7f) == ord("H") and (payload[1] & 0x7f) == ord("C"))) else ".audio"
                    out_name = f"{stem}_{stmid[1:]}_ch{chno}{ext}"
                    out_p = os.path.join(usm_out, out_name)
                    streams[sk] = [open(out_p, "wb"), out_name, 0]
                if stmid == "@SFV":
                    payload = _decrypt_sfv_chunk(payload, clib_path)
                streams[sk][0].write(payload)
                streams[sk][2] += len(payload)

    out_streams = []
    for sk, (fh, out_name, tot) in streams.items():
        fh.close()
        out_streams.append({"stream": f"{sk[0]}_ch{sk[1]}", "file": out_name, "size": tot})

    # Find original .usm filename from @UTF metadata strings
    orig_usm = None
    for s in meta_strings:
        if s.lower().endswith(".usm") or s.lower().endswith(".avi") or s.lower().endswith(".mp4") or s.lower().endswith(".ivf"):
            orig_usm = s
            break

    return {
        "bundle": fn,
        "usm_size": fsize,
        "original_name": orig_usm,
        "streams": out_streams,
        "meta_sample": list(dict.fromkeys(meta_strings))[:12],
    }


def run_phase4_criware_usm():
    print("\n=== PHASE 4: Demuxing 379 CRIWARE CRID USM Videos (6.08 GB, 16 cores) ===")
    rsp_dir = os.path.join(HOT_RES, "raw_streaming_package/BundleFiles")
    crid_files = []
    for fn in sorted(os.listdir(rsp_dir)):
        if not fn.endswith(".r"): continue
        fp = os.path.join(rsp_dir, fn)
        with open(fp, "rb") as f:
            if f.read(4) == b"CRID":
                crid_files.append(fp)

    os.makedirs(os.path.join(HOT_EXT, "criware_usm"), exist_ok=True)
    t0 = time.time()
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        clib_path = _build_usm_decrypt_so(td)
        with ProcessPoolExecutor(max_workers=16) as ex:
            results = [r for r in ex.map(demux_crid_worker, [(fp, clib_path) for fp in crid_files], chunksize=4) if r]
    dt = time.time() - t0

    tot_streams = sum(len(r["streams"]) for r in results)
    tot_ivf = sum(1 for r in results for s in r["streams"] if s["file"].endswith(".ivf"))
    tot_hca = sum(1 for r in results for s in r["streams"] if s["file"].endswith(".hca"))
    tot_bytes = sum(s["size"] for r in results for s in r["streams"])
    named_videos = [r["original_name"] for r in results if r["original_name"]]

    summary = {
        "total_usm_bundles": len(results),
        "total_demuxed_streams": tot_streams,
        "total_ivf_video_streams": tot_ivf,
        "total_hca_audio_streams": tot_hca,
        "total_demuxed_bytes": tot_bytes,
        "named_videos_count": len(named_videos),
        "sample_named_videos": named_videos[:40],
        "elapsed_sec": round(dt, 3),
        "videos": results,
    }
    with open(os.path.join(HOT_EXT, "criware_usm", "usm_index.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    print(f"  [CRIWARE USM] Demuxed {len(results)} USM videos in {dt:.2f}s -> {tot_ivf} .ivf (VP9 video), {tot_hca} .hca (CRI audio), total {tot_bytes/(1024**3):.2f} GB")
    print(f"  Sample original video names from @UTF: {named_videos[:15]}")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="热更新包多进程解包器")
    parser.add_argument("--platform", choices=["ios"], default="ios", help="目标热更平台 (固定 ios)")
    parser.add_argument("--out-dir", default=None, help="输出目录 (默认 extracted/_hotupdate)")
    parser.add_argument("--phases", default="1", help="要运行的阶段，逗号分隔 (1=元数据/脚本/同步, 2=UnityFS索引, 3=Wwise音频, 4=CRIWARE视频)")
    parser.add_argument("--with-disasm", action="store_true", help="额外生成 lua_disasm/*.asm 与 hybridclr_dhe/*.bsjb 中间文件")
    args = parser.parse_args()

    HOT_RES = os.path.join(PROJECT_ROOT, "hotupdate/.res")
    HOT_EXT = os.path.join(PROJECT_ROOT, args.out_dir or "extracted/_hotupdate")
    os.environ["PROMILIA_HOT_RES"] = HOT_RES
    os.environ["PROMILIA_HOT_EXT"] = HOT_EXT
    os.makedirs(HOT_EXT, exist_ok=True)
    phases = {p.strip() for p in args.phases.split(",") if p.strip()}
    print(f"[Unpack] platform={args.platform} HOT_RES={HOT_RES} HOT_EXT={HOT_EXT} phases={sorted(phases)}")

    t_all = time.time()
    if "1" in phases:
        run_phase1_metadata_and_scripts(with_disasm=args.with_disasm)
    if "2" in phases:
        run_phase2_unityfs_index()
    if "3" in phases:
        run_phase3_wwise_streaming()
    if "4" in phases:
        run_phase4_criware_usm()
    print(f"\n=== REQUESTED PHASES COMPLETED IN {time.time() - t_all:.2f}s ===")
