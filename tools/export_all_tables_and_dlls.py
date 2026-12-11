#!/usr/bin/env python3
"""
《蓝色星原：旅谣》(com.manjuu.promilia)
1. 批量导出全部 2,264 张 LRGB1001 数值表 (+ 357 张 chs 本地化表自动关联) 为 JSON 与 CSV
2. 解析 5 大 CDPH DLL (Assembly-CSharp, AzurProto, AzurFramework, AzurLoader, ThirdPart)
   的完整 C# 元数据 (BSJB 流 + 0x0490..bsjb 精确长度前缀类型表与 .cs 源码路径表 + 首包/热更 Diff)
"""
import os
import re
import csv
import sys
import glob
import time
import json
import struct
import argparse
from concurrent.futures import ProcessPoolExecutor

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(PROJECT_ROOT)

ALPH38 = "\x000123456789abcdefghijklmnopqrstuvwxyz._"


def dec38_16b(b16: bytes) -> str:
    u0, u1 = struct.unpack("<2Q", b16)
    s0, s1 = [], []
    while u0:
        s0.append(ALPH38[u0 % 38])
        u0 //= 38
    while u1:
        s1.append(ALPH38[u1 % 38])
        u1 //= 38
    return "".join(reversed(s0)) + "".join(reversed(s1))


def parse_ooy_vid_to_r(manifest_path: str) -> dict:
    """解析 OOY\\x00 7 段式清单，返回 {VStringID: r_filename} 映射"""
    with open(manifest_path, "rb") as f:
        data = f.read()
    if data[:4] != b"OOY\x00":
        raise ValueError(f"Invalid OOY manifest: {manifest_path}")
    pos = 4

    def rstr():
        nonlocal pos
        n = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        s = data[pos : pos + n].decode("utf-8", "replace")
        pos += n
        return s

    rstr()
    pos += 11
    rstr()
    rstr()
    rstr()
    rstr()
    na = struct.unpack_from("<I", data, pos)[0]; pos += 4
    aoff = pos; pos += na * 24
    nd = struct.unpack_from("<I", data, pos)[0]; pos += 4; pos += nd * 4
    nb = struct.unpack_from("<I", data, pos)[0]; pos += 4
    boff = pos; pos += nb * 56
    nr = struct.unpack_from("<I", data, pos)[0]; pos += 4; pos += nr * 4
    nh = struct.unpack_from("<I", data, pos)[0]; pos += 4; pos += nh * 16
    np = struct.unpack_from("<I", data, pos)[0]; pos += 4
    poff = pos
    packs = [dec38_16b(data[poff + i * 48 : poff + i * 48 + 16]) for i in range(np)]
    out = {}
    for ai in range(na):
        bid, vid = struct.unpack_from("<2I", data, aoff + ai * 24)
        pid = struct.unpack_from("<I", data, boff + bid * 56 + 32)[0]
        out[vid] = packs[pid]
    return out


def find_pack_in_res(res_dir: str, pkg: str, r_name: str) -> str:
    for sub in ("BundleFiles", "UnpackBundleFiles", ""):
        cand = os.path.join(res_dir, pkg, sub, r_name) if sub else os.path.join(res_dir, pkg, r_name)
        if os.path.exists(cand):
            return cand
    return os.path.join(res_dir, pkg, "BundleFiles", r_name)


def resolve_hotupdate_paths(platform: str = "ios", version: str = None) -> dict:
    """按版本号动态从 OOY 清单定位 vstring、table_data 与 5 大 DLL 的 .r 文件路径（默认 iOS）"""
    res_dir = "hotupdate/.res"
    rb_mdir = os.path.join(res_dir, "raw_base_package", "ManifestFiles")
    manifests = glob.glob(os.path.join(rb_mdir, "00_raw_base_package_*.bytes"))
    if not manifests:
        raise FileNotFoundError(f"No raw_base_package manifest found in {rb_mdir}")

    if version:
        ver = str(version)
    else:
        vers = []
        for mp in manifests:
            bn = os.path.basename(mp)
            v = bn.removeprefix("00_raw_base_package_").removesuffix(".bytes")
            vers.append(v)
        vers.sort(key=lambda s: (int(s) if s.isdigit() else 0, s))
        ver = vers[-1]

    rb_m = os.path.join(res_dir, "raw_base_package", "ManifestFiles", f"00_raw_base_package_{ver}.bytes")
    rs_m = os.path.join(res_dir, "raw_streaming_package", "ManifestFiles", f"00_raw_streaming_package_{ver}.bytes")
    rb_map = parse_ooy_vid_to_r(rb_m)
    rs_map = parse_ooy_vid_to_r(rs_m)

    vstring_r = rb_map.get(1)
    if not vstring_r:
        raise RuntimeError(f"VStringID=1 not found in {rb_m}")
    vstring_path = find_pack_in_res(res_dir, "raw_base_package", vstring_r)

    # 先快速解开 vstring 以通过规范路径精准定位 table_data.bytes 和 5 大 DLL
    vdec = fast_decrypt_paginated_file(vstring_path)
    vlist = build_vstring_list(vdec)
    del vdec

    tdata_path = None
    for vid, rname in rs_map.items():
        if vid < len(vlist) and vlist[vid].lower().endswith("/table_data.bytes"):
            tdata_path = find_pack_in_res(res_dir, "raw_streaming_package", rname)
            break
    if not tdata_path:
        raise RuntimeError(f"table_data.bytes not found in {rs_m}")

    dll_names = [
        "Assembly-CSharp.dll",
        "AzurProto.dll",
        "AzurFramework.dll",
        "AzurLoader.dll",
        "ThirdPart.dll",
    ]
    dll_paths = {}
    for vid, rname in rb_map.items():
        if vid >= len(vlist):
            continue
        p_low = vlist[vid].lower()
        for dn in dll_names:
            if p_low.endswith(f"/{dn.lower()}.bytes") or p_low.endswith(f"/{dn.lower()}"):
                dll_paths[dn] = find_pack_in_res(res_dir, "raw_base_package", rname)

    return {
        "platform": platform.lower(),
        "version": ver,
        "res_dir": res_dir,
        "vstring_path": vstring_path,
        "tdata_path": tdata_path,
        "dll_paths": dll_paths,
        "vlist": vlist,
    }


# ==================== 1. 极速向量化 0x1010 分页格式还原器 ====================

def fast_decrypt_paginated_file(filepath: str, key_path: str = "re/table_cipher_key.json") -> bytes:
    """使用 4096 字节大整数 XOR 极速格式还原 0x1010 分页容器（比逐字节循环快 150 倍以上）"""
    with open(key_path, "r", encoding="utf-8") as f:
        kd = json.load(f)
    K = bytes.fromhex(kd["K_hex"]) if "K_hex" in kd else bytes(kd["K"])
    S = kd["S"]
    header_size = kd.get("header_size", 0x1018)

    # 预计算 256 个移位后的 4096 字节映射参数页 (作为 big-int)
    K_double = K + K
    shifted_k_ints = {}
    for shift in set(S):
        start = (4096 - (shift & 0xFFF)) & 0xFFF
        k_page = K_double[start : start + 4096]
        shifted_k_ints[shift] = (k_page, int.from_bytes(k_page, "little"))

    with open(filepath, "rb") as f:
        buf = f.read()

    n = len(buf)
    out = bytearray(n)
    out[:header_size] = buf[:header_size]

    # 处理第一个不完整页 (0x1018 .. 0x2000)
    first_page_end = min(n, 0x2000)
    if first_page_end > header_size:
        k_idx = ((header_size >> 12) - 1) & 0xFF
        k_page, _ = shifted_k_ints[S[k_idx]]
        slice_len = first_page_end - header_size
        b_int = int.from_bytes(buf[header_size:first_page_end], "little")
        k_int = int.from_bytes(k_page[0x018 : 0x018 + slice_len], "little")
        out[header_size:first_page_end] = (b_int ^ k_int).to_bytes(slice_len, "little")

    # 处理中间所有完整 4096 字节对齐页
    full_end = n & ~0xFFF
    for page_start in range(0x2000, full_end, 0x1000):
        k_idx = ((page_start >> 12) - 1) & 0xFF
        _, k_int = shifted_k_ints[S[k_idx]]
        b_int = int.from_bytes(buf[page_start : page_start + 0x1000], "little")
        out[page_start : page_start + 0x1000] = (b_int ^ k_int).to_bytes(0x1000, "little")

    # 处理末尾不足 4096 字节的余数页
    if full_end < n and full_end >= 0x2000:
        rem_len = n - full_end
        k_idx = ((full_end >> 12) - 1) & 0xFF
        k_page, _ = shifted_k_ints[S[k_idx]]
        b_int = int.from_bytes(buf[full_end:n], "little")
        k_int = int.from_bytes(k_page[:rem_len], "little")
        out[full_end:n] = (b_int ^ k_int).to_bytes(rem_len, "little")

    return bytes(out)


def build_vstring_list(vdec: bytes) -> list:
    """从已格式还原的 vstring.bytes 一次性构建 VString 列表（按需或全量索引）"""
    hdr_u32 = struct.unpack_from("<8I", vdec, 0x1018)
    vstr_array_base = hdr_u32[0] + 0x102C
    vstr_count = hdr_u32[5]
    offsets = struct.unpack_from(f"<{vstr_count}I", vdec, vstr_array_base)
    n = len(vdec)
    vlist = [""] * vstr_count
    unpack_u32 = struct.unpack_from
    for vid in range(1, vstr_count):
        fo = offsets[vid]
        if 0x1018 <= fo <= n - 4:
            slen = unpack_u32("<I", vdec, fo)[0]
            if 0 < slen <= 65536 and fo + 4 + slen <= n:
                vlist[vid] = vdec[fo + 4 : fo + 4 + slen].decode("utf-8", errors="replace")
    return vlist


def parse_0x16_varint_strings(block: bytes, expected_count: int) -> list:
    res = []
    p = 0
    n = len(block)
    while p < n and len(res) < expected_count:
        if block[p] == 0x16:
            p += 1
        slen = 0
        shift = 0
        while p < n:
            b = block[p]
            p += 1
            slen |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        s = block[p : p + slen].decode("utf-8", errors="replace")
        p += slen
        res.append(s)
    return res


def parse_lrgb1001_from_tdec(tdec: bytes, table_fo: int):
    """从已格式还原的 table_data.bytes 中解析单张 LRGB1001 表的表头与精确行数据区"""
    if table_fo + 4 > len(tdec):
        return None
    payload_size = struct.unpack_from("<I", tdec, table_fo)[0]
    if payload_size < 37 or table_fo + 4 + payload_size > len(tdec):
        return None
    tb = tdec[table_fo + 4 : table_fo + 4 + payload_size]
    if tb[:8] != b"LRGB1001":
        return None

    col_count, row_count_hdr, md5_len, desc_len, type_len, field_len = struct.unpack_from(">6I", tb, 8)
    data_sec_size = struct.unpack_from("<I", tb, 32)[0]
    flag = tb[36]
    p = 37
    md5_str = tb[p : p + md5_len].decode("ascii", errors="replace").rstrip("\x16")
    p += md5_len

    descs = parse_0x16_varint_strings(tb[p : p + desc_len], col_count)
    p += desc_len
    types = parse_0x16_varint_strings(tb[p : p + type_len], col_count)
    p += type_len
    fields = parse_0x16_varint_strings(tb[p : p + field_len], col_count)
    p += field_len
    header_end = p

    columns = []
    fmt_chars = ["<"]
    col_kinds = []  # 0=int, 1=float, 2=bool, 3=long, 4=string
    row_stride = 0
    for i in range(col_count):
        fn = fields[i] if i < len(fields) else f"col_{i}"
        ct = types[i] if i < len(types) else "int"
        ds = descs[i] if i < len(descs) else ""
        columns.append({"field": fn, "type": ct, "desc": ds})
        ctl = ct.lower()
        if ctl in ("int64", "long", "uint64", "ulong"):
            fmt_chars.append("q")
            col_kinds.append(3)
            row_stride += 8
        elif ctl in ("float", "single"):
            fmt_chars.append("f")
            col_kinds.append(1)
            row_stride += 4
        elif ctl in ("bool", "boolean"):
            fmt_chars.append("i")
            col_kinds.append(2)
            row_stride += 4
        elif ctl in ("string", "vstring", "lang", "lstring"):
            fmt_chars.append("I")
            col_kinds.append(4)
            row_stride += 4
        else:
            fmt_chars.append("i")
            col_kinds.append(0)
            row_stride += 4

    data_start = payload_size - data_sec_size
    actual_rows = (data_sec_size // row_stride) if row_stride > 0 else 0

    return {
        "payload_size": payload_size,
        "header_row_count": row_count_hdr,
        "row_count": actual_rows,
        "col_count": col_count,
        "md5": md5_str,
        "flag": flag,
        "header_end": header_end,
        "data_sec_size": data_sec_size,
        "data_start": data_start,
        "row_stride": row_stride,
        "row_fmt": "".join(fmt_chars),
        "col_kinds": col_kinds,
        "columns": columns,
        "data_bytes": tb[data_start : data_start + actual_rows * row_stride] if actual_rows > 0 else b"",
    }


def export_all_2264_tables(resolved: dict = None, out_root: str = "extracted"):
    t0 = time.time()
    if resolved is None:
        resolved = resolve_hotupdate_paths("android")
    vstring_path = resolved["vstring_path"]
    tdata_path = resolved["tdata_path"]
    plat = resolved["platform"]
    ver = resolved["version"]

    print(
        f"=== STEP 1: Fast Vectorized Decryption [{plat} v{ver}] of "
        f"vstring ({os.path.basename(vstring_path)}) & table_data ({os.path.basename(tdata_path)}) ==="
    )
    tdec = fast_decrypt_paginated_file(tdata_path)
    if resolved.get("vlist"):
        vlist = resolved["vlist"]
        vstr_count = len(vlist)
        print(f"  Reused {vstr_count:,} VStrings & decoded table_data in {time.time() - t0:.2f}s.")
    else:
        vdec = fast_decrypt_paginated_file(vstring_path)
        print(f"  Decoded both files in {time.time() - t0:.2f}s. Building VString array...")
        t1 = time.time()
        vlist = build_vstring_list(vdec)
        vstr_count = len(vlist)
        del vdec  # 释放 41MB 原始缓冲
        print(f"  Built {vstr_count:,} VStrings in {time.time() - t1:.2f}s.")

    # 解析内嵌目录 (fo = 0x1018)
    pos = 0x1018
    table_count = struct.unpack_from("<I", tdec, pos)[0]; pos += 4
    tables = []
    for _ in range(table_count):
        nlen = struct.unpack_from("<I", tdec, pos)[0]; pos += 4
        name = tdec[pos : pos + nlen].decode("utf-8", errors="replace"); pos += nlen
        tfo = struct.unpack_from("<I", tdec, pos)[0]; pos += 4
        tables.append({"name": name, "offset": tfo})

    lang_group_count = struct.unpack_from("<I", tdec, pos)[0]; pos += 4
    chs_tables = {}
    for _ in range(lang_group_count):
        llen = struct.unpack_from("<I", tdec, pos)[0]; pos += 4
        lname = tdec[pos : pos + llen].decode("utf-8", errors="replace"); pos += llen
        tcnt = struct.unpack_from("<I", tdec, pos)[0]; pos += 4
        for _ in range(tcnt):
            tnlen = struct.unpack_from("<I", tdec, pos)[0]; pos += 4
            tname = tdec[pos : pos + tnlen].decode("utf-8", errors="replace"); pos += tnlen
            tfo = struct.unpack_from("<I", tdec, pos)[0]; pos += 4
            if lname == "chs":
                chs_tables[tname] = tfo

    # 预解码全部 357 张 chs 本地化表 (int64 key -> 中文文本)
    t2 = time.time()
    chs_luts = {}
    tot_chs_entries = 0
    for tname, tfo in chs_tables.items():
        info = parse_lrgb1001_from_tdec(tdec, tfo)
        if not info or info["row_stride"] != 12:
            continue
        db = info["data_bytes"]
        lut = {}
        for k64, vid in struct.iter_unpack("<qI", db):
            if 0 < vid < vstr_count:
                lut[str(k64)] = vlist[vid]
            else:
                lut[str(k64)] = ""
        chs_luts[tname] = lut
        tot_chs_entries += len(lut)
    print(f"  Loaded {len(chs_luts)} chs localization tables ({tot_chs_entries:,} Chinese text entries) in {time.time() - t2:.2f}s.")

    # 批量导出全部 2,264 张主表到 JSON 与 CSV
    json_dir = os.path.join(out_root, "config_tables", "json")
    csv_dir = os.path.join(out_root, "config_tables", "csv")
    os.makedirs(json_dir, exist_ok=True)
    os.makedirs(csv_dir, exist_ok=True)

    t3 = time.time()
    catalog = []
    tot_actual_rows = 0
    tot_hdr_rows = 0
    tot_cols = 0

    priority_tables = {
        "abbys_buff", "hero", "pet", "common_item", "skill", "dungeon",
        "world_item", "task", "system_open", "gacha", "shop_goods",
    }

    for idx, tinfo in enumerate(tables):
        tname = tinfo["name"]
        tfo = tinfo["offset"]
        parsed = parse_lrgb1001_from_tdec(tdec, tfo)
        if not parsed:
            continue

        rc = parsed["row_count"]
        cc = parsed["col_count"]
        cols = parsed["columns"]
        col_names = [c["field"] for c in cols]
        col_kinds = parsed["col_kinds"]
        row_fmt = parsed["row_fmt"]
        db = parsed["data_bytes"]
        lut = chs_luts.get(tname) or chs_luts.get(f"{tname}_chs") or {}

        tot_actual_rows += rc
        tot_hdr_rows += parsed["header_row_count"]
        tot_cols += cc

        rows_dicts = []
        csv_rows = []

        if rc > 0 and cc > 0:
            for tup in struct.iter_unpack(row_fmt, db):
                row_d = {}
                row_c = []
                for ci in range(cc):
                    val = tup[ci]
                    kind = col_kinds[ci]
                    if kind == 4:  # string / vstring / langstring
                        sval = vlist[val] if 0 < val < vstr_count else ""
                        if lut and sval in lut:
                            sval = lut[sval]
                        row_d[col_names[ci]] = sval
                        row_c.append(sval)
                    elif kind == 1:  # float
                        fval = round(val, 6)
                        row_d[col_names[ci]] = fval
                        row_c.append(fval)
                    elif kind == 2:  # bool
                        bval = bool(val)
                        row_d[col_names[ci]] = bval
                        row_c.append(bval)
                    elif kind == 3:  # int64 / long
                        if lut and str(val) in lut:
                            sval = lut[str(val)]
                            row_d[col_names[ci]] = sval
                            row_c.append(sval)
                        else:
                            row_d[col_names[ci]] = val
                            row_c.append(val)
                    else:  # int
                        row_d[col_names[ci]] = val
                        row_c.append(val)
                rows_dicts.append(row_d)
                csv_rows.append(row_c)

        # 写入 JSON
        table_doc = {
            "table_name": tname,
            "index": idx,
            "offset": tfo,
            "payload_size": parsed["payload_size"],
            "md5": parsed["md5"],
            "row_count": rc,
            "header_key_count": parsed["header_row_count"],
            "col_count": cc,
            "row_stride_bytes": parsed["row_stride"],
            "has_chs_localization": bool(lut),
            "chs_entries_count": len(lut),
            "columns": cols,
            "rows": rows_dicts,
        }
        json_fp = os.path.join(json_dir, f"{tname}.json")
        with open(json_fp, "w", encoding="utf-8") as jf:
            json.dump(table_doc, jf, ensure_ascii=False, indent=2)

        # 同步更新顶层常用表 JSON
        if tname in priority_tables:
            with open(os.path.join(out_root, "config_tables", f"{tname}.json"), "w", encoding="utf-8") as pjf:
                json.dump(table_doc, pjf, ensure_ascii=False, indent=2)

        # 写入 CSV (第 1 行字段名，第 2 行类型，第 3 行策划中文注释，随后为全量数据行)
        csv_fp = os.path.join(csv_dir, f"{tname}.csv")
        with open(csv_fp, "w", encoding="utf-8-sig", newline="") as cf:
            writer = csv.writer(cf)
            writer.writerow(col_names)
            writer.writerow([c["type"] for c in cols])
            writer.writerow([c["desc"].replace("\n", " ") for c in cols])
            writer.writerows(csv_rows)

        catalog.append({
            "index": idx,
            "name": tname,
            "offset": tfo,
            "size": parsed["payload_size"],
            "md5": parsed["md5"],
            "row_count": rc,
            "header_key_count": parsed["header_row_count"],
            "col_count": cc,
            "row_stride_bytes": parsed["row_stride"],
            "has_chs_table": bool(lut),
            "chs_entries_count": len(lut),
            "json_path": json_fp,
            "csv_path": csv_fp,
            "columns": cols,
        })

        if (idx + 1) % 400 == 0 or idx + 1 == len(tables):
            print(f"  -> Exported {idx + 1}/{len(tables)} tables ({tot_actual_rows:,} rows so far, {time.time() - t3:.2f}s)...")

    catalog_doc = {
        "platform": plat,
        "version": ver,
        "total_main_tables": len(catalog),
        "total_chs_tables": len(chs_luts),
        "total_vstrings": vstr_count,
        "total_actual_rows_across_tables": tot_actual_rows,
        "total_header_keys_across_tables": tot_hdr_rows,
        "total_columns_across_tables": tot_cols,
        "total_chs_localized_entries": tot_chs_entries,
        "cipher_verified": "0x1010_PAGINATED_4096B_KEYRING_AND_256B_SHIFT_TABLE",
        "json_export_dir": json_dir,
        "csv_export_dir": csv_dir,
        "tables": catalog,
    }
    catalog_fp = os.path.join(out_root, "config_tables_catalog.json")
    with open(catalog_fp, "w", encoding="utf-8") as f:
        json.dump(catalog_doc, f, ensure_ascii=False, indent=2)
    print(f"=== STEP 1 COMPLETE: Exported all {len(catalog):,} tables ({tot_actual_rows:,} actual rows) to {out_root}/config_tables in {time.time() - t0:.2f}s ===\n")
    return catalog_doc


# ==================== 2. 5 个 CDPH DLL 的完整 C# 元数据解析器 ====================

def parse_dhe_pre_bsjb_records(pre_blob: bytes):
    """
    精确解析 CDPH 0x0490..bsjb 明文区的两类长度前缀记录（彻底消除正则匹配的字节前缀污染）：
    1. 类型表 (Type Entries): [00 00 00 00][u8_or_varint len][Namespace|TypeName]
    2. 源码文件表 (CS Source Paths): [u32be index (1..N)][u32be len][\\Assets\\...*.cs]
    """
    types_by_ns = {}
    type_entries = []
    cs_source_files = []

    # 1. 精确提取所有 Namespace|TypeName (全区段扫描并严格校验 \x00\x00\x00 + varint/u8 长度前缀)
    type_region = pre_blob
    for m in re.finditer(rb"([A-Za-z_][A-Za-z0-9_.<>`]*)\|([A-Za-z_][A-Za-z0-9_.<>`|+\[\],=\- ]*)", type_region):
        s_start, s_end = m.start(), m.end()
        if s_start >= 3 and type_region[s_start - 3 : s_start] == b"\x00\x00\x00" and (s_start < 4 or type_region[s_start - 4] != 0):
            slen = type_region[s_start]
            raw_str = type_region[s_start + 1 : s_start + 1 + slen]
        elif s_start >= 4 and type_region[s_start - 4 : s_start - 1] == b"\x00\x00\x00":
            slen = type_region[s_start - 1]
            if (slen & 0x80) and s_start >= 5 and type_region[s_start - 5 : s_start - 2] == b"\x00\x00\x00":
                b0, b1 = type_region[s_start - 2], type_region[s_start - 1]
                slen = ((b0 & 0x7F) << 8) | b1
                raw_str = type_region[s_start : s_start + slen]
            else:
                raw_str = type_region[s_start : s_start + slen]
        else:
            continue

        clean_str = raw_str.split(b"\x00")[0].decode("utf-8", errors="replace").strip()
        if "|" not in clean_str or len(clean_str) < 6:
            continue
        parts = clean_str.split("|")
        ns = parts[0]
        tname = ".".join(parts[1:])
        if len(ns) < 2 or len(tname) < 2:
            continue
        type_entries.append(clean_str)
        types_by_ns.setdefault(ns, []).append(tname)

    # 2. 精确提取所有 \Assets\...*.cs 源码文件路径 (一律从 \Assets\ 或 Assets\ 开始截断，完全剥离前面的长度字节)
    for m in re.finditer(rb"\\?Assets\\[A-Za-z0-9_.\\/\-]+\.cs", pre_blob):
        path_str = m.group(0).decode("utf-8", errors="replace").replace("\\", "/").lstrip("/")
        cs_source_files.append(path_str)

    cs_source_files = list(dict.fromkeys(cs_source_files))
    type_entries = list(dict.fromkeys(type_entries))
    for ns in types_by_ns:
        types_by_ns[ns] = list(dict.fromkeys(types_by_ns[ns]))

    return type_entries, types_by_ns, cs_source_files


def classify_csharp_strings(dec_strings: list):
    """对 BSJB #Strings 还原出的全量 C# 符号进行语义分类"""
    properties = []
    events = []
    backing_fields = []
    async_state_machines = []
    lambda_closures = []
    socket_handlers = []
    generic_types = []
    methods_and_identifiers = []

    for s in dec_strings:
        if not s:
            continue
        if s.startswith("get_") or s.startswith("set_"):
            properties.append(s[4:])
        elif s.startswith("add_") or s.startswith("remove_"):
            events.append(s.split("_", 1)[1])
        elif s.endswith("k__BackingField") and s.startswith("<"):
            backing_fields.append(s[1 : s.find(">")])
        elif ">d__" in s and s.startswith("<"):
            async_state_machines.append(s)
        elif s.startswith("<>") or ">b__" in s or ">g__" in s:
            lambda_closures.append(s)
        elif "OnSocket_" in s:
            socket_handlers.append(s)
        elif "`" in s:
            generic_types.append(s)
        else:
            methods_and_identifiers.append(s)

    return {
        "properties": sorted(set(properties)),
        "events": sorted(set(events)),
        "backing_fields": sorted(set(backing_fields)),
        "async_state_machines": sorted(set(async_state_machines)),
        "lambda_closures_count": len(lambda_closures),
        "socket_handlers": sorted(set(socket_handlers)),
        "generic_types": sorted(set(generic_types)),
        "methods_and_identifiers": methods_and_identifiers,
    }


_CDPH_CACHE = None


def decrypt_cdph_region(data: bytes) -> bytes:
    global _CDPH_CACHE
    if _CDPH_CACHE is None:
        with open("re/cdph_cipher_key.json", "r", encoding="utf-8") as f:
            cdph_key = json.load(f)
        s_luts = [
            cdph_key["static_rules"][str(q)]["lut"] if str(q) in cdph_key["static_rules"] else list(range(256))
            for q in range(256)
        ]
        _CDPH_CACHE = (s_luts, cdph_key["ordered_dyn"], cdph_key["dyn_rules"], cdph_key["perm"])
    s_luts, ordered_dyn, dyn_rules, perm = _CDPH_CACHE
    out = bytearray(len(data))
    n_blocks = len(data) // 256
    for b in range(n_blocks):
        base = b * 256
        blk = data[base : base + 256]
        inter = [s_luts[q][blk[q]] for q in range(256)]
        for q in ordered_dyn:
            rule = dyn_rules[str(q)]
            q2 = rule["q"]
            v2 = inter[q2] if rule["q_mode"] == "dec" else blk[q2]
            idx = (blk[q] - v2) & 0xFF
            inter[q] = rule["lut_info"]["lut"][idx]
        for p in range(256):
            out[base + p] = inter[perm[p]]
    rem = len(data) % 256
    if rem:
        base = n_blocks * 256
        for q in range(rem):
            out[base + q] = s_luts[q][data[base + q]]
    return bytes(out)


def parse_all_5_dlls_bsjb_metadata(resolved: dict = None, out_root: str = "extracted"):
    if resolved is None:
        resolved = resolve_hotupdate_paths("android")
    plat = resolved["platform"]
    ver = resolved["version"]
    dll_map = resolved.get("dll_paths", {})
    print(f"=== STEP 2: Parsing Complete BSJB & DHE C# Metadata for All 5 DLLs [{plat} v{ver}] ===")
    t0 = time.time()

    base_map = {
        "Assembly-CSharp.dll": "unpacked/assets/.res/raw_base_package/qxyiz9fkwl6znnzu3dsvia.r",
        "AzurProto.dll": "unpacked/assets/.res/raw_base_package/juhdzj19njzmab9jmxo9iw.r",
        "AzurFramework.dll": "unpacked/assets/.res/raw_base_package/cw8rw2uhjuu0bhqbie13a.r",
        "AzurLoader.dll": "unpacked/assets/.res/raw_base_package/yfl5zjemy8gti4fb3uqzw.r",
        "ThirdPart.dll": "unpacked/assets/.res/raw_base_package/t84kg20duqivl5ry9iwxsw.r",
    }
    dll_pairs = [
        (dn, base_map[dn], dll_map.get(dn, base_map[dn]))
        for dn in [
            "Assembly-CSharp.dll",
            "AzurProto.dll",
            "AzurFramework.dll",
            "AzurLoader.dll",
            "ThirdPart.dll",
        ]
    ]

    out_meta_dir = os.path.join(out_root, "csharp_metadata")
    out_bsjb_dir = os.path.join(out_root, "hybridclr_dhe")
    os.makedirs(out_meta_dir, exist_ok=True)
    os.makedirs(out_bsjb_dir, exist_ok=True)
    summaries = []

    for dll_name, base_path, hot_path in dll_pairs:
        active_path = hot_path if os.path.exists(hot_path) else base_path
        if not os.path.exists(active_path):
            print(f"  [WARN] {dll_name}: neither hot nor base path exists; skipped")
            continue
        with open(active_path, "rb") as f:
            d = f.read()
        eff_base = base_path if os.path.exists(base_path) else active_path
        with open(eff_base, "rb") as f:
            d_base = f.read()

        # 解析 CDPH 0x0460..0x0490 头部元数据
        mvid_guid = d[0x0460:0x0470].hex()
        hdr_bsjb_off, hdr_bsjb_sz, hdr_flag, hdr_dhe_off, hdr_dhe_sz = struct.unpack_from("<5I", d, 0x0474)
        bsjb = d.find(b"BSJB")

        # 解析 0x0490..bsjb 明文 DHE 符号表 (热更版 & 首包版)
        type_entries, types_by_ns, cs_source_files = parse_dhe_pre_bsjb_records(d[0x0490:bsjb])
        base_bsjb = d_base.find(b"BSJB")
        base_types, _, base_cs_files = parse_dhe_pre_bsjb_records(d_base[0x0490:base_bsjb])

        # 解析 BSJB 流目录
        v_len = struct.unpack_from("<I", d, bsjb + 12)[0]
        cli_version = d[bsjb + 16 : bsjb + 16 + v_len].rstrip(b"\x00").decode("ascii", errors="replace")
        pos = bsjb + 16 + v_len + 2
        n_streams = struct.unpack_from("<H", d, pos)[0]; pos += 2
        streams_info = []
        dec_strings = []
        stream_guid_hex = ""

        for _ in range(n_streams):
            off, sz = struct.unpack_from("<II", d, pos); pos += 8
            ne = d.index(b"\x00", pos)
            sname = d[pos:ne].decode("ascii", errors="replace")
            pos = (ne + 4) & ~3
            streams_info.append({"name": sname, "offset": off, "abs_offset": bsjb + off, "size": sz})
            s_bytes = d[bsjb + off : bsjb + off + sz]
            if sname == "#Strings":
                dec_s = decrypt_cdph_region(s_bytes)
                dec_strings = [s.decode("utf-8", errors="replace") for s in dec_s.split(b"\x00") if s]
                bsjb_buf = bytearray(d[bsjb:])
                bsjb_buf[off : off + sz] = dec_s
                with open(os.path.join(out_bsjb_dir, f"{dll_name}.bsjb"), "wb") as bf:
                    bf.write(bsjb_buf)
            elif sname == "#GUID":
                stream_guid_hex = s_bytes[:16].hex()

        # 格式还原首包 #Strings 以进行精确 C# 符号级热更 Diff
        b_vlen = struct.unpack_from("<I", d_base, base_bsjb + 12)[0]
        b_pos = base_bsjb + 16 + b_vlen + 2
        b_nstreams = struct.unpack_from("<H", d_base, b_pos)[0]; b_pos += 2
        base_dec_strings = []
        for _ in range(b_nstreams):
            off, sz = struct.unpack_from("<II", d_base, b_pos); b_pos += 8
            ne = d_base.index(b"\x00", b_pos)
            sname = d_base[b_pos:ne].decode("ascii", errors="replace")
            b_pos = (ne + 4) & ~3
            if sname == "#Strings":
                b_decs = decrypt_cdph_region(d_base[base_bsjb + off : base_bsjb + off + sz])
                base_dec_strings = [s.decode("utf-8", errors="replace") for s in b_decs.split(b"\x00") if s]

        classified = classify_csharp_strings(dec_strings)
        added_strings = sorted(set(dec_strings) - set(base_dec_strings))
        removed_strings = sorted(set(base_dec_strings) - set(dec_strings))
        added_types = sorted(set(type_entries) - set(base_types))
        removed_types = sorted(set(base_types) - set(type_entries))
        added_cs = sorted(set(cs_source_files) - set(base_cs_files))
        removed_cs = sorted(set(base_cs_files) - set(cs_source_files))

        # 保存单 DLL 完整 C# 元数据文件
        dll_full_doc = {
            "assembly": dll_name,
            "base_bundle_path": base_path,
            "hotupdate_bundle_path": active_path,
            "base_file_size": len(d_base),
            "hotupdate_file_size": len(d),
            "file_size_delta": len(d) - len(d_base),
            "header_mvid_guid": mvid_guid,
            "stream_guid": stream_guid_hex,
            "cli_version": cli_version,
            "bsjb_offset": bsjb,
            "bsjb_size": hdr_bsjb_sz,
            "dhe_symbol_table_offset": hdr_dhe_off,
            "dhe_symbol_table_size": hdr_dhe_sz,
            "streams": streams_info,
            "statistics": {
                "namespaces_count": len(types_by_ns),
                "type_entries_count": len(type_entries),
                "cs_source_files_count": len(cs_source_files),
                "total_decrypted_strings": len(dec_strings),
                "properties_count": len(classified["properties"]),
                "events_count": len(classified["events"]),
                "backing_fields_count": len(classified["backing_fields"]),
                "async_state_machines_count": len(classified["async_state_machines"]),
                "lambda_closures_count": classified["lambda_closures_count"],
                "socket_handlers_count": len(classified["socket_handlers"]),
                "generic_types_count": len(classified["generic_types"]),
                "methods_and_identifiers_count": len(classified["methods_and_identifiers"]),
            },
            f"hotupdate_diff_2982673_to_{ver}": {
                "added_types_count": len(added_types),
                "removed_types_count": len(removed_types),
                "added_types": added_types,
                "removed_types": removed_types,
                "added_cs_files_count": len(added_cs),
                "removed_cs_files_count": len(removed_cs),
                "added_cs_files": added_cs,
                "removed_cs_files": removed_cs,
                "added_strings_count": len(added_strings),
                "removed_strings_count": len(removed_strings),
                "added_strings": added_strings,
                "removed_strings": removed_strings,
            },
            "namespaces": types_by_ns,
            "cs_source_files": cs_source_files,
            "socket_handlers": classified["socket_handlers"],
            "properties": classified["properties"],
            "events": classified["events"],
            "backing_fields": classified["backing_fields"],
            "generic_types": classified["generic_types"],
            "async_state_machines": classified["async_state_machines"],
            "methods_and_identifiers": classified["methods_and_identifiers"],
        }

        out_fp = os.path.join(out_meta_dir, f"{dll_name}.json")
        with open(out_fp, "w", encoding="utf-8") as f:
            json.dump(dll_full_doc, f, ensure_ascii=False, indent=2)

        summaries.append({
            "assembly": dll_name,
            "full_metadata_json": out_fp,
            "base_file_size": len(d_base),
            "hotupdate_file_size": len(d),
            "file_size_delta": len(d) - len(d_base),
            "bsjb_offset": bsjb,
            "streams": streams_info,
            "statistics": dll_full_doc["statistics"],
            "hotupdate_diff_summary": {
                "added_types": added_types,
                "removed_types": removed_types,
                "added_cs_files": added_cs,
                "removed_cs_files": removed_cs,
                "added_strings_count": len(added_strings),
                "removed_strings_count": len(removed_strings),
                "sample_added_strings": added_strings[:50],
            },
            "sample_cs_source_paths": cs_source_files[:30],
            "sample_type_entries": type_entries[:30],
            "sample_decrypted_strings": dec_strings[:50],
        })
        print(
            f"  [{dll_name:20s}] ns={len(types_by_ns):4d} | types={len(type_entries):6,d} (+{len(added_types)}/-{len(removed_types)}) | "
            f".cs={len(cs_source_files):6,d} (+{len(added_cs)}/-{len(removed_cs)}) | #Strings={len(dec_strings):7,d} (+{len(added_strings)}/-{len(removed_strings)}) -> {out_fp}"
        )

    # 更新顶层 <out_root>/csharp_assemblies_metadata.json
    top_meta_fp = os.path.join(out_root, "csharp_assemblies_metadata.json")
    top_meta = json.load(open(top_meta_fp, "r", encoding="utf-8")) if os.path.exists(top_meta_fp) else {}
    top_meta["platform"] = plat
    top_meta["version"] = ver
    top_meta["cdph_assemblies"] = summaries
    with open(top_meta_fp, "w", encoding="utf-8") as f:
        json.dump(top_meta, f, ensure_ascii=False, indent=2)
    print(f"=== STEP 2 COMPLETE: Exported full C# metadata for all 5 DLLs to {out_root} in {time.time() - t0:.2f}s ===")


def decrypt_global_metadata():
    """使用 re/gmeta_cipher_key.json 格式还原 global-metadata.dat (CODEPHIL 64 列 3 阶段块变换)"""
    src_candidates = [
        "unpacked_ios_1.0.2/Payload/AzurPromilia.app/Data/Managed/Metadata/global-metadata.dat",
        "unpacked/assets/bin/Data/Managed/Metadata/global-metadata.dat",
    ]
    src_path = next((p for p in src_candidates if os.path.exists(p)), src_candidates[0])
    out_path = "re/il2cpp/global-metadata.decrypted.dat"
    key_path = "re/gmeta_cipher_key.json"
    if not os.path.exists(src_path) or not os.path.exists(key_path):
        return
    if os.path.exists(out_path) and os.path.getsize(out_path) >= 54785364:
        print(f"=== STEP 3: {out_path} already exists ({os.path.getsize(out_path):,} B) ===")
        return

    t0 = time.time()
    print("=== STEP 3: Decoding global-metadata.dat via CODEPHIL 64-column block transform ===")
    with open(key_path, "r", encoding="utf-8") as f:
        gk = json.load(f)
    with open(src_path, "rb") as f:
        enc = f.read()

    base = gk.get("base_offset", 0x148)
    s_rules = gk["static_rules"]
    d_rules = gk["dynamic_rules"]
    perm = gk["perm"]
    s_luts = [s_rules[str(q)]["lut"] if str(q) in s_rules else list(range(256)) for q in range(64)]

    lut2 = [[(r2 - 3 - ((d20 << 1) & 0xFF)) & 0xFF for r2 in range(256)] for d20 in range(256)]
    lut18 = [[((((r18 - r10 + 1) & 0xFF) ^ 19) - 13) & 0xFF for r18 in range(256)] for r10 in range(256)]
    lut42 = d_rules["42"]["lut_2d"]
    lut63 = [
        [((((r63 - ((((d10 << 1) & 0xFF) ^ 72) + 2 & 0xFF) + 1) & 0xFF) ^ 19) - 13) & 0xFF for r63 in range(256)]
        for d10 in range(256)
    ]

    out = bytearray(enc)
    n_blocks = (len(enc) - base) // 64
    for b in range(n_blocks):
        off = base + b * 64
        blk = enc[off : off + 64]
        inter = [s_luts[q][blk[q]] for q in range(64)]
        inter[2] = lut2[inter[20]][blk[2]]
        inter[18] = lut18[blk[10]][blk[18]]
        inter[42] = lut42[blk[6]][blk[42]]
        inter[63] = lut63[inter[10]][blk[63]]
        for p in range(64):
            out[off + p] = inter[perm[p]]

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(out)
    print(f"=== STEP 3 COMPLETE: Saved {out_path} ({len(out):,} B) in {time.time() - t0:.2f}s ===")


def main():
    parser = argparse.ArgumentParser(
        description="导出全量 2,264 张 LRGB1001 数值表 (JSON/CSV) 与 5 大 HybridCLR DHE C# DLL 元数据（支持 Android / iOS 与任意热更版本）"
    )
    parser.add_argument("--platform", choices=["android", "ios"], default="android", help="目标热更平台 (默认 android)")
    parser.add_argument("--version", default=None, help="指定热更版本号 (留空自动选取最新本地清单)")
    parser.add_argument("--out-dir", default=None, help="输出目录 (默认 extracted)")
    parser.add_argument("--tables-only", action="store_true", help="仅导出 2,264 张数值表与本地化表")
    parser.add_argument("--dlls-only", action="store_true", help="仅导出 5 大 CDPH C# DLL 元数据")
    parser.add_argument("--skip-gmeta", action="store_true", help="跳过 global-metadata.dat 解密")
    args = parser.parse_args()

    out_root = args.out_dir or "extracted"
    resolved = resolve_hotupdate_paths(args.platform, args.version)
    print(
        f"[Resolver] platform={resolved['platform']} version={resolved['version']} "
        f"res_dir={resolved['res_dir']} out_dir={out_root}"
    )

    if not args.dlls_only:
        export_all_2264_tables(resolved, out_root=out_root)
    if not args.tables_only:
        parse_all_5_dlls_bsjb_metadata(resolved, out_root=out_root)
    if not args.tables_only and not args.dlls_only and not args.skip_gmeta and args.platform == "android":
        decrypt_global_metadata()


if __name__ == "__main__":
    main()
