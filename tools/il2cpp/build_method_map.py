#!/usr/bin/env python3
"""从明文 global-metadata.dat 与 libil2cpp.so 重建全部 175 个程序集方法映射与三节 16 KB 窗口置换表。

产出（持久化于 re/il2cpp/，脚本可秒级重建）：
  - re/il2cpp/il2cpp_methods.json        : 全量 175 程序集方法映射（按 type/method 与 va 双索引）
  - re/il2cpp/il2cpp_window_partner.json : .rodata / .text / il2cpp 三节 64KB 块 16KB 窗口精确闭式置换表

用法：
  ./re/.venv/bin/python tools/il2cpp/build_method_map.py
"""
import argparse
import bisect
import json
import os
import struct
import sys
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from il2dis import RODATA_VA_START, WINDOW_PERM_8, WINDOW_SECTIONS, resolve_window_phys

META_BASE = 0x150
CODE_DELTA = 0x4000
DATA_REL_RO_START = 0x1A8D93C0
DATA_REL_RO_END = 0x1BB5E8A8
DATA_REL_RO_DELTA = 0x8000
DATA_START = 0x1BB628A8
DATA_END = 0x1CA08B40
DATA_DELTA = 0xC000
RELA_DYN_OFF = 0x1A8C8
RELA_DYN_END = 0x4270B48
CODEGEN_MODULES_VA = 0x1BC32900  # g_CodeGenModules[175] in .data (relocated via .rela.dyn)
CODEGEN_MODULES_COUNT = 175


def va_to_foff(va: int) -> int:
    if 0 <= va < 0x9BC1B64:
        return va
    if 0x9BC5B64 <= va < 0x1A8D53C0:
        return va - CODE_DELTA
    if DATA_REL_RO_START <= va < DATA_REL_RO_END:
        return va - DATA_REL_RO_DELTA
    if DATA_START <= va < DATA_END:
        return va - DATA_DELTA
    return va - CODE_DELTA


def read_va_raw(f, start_va: int, n_bytes: int) -> bytes:
    out = bytearray()
    cur, rem = start_va, n_bytes
    while rem > 0:
        chunk = min(rem, 0x1000 - (cur & 0xFFF))
        res = resolve_window_phys(cur)
        if res is not None:
            fo, mask = res
            f.seek(fo)
            out.extend(b ^ mask for b in f.read(chunk))
        else:
            f.seek(va_to_foff(cur))
            out.extend(f.read(chunk))
        cur += chunk
        rem -= chunk
    return bytes(out)


def load_all_module_method_ptrs(so_path: str) -> dict:
    """单次读取 .rela.dyn，解析 g_CodeGenModules[175] 全部程序集的 methodPointers 映射。"""
    with open(so_path, "rb") as f:
        f.seek(RELA_DYN_OFF)
        raw = f.read(RELA_DYN_END - RELA_DYN_OFF)
        arr = np.frombuffer(raw, dtype=np.dtype([("roff", "<u8"), ("info", "<u8"), ("addend", "<i8")]))
        roffs = arr["roff"]
        adds = arr["addend"]

        def rela_get(va: int):
            i = int(np.searchsorted(roffs, va))
            if i < len(roffs) and int(roffs[i]) == va:
                return int(adds[i])
            return None

        mod_ptrs = {}
        total_ptrs = 0
        for mi in range(CODEGEN_MODULES_COUNT):
            mod_va = rela_get(CODEGEN_MODULES_VA + mi * 8)
            if not mod_va:
                continue
            name_va = rela_get(mod_va)
            if not name_va:
                continue
            name = read_va_raw(f, name_va, 96).split(b"\x00", 1)[0].decode("utf-8", "replace")
            cnt = struct.unpack("<I", read_va_raw(f, mod_va + 8, 4))[0]
            mp_va = rela_get(mod_va + 0x10)
            ptrs = {}
            if cnt > 0 and mp_va:
                i0 = int(np.searchsorted(roffs, mp_va))
                i1 = int(np.searchsorted(roffs, mp_va + cnt * 8))
                for roff, addend in zip(roffs[i0:i1].tolist(), adds[i0:i1].tolist()):
                    if (roff - mp_va) % 8 == 0 and addend > 0:
                        rid = (roff - mp_va) // 8 + 1
                        ptrs[rid] = int(addend)
            mod_ptrs[name] = ptrs
            total_ptrs += len(ptrs)
    print(f"[build_method_map] loaded {len(mod_ptrs)} CodeGenModules, {total_ptrs:,} method pointers from .rela.dyn")
    return mod_ptrs


def parse_metadata_methods(meta_path: str, mod_ptrs: dict) -> list:
    gm = open(meta_path, "rb").read()
    hdr = struct.unpack_from("<66I", gm, META_BASE)
    str_off = META_BASE + hdr[6]
    str_sz = hdr[7]

    def fix_str_idx(raw_idx: int, file_off: int) -> int:
        """纠偏第 42 列偶发 ±1 字节误差：合法字符串索引必满足前一字节为 NUL。"""
        if 0 <= raw_idx < str_sz and (raw_idx == 0 or gm[str_off + raw_idx - 1] == 0):
            return raw_idx
        col = (file_off - 0x148) & 63
        for byte_pos in range(4):
            if ((col + byte_pos) & 63) == 42:
                b = (raw_idx >> (8 * byte_pos)) & 0xFF
                for delta in (-1, 1, -2, 2):
                    nb = (b + delta) & 0xFF
                    cand = (raw_idx & ~(0xFF << (8 * byte_pos))) | (nb << (8 * byte_pos))
                    if 0 <= cand < str_sz and (cand == 0 or gm[str_off + cand - 1] == 0):
                        return cand
        return raw_idx if 0 <= raw_idx < str_sz else 0

    def fix_col42_u32(raw_val: int, file_off: int, predicate):
        if predicate(raw_val):
            return raw_val
        col = (file_off - 0x148) & 63
        for byte_pos in range(4):
            if ((col + byte_pos) & 63) == 42:
                b = (raw_val >> (8 * byte_pos)) & 0xFF
                for delta in (-1, 1, -2, 2):
                    nb = (b + delta) & 0xFF
                    cand = (raw_val & ~(0xFF << (8 * byte_pos))) | (nb << (8 * byte_pos))
                    if predicate(cand):
                        return cand
        return raw_val

    def gstr(idx: int) -> str:
        p = str_off + idx
        e = gm.index(b"\x00", p)
        return gm[p:e].decode("utf-8", "replace")

    img_off = META_BASE + hdr[42]
    img_cnt = hdr[43] // 40
    # typeDefinitions: 兼容新旧解密头偏移；stride = 88B
    td_off = META_BASE + (hdr[40] if (hdr[40] + hdr[41]) == hdr[42] else hdr[40] - 0x10000)
    methods_off = META_BASE + hdr[12]
    methods_sz = hdr[14] - hdr[12]
    m_stride = 36
    total_methods = methods_sz // m_stride
    print(f"[build_method_map] metadata images={img_cnt}, total_methods={total_methods:,} (stride={m_stride}B)")

    # 按全部 175 个程序集收集类型边界与类型名（逐项纠偏 col-42：t_start 严格等于累加值）
    max_types = (len(gm) - td_off) // 88
    images = []
    type_names = {}
    img_type_starts = []
    running_t_start = 0
    for ii in range(img_cnt):
        ib = img_off + ii * 40
        rec = struct.unpack_from("<10I", gm, ib)
        in_idx = fix_str_idx(rec[0], ib)
        iname = gstr(in_idx)
        t_start = fix_col42_u32(rec[2], ib + 8, lambda c: c == running_t_start)
        if t_start != running_t_start:
            t_start = running_t_start
        t_count = fix_col42_u32(rec[3], ib + 12, lambda c: 0 <= c <= max_types - t_start and c < 40000)
        if t_count > max_types - t_start or t_count >= 40000:
            # 用下一张 image 的 typeStart 推算精确 t_count
            if ii + 1 < img_cnt:
                nxt_ts = struct.unpack_from("<I", gm, ib + 40 + 8)[0]
                if t_start <= nxt_ts <= max_types:
                    t_count = nxt_ts - t_start
                else:
                    t_count = 0
            else:
                t_count = max(0, max_types - t_start)
        running_t_start = t_start + t_count
        images.append((iname, t_start, t_count))
        img_type_starts.append(t_start)
        for ti in range(t_start, t_start + t_count):
            base = td_off + ti * 88
            n_idx, ns_idx = struct.unpack_from("<II", gm, base)
            n_idx = fix_str_idx(n_idx, base)
            ns_idx = fix_str_idx(ns_idx, base + 4)
            tname = gstr(n_idx)
            ns = gstr(ns_idx)
            type_names[ti] = f"{ns}.{tname}" if ns else tname

    total_types = max(type_names.keys()) + 1 if type_names else 0

    # 顺序遍历全部 435k+ 方法（每个程序集内 token RID 从 1 连续递增）
    out = []
    prev_ti = 0
    prev_img_idx = 0
    prev_rid = 0
    for mi in range(total_methods):
        mb = methods_off + mi * m_stride
        mn_raw, dt_raw = struct.unpack_from("<Ii", gm, mb)
        tok_raw = struct.unpack_from("<I", gm, mb + 24)[0]

        dt = fix_col42_u32(
            dt_raw & 0xFFFFFFFF,
            mb + 4,
            lambda c: 0 <= c < total_types and prev_ti <= c <= prev_ti + 1500,
        )
        if not (0 <= dt < total_types and prev_ti <= dt <= prev_ti + 1500):
            dt = dt_raw if 0 <= dt_raw < total_types else prev_ti
        prev_ti = dt

        img_idx = bisect.bisect_right(img_type_starts, dt) - 1
        iname, _, _ = images[img_idx]
        if img_idx != prev_img_idx:
            prev_img_idx = img_idx
            prev_rid = 0

        ptrs = mod_ptrs.get(iname)
        if not ptrs:
            continue

        expected_rid = prev_rid + 1
        tok = fix_col42_u32(
            tok_raw,
            mb + 24,
            lambda c: (c >> 24) == 0x06 and (c & 0x00FFFFFF) == expected_rid,
        )
        rid = (tok & 0x00FFFFFF) if (tok >> 24) == 0x06 else expected_rid
        # 若 token RID 发生单字节 col-42 跳变，按程序集内单调递增回退到 expected_rid
        if rid != expected_rid and expected_rid in ptrs and rid not in ptrs:
            rid = expected_rid
        prev_rid = rid

        va = ptrs.get(rid, 0)
        if va:
            mn_idx = fix_str_idx(mn_raw, mb)
            out.append([type_names.get(dt, f"Type_{dt}"), gstr(mn_idx), va, 0x06000000 | rid, mi, dt])
    return out


def build_exact_window_partners() -> dict:
    """生成 .rodata / .text / il2cpp 三节精确 8 块周期置换配对表（零启发式误差）。"""
    partners = {}
    for _, _, _, _, _, p_first, p_last, _ in WINDOW_SECTIONS:
        for blk in range(p_first, p_last + 1):
            p_blk = blk + WINDOW_PERM_8[(blk - p_first) & 7]
            partners[f"0x{blk:x}"] = f"0x{p_blk:x}"
    print(f"[window_partner] built exact 3-section closed-form table: {len(partners):,} blocks")
    return partners


def main() -> None:
    t0 = time.time()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--meta", default="re/il2cpp/global-metadata.decrypted.dat")
    ap.add_argument("--so", default="re/il2cpp/libil2cpp.so")
    ap.add_argument("--out-methods", default="re/il2cpp/il2cpp_methods.json")
    ap.add_argument("--out-partners", default="re/il2cpp/il2cpp_window_partner.json")
    args = ap.parse_args()

    mod_ptrs = load_all_module_method_ptrs(args.so)
    methods = parse_metadata_methods(args.meta, mod_ptrs)
    print(f"[build_method_map] mapped {len(methods):,} methods across all 175 assemblies")

    # Sanity check against both Assembly-CSharp & AzurFramework known VAs!
    by_name = {f"{m[0]}.{m[1]}": m[2] for m in methods}
    for probe in (
        "CombatNumericalCalculationUtility.GetOutputDamage",
        "CombatNumericalCalculationUtility.GetOutputWeaknessDamage",
        "CombatNumericalCalculationUtility.GetOutputHeal",
        "PetCatchUtility.CalcCatchRate",
        "FormulaUtility.Restraint",
        "YooAssets.Initialize",
    ):
        hits = [(k, hex(v)) for k, v in by_name.items() if k.endswith(probe)]
        print(f"  anchor {probe}: {hits[:3]}")

    partners = build_exact_window_partners()
    for va_hex in ("0x4aa", "0x9bd", "0x111a", "0x111b", "0x1a85", "0x1a89"):
        print(f"  known window {va_hex} -> {partners.get(va_hex)}")

    os.makedirs(os.path.dirname(args.out_methods), exist_ok=True)
    with open(args.out_methods, "w", encoding="utf-8") as fh:
        json.dump(methods, fh, ensure_ascii=False, separators=(",", ":"))
    with open(args.out_partners, "w", encoding="utf-8") as fh:
        json.dump(partners, fh, indent=2, sort_keys=True)
    print(f"[build_method_map] DONE in {time.time() - t0:.2f}s -> {args.out_methods}, {args.out_partners}")


if __name__ == "__main__":
    main()
