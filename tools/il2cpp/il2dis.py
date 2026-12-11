#!/usr/bin/env python3
"""支持 .rodata/.text/il2cpp 三节 16KB 重排窗口自动还原、bl 目标符号标注与常量/字符串解析的 ARM64 反汇编与检索工具。

用法：
  ./re/.venv/bin/python tools/il2cpp/il2dis.py find <substring> [--limit 30]
  ./re/.venv/bin/python tools/il2cpp/il2dis.py dis <va_hex_or_Type.Method> [--max-insns 120]
  ./re/.venv/bin/python tools/il2cpp/il2dis.py xref <va_hex_or_Type.Method> [--limit 30]
  ./re/.venv/bin/python tools/il2cpp/il2dis.py read <va_hex> [--len 32] [--fmt hex|u32|f32|f64|str]
"""
import argparse
import bisect
import json
import os
import struct
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

RODATA_VA_START = 0x046E0740
RODATA_VA_END = 0x062B4713
TEXT_VA_START = 0x09BC5B64
TEXT_VA_END = 0x0B5BF7A4
IL2CPP_VA_START = 0x0B5BF7A4
IL2CPP_VA_END = 0x1A8D2DEC
CODE_DELTA = 0x4000
DATA_REL_RO_START = 0x1A8D93C0
DATA_REL_RO_END = 0x1BB5E8A8
DATA_REL_RO_DELTA = 0x8000
GOT_VA_START = 0x1B78DD70
GOT_VA_END = 0x1BB5D5B8
DATA_START = 0x1BB628A8
DATA_END = 0x1CA08B40
DATA_DELTA = 0xC000
META_BASE = 0x150
RELA_DYN_OFF = 0x1A8C8
RELA_DYN_END = 0x4270B48
# g_Il2CppMetadataRegistration @ 0x1B2FC310 (.data.rel.ro)
META_REG_TYPES_PTR = 0x1B3EFE60       # Il2CppType*[160,595]
META_REG_TYPES_CNT = 160595
META_REG_GINSTS_PTR = 0x1AD6D728      # Il2CppGenericInst*[49,013]
META_REG_GINSTS_CNT = 49013
META_REG_MSPECS_PTR = 0x04DC2DE0      # Il2CppMethodSpec[789,357] (in .rodata)
META_REG_MSPECS_CNT = 789357
META_TYPEDEF_CNT = 52577

_PRIM_TYPE_NAMES = {
    0x01: "void", 0x02: "bool", 0x03: "char", 0x04: "sbyte", 0x05: "byte",
    0x06: "short", 0x07: "ushort", 0x08: "int", 0x09: "uint", 0x0A: "long",
    0x0B: "ulong", 0x0C: "float", 0x0D: "double", 0x0E: "string",
    0x18: "IntPtr", 0x19: "UIntPtr", 0x1C: "object",
}

# 实证统一 8 块周期双射置换（6-循环 0->4->6->7->2->5->0 + 对换 1<->3），作用于三节 16KB XOR-0x1e 窗口；
# 各节尾部不足 8 块的余块采用原地 XOR 0x1e。
WINDOW_PERM_8 = (+4, +2, +3, -2, +2, -5, +1, -5)
# (va_start, va_end, va_to_foff_delta, win_lo, win_hi, perm_first_blk, perm_last_blk, tail_last_blk)
WINDOW_SECTIONS = (
    (RODATA_VA_START, RODATA_VA_END, 0x0, 0x2000, 0x6000, 0x046F, 0x0626, 0x062B),
    (TEXT_VA_START, TEXT_VA_END, CODE_DELTA, 0x7000, 0xB000, 0x09BD, 0x0B54, 0x0B5B),
    (IL2CPP_VA_START, IL2CPP_VA_END, CODE_DELTA, 0x1000, 0x5000, 0x0B5D, 0x1A8C, 0x1A8D),
)


def resolve_window_phys(va: int):
    """若 va 落在 .rodata/.text/il2cpp 的 16KB 重排/XOR 窗口内，返回 (phys_foff, xor_mask)；否则返回 None。"""
    for va_start, va_end, delta, win_lo, win_hi, p_first, p_last, t_last in WINDOW_SECTIONS:
        if va_start <= va < va_end:
            lo = va & 0xFFFF
            if win_lo <= lo < win_hi:
                blk = va >> 16
                if p_first <= blk <= p_last:
                    p_blk = blk + WINDOW_PERM_8[(blk - p_first) & 7]
                    return (((p_blk << 16) | lo) - delta, 0x1E)
                if p_last < blk <= t_last:
                    return (va - delta, 0x1E)
            return None
    return None


class Il2CppEnv:
    def __init__(
        self,
        so_path: str = "re/il2cpp/libil2cpp.so",
        methods_path: str = "re/il2cpp/il2cpp_methods.json",
        partners_path: str = "re/il2cpp/il2cpp_window_partner.json",
        meta_path: str = "re/il2cpp/global-metadata.decrypted.dat",
    ):
        self.so_path = so_path
        self.so = open(so_path, "rb")
        self.so_size = os.fstat(self.so.fileno()).st_size
        self.data_file_end = min(DATA_END, DATA_DELTA + self.so_size)
        self.methods = json.load(open(methods_path, encoding="utf-8"))
        raw_p = json.load(open(partners_path, encoding="utf-8"))
        self.partners = {int(k, 16): int(v, 16) for k, v in raw_p.items()}
        self.va_to_name = {}
        for m in self.methods:
            va = m[2]
            if va not in self.va_to_name:
                self.va_to_name[va] = f"{m[0]}.{m[1]}"
        self.sorted_vas = sorted(self.va_to_name.keys())
        self.meta_path = meta_path
        self._meta = None
        self._meta_hdr = None
        self._mi_to_name = None
        self._ti_to_name = None
        self._got_cache = {}
        self._cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def _ensure_meta(self) -> bool:
        if self._meta is None:
            if not os.path.exists(self.meta_path):
                return False
            self._meta = open(self.meta_path, "rb").read()
            hdr = struct.unpack_from("<66I", self._meta, META_BASE)
            self._meta_hdr = {
                "sl_off": META_BASE + hdr[2],
                "sl_cnt": hdr[3] // 8,
                "sld_off": META_BASE + hdr[4],
                "str_off": META_BASE + hdr[6],
                "str_sz": hdr[7],
                "methods_off": META_BASE + hdr[12],
                "methods_cnt": (hdr[14] - hdr[12]) // 36,
                "fields_off": META_BASE + hdr[24],
                "fields_cnt": hdr[25] // 12,
                "td_off": META_BASE + (hdr[40] if (hdr[40] + hdr[41]) == hdr[42] else hdr[40] - 0x10000),
                "frefs_off": META_BASE + hdr[46],
                "frefs_cnt": hdr[47] // 8,
            }
            self._mi_to_name = {m[4]: f"{m[0]}.{m[1]}" for m in self.methods}
            self._ti_to_name = {}
            for m in self.methods:
                if m[5] not in self._ti_to_name:
                    self._ti_to_name[m[5]] = m[0]
        return True

    def _meta_str(self, raw_idx: int, file_off: int) -> str:
        gm = self._meta
        str_off = self._meta_hdr["str_off"]
        str_sz = self._meta_hdr["str_sz"]
        idx = raw_idx
        if not (0 <= idx < str_sz and (idx == 0 or gm[str_off + idx - 1] == 0)):
            col = (file_off - 0x148) & 63
            for bp in range(4):
                if ((col + bp) & 63) == 42:
                    b = (raw_idx >> (8 * bp)) & 0xFF
                    for d in (-1, 1, -2, 2):
                        cand = (raw_idx & ~(0xFF << (8 * bp))) | (((b + d) & 0xFF) << (8 * bp))
                        if 0 <= cand < str_sz and (cand == 0 or gm[str_off + cand - 1] == 0):
                            idx = cand
                            break
        if not (0 <= idx < str_sz):
            return ""
        p = str_off + idx
        e = gm.find(b"\x00", p)
        return gm[p : e if e >= 0 else p + 64].decode("utf-8", "replace")

    def _type_def_name(self, ti: int) -> str:
        if ti in self._ti_to_name:
            return self._ti_to_name[ti]
        if 0 <= ti < META_TYPEDEF_CNT:
            b = self._meta_hdr["td_off"] + ti * 88
            n, ns = struct.unpack_from("<II", self._meta, b)
            tn = self._meta_str(n, b)
            nsn = self._meta_str(ns, b + 4)
            name = f"{nsn}.{tn}" if nsn else tn
            self._ti_to_name[ti] = name
            return name
        return f"TypeDef#{ti}"

    def _method_def_name(self, md_idx: int) -> str:
        if md_idx in self._mi_to_name:
            return self._mi_to_name[md_idx]
        if 0 <= md_idx < self._meta_hdr["methods_cnt"]:
            mb = self._meta_hdr["methods_off"] + md_idx * 36
            mn, dt = struct.unpack_from("<Ii", self._meta, mb)
            mname = self._meta_str(mn, mb)
            tname = self._type_def_name(dt) if 0 <= dt < META_TYPEDEF_CNT else f"Type#{dt}"
            return f"{tname}.{mname}"
        return f"Method#{md_idx}"

    def _decode_generic_inst_va(self, inst_va: int, depth: int = 0) -> list:
        if not inst_va or depth > 3:
            return []
        argc = struct.unpack("<I", self.read_va(inst_va, 4))[0]
        argv_va = self.rela_lookup(inst_va + 8)
        if not argv_va or not (0 < argc <= 6):
            return []
        out = []
        for k in range(argc):
            av = self.rela_lookup(argv_va + k * 8)
            out.append(self._decode_il2cpp_type_va(av, depth + 1, short=True))
        return out

    def _decode_il2cpp_type_va(self, t_va: int, depth: int = 0, short: bool = False) -> str:
        if not t_va or depth > 3:
            return "?"
        data_raw, bits = struct.unpack("<QI", self.read_va(t_va, 12))
        te = (bits >> 16) & 0xFF
        if te in _PRIM_TYPE_NAMES:
            return _PRIM_TYPE_NAMES[te]
        if te in (0x11, 0x12):
            nm = self._type_def_name(data_raw)
            return nm.rsplit(".", 1)[-1] if short else nm
        if te == 0x1D:
            elem_va = self.rela_lookup(t_va)
            return self._decode_il2cpp_type_va(elem_va, depth + 1, short=short) + "[]"
        if te == 0x15:
            gc_va = self.rela_lookup(t_va)
            if gc_va:
                open_t_va = self.rela_lookup(gc_va)
                base_nm = self._decode_il2cpp_type_va(open_t_va, depth + 1, short=short)
                inst_va = self.rela_lookup(gc_va + 8)
                args = self._decode_generic_inst_va(inst_va, depth + 1)
                if args:
                    return f"{base_nm}<{','.join(args)}>"
                return base_nm
        return f"Type(0x{te:x})"

    def get_string_literal(self, idx: int, max_len: int = 80):
        """按 StringLiteral 序号从 global-metadata.decrypted.dat 读取 C# 字符串字面量。"""
        if not self._ensure_meta():
            return None
        sl_off = self._meta_hdr["sl_off"]
        sl_cnt = self._meta_hdr["sl_cnt"]
        sld_off = self._meta_hdr["sld_off"]
        if not (0 <= idx < sl_cnt):
            return None
        ln, off = struct.unpack_from("<II", self._meta, sl_off + idx * 8)
        if sld_off + off >= len(self._meta):
            return None
        raw = self._meta[sld_off + off : sld_off + off + min(ln, max_len)]
        s = raw.decode("utf-8", "replace").replace("\n", "\\n").replace("\r", "\\r")
        return s + ("..." if ln > max_len else "")

    def _read_td_field_start(self, ti: int) -> int:
        gm = self._meta
        fields_cnt = self._meta_hdr["fields_cnt"]
        b = self._meta_hdr["td_off"] + ti * 88 + 32
        val = struct.unpack_from("<i", gm, b)[0]
        if 0 <= val < fields_cnt:
            return val
        raw = bytearray(gm[b : b + 4])
        col = (b - 0x148) & 63
        for bp in range(4):
            if ((col + bp) & 63) == 42:
                orig_b = raw[bp]
                for d in (1, -1, 2, -2):
                    raw[bp] = (orig_b + d) & 0xFF
                    cand = struct.unpack("<i", raw)[0]
                    if 0 <= cand < fields_cnt:
                        return cand
        return val

    def _field_ref_name(self, fref_idx: int) -> str:
        frefs_cnt = self._meta_hdr["frefs_cnt"]
        if not (0 <= fref_idx < frefs_cnt):
            return f"FieldRef#{fref_idx}"
        gm = self._meta
        b = self._meta_hdr["frefs_off"] + fref_idx * 8
        ti_idx, f_rel = struct.unpack_from("<ii", gm, b)
        if not (0 <= ti_idx < META_REG_TYPES_CNT):
            return f"FieldRef#{fref_idx}"
        t_va = self.rela_lookup(META_REG_TYPES_PTR + ti_idx * 8)
        tn = self._decode_il2cpp_type_va(t_va)
        td_idx = None
        if t_va:
            data_raw, bits = struct.unpack("<QI", self.read_va(t_va, 12))
            te = (bits >> 16) & 0xFF
            if te in (0x11, 0x12):
                td_idx = data_raw
            elif te == 0x15:
                gc_va = self.rela_lookup(t_va)
                if gc_va:
                    open_va = self.rela_lookup(gc_va)
                    if open_va:
                        d2, b2 = struct.unpack("<QI", self.read_va(open_va, 12))
                        if ((b2 >> 16) & 0xFF) in (0x11, 0x12):
                            td_idx = d2
        fname = f"field#{f_rel}"
        if td_idx is not None and 0 <= td_idx < META_TYPEDEF_CNT:
            fs = self._read_td_field_start(td_idx)
            fi = fs + f_rel
            if 0 <= fi < self._meta_hdr["fields_cnt"]:
                fb = self._meta_hdr["fields_off"] + fi * 12
                fn_idx = struct.unpack_from("<I", gm, fb)[0]
                fname = self._meta_str(fn_idx, fb) or fname
        return f"{tn}.{fname}"

    def resolve_got_metadata(self, got_va: int):
        """解析 .got -> .rela.dyn -> .data 元数据令牌（支持全 7 类：TypeInfo/Il2CppType/MethodDef/FieldInfo/StringLiteral/MethodSpec/FieldRva）。"""
        if not (GOT_VA_START <= got_va < GOT_VA_END):
            return None
        if got_va in self._got_cache:
            return self._got_cache[got_va]
        res = None
        if self._ensure_meta():
            data_va = self.rela_lookup(got_va)
            if data_va is not None and DATA_START <= data_va <= self.data_file_end - 8:
                raw = struct.unpack("<Q", self.read_va(data_va, 8))[0]
                if (raw & 1) == 1 and raw < (1 << 32):
                    usage = raw >> 29
                    idx = (raw & 0x1FFFFFFF) >> 1
                    if usage == 5:
                        text = self.get_string_literal(idx)
                        if text is not None:
                            res = f'SL#{idx}="{text}"'
                    elif usage == 1 and 0 <= idx < META_REG_TYPES_CNT:
                        t_va = self.rela_lookup(META_REG_TYPES_PTR + idx * 8)
                        res = f"TypeInfo:{self._decode_il2cpp_type_va(t_va)}"
                    elif usage == 2 and 0 <= idx < META_REG_TYPES_CNT:
                        t_va = self.rela_lookup(META_REG_TYPES_PTR + idx * 8)
                        res = f"typeof({self._decode_il2cpp_type_va(t_va)})"
                    elif usage == 3:
                        res = f"MethodDef:{self._method_def_name(idx)}"
                    elif usage == 4:
                        res = f"FieldInfo:{self._field_ref_name(idx)}"
                    elif usage == 6 and 0 <= idx < META_REG_MSPECS_CNT:
                        md_idx, cls_i, mth_i = struct.unpack("<iii", self.read_va(META_REG_MSPECS_PTR + idx * 12, 12))
                        base_m = self._method_def_name(md_idx)
                        suffix = ""
                        if 0 <= cls_i < META_REG_GINSTS_CNT:
                            c_args = self._decode_generic_inst_va(self.rela_lookup(META_REG_GINSTS_PTR + cls_i * 8))
                            if c_args:
                                suffix += f"<{','.join(c_args)}>"
                        if 0 <= mth_i < META_REG_GINSTS_CNT:
                            m_args = self._decode_generic_inst_va(self.rela_lookup(META_REG_GINSTS_PTR + mth_i * 8))
                            if m_args:
                                suffix += f"[{','.join(m_args)}]"
                        res = f"MethodSpec:{base_m}{suffix}"
                    elif usage == 7:
                        res = f"FieldRva:{self._field_ref_name(idx)}"
        self._got_cache[got_va] = res
        return res

    def va_to_foff(self, va: int) -> int:
        if 0 <= va < 0x9BC1B64:
            return va
        if 0x9BC5B64 <= va < 0x1A8D53C0:
            return va - CODE_DELTA
        if DATA_REL_RO_START <= va < DATA_REL_RO_END:
            return va - DATA_REL_RO_DELTA
        if DATA_START <= va < DATA_END:
            return va - DATA_DELTA
        return va - CODE_DELTA

    def read_va(self, start_va: int, n_bytes: int) -> bytes:
        """读取任意虚拟地址区间，自动还原 .rodata / .text / il2cpp 三节的 16KB 重排窗口与 XOR 0x1e 掩码。"""
        out = bytearray()
        cur = start_va
        rem = n_bytes
        while rem > 0:
            # 按 4KB 页切分，保证每片内部位于同一物理连续区且共享同一 XOR 掩码
            page_rem = 0x1000 - (cur & 0xFFF)
            chunk = min(rem, page_rem)
            res = resolve_window_phys(cur)
            if res is not None:
                fo, mask = res
                self.so.seek(fo)
                raw = self.so.read(chunk)
                out.extend(b ^ mask for b in raw)
            else:
                fo = self.va_to_foff(cur)
                self.so.seek(fo)
                out.extend(self.so.read(chunk))
            cur += chunk
            rem -= chunk
        return bytes(out)

    def read_code_insn(self, va: int) -> bytes:
        """读取指定 VA 处的 4 字节真实指令（自动还原 .text / il2cpp 16KB 重排窗口与 XOR 0x1e）。"""
        return self.read_va(va, 4)

    def read_code_bytes(self, start_va: int, n_bytes: int) -> bytes:
        return self.read_va(start_va, n_bytes)

    def rela_lookup(self, target_va: int):
        """在 .rela.dyn 中二分查找 target_va，返回 addend 或 None。"""
        n = (RELA_DYN_END - RELA_DYN_OFF) // 24
        lo, hi = 0, n - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            self.so.seek(RELA_DYN_OFF + mid * 24)
            roff, _rinfo, radd = struct.unpack("<QQq", self.so.read(24))
            if roff < target_va:
                lo = mid + 1
            elif roff > target_va:
                hi = mid - 1
            else:
                return radd
        return None

    def find_methods(self, needle: str, limit: int = 30) -> list:
        nl = needle.lower()
        hits = []
        for m in self.methods:
            full = f"{m[0]}.{m[1]}"
            if nl in full.lower():
                hits.append((full, m[2]))
                if len(hits) >= limit:
                    break
        return hits

    def resolve_target(self, expr: str) -> tuple:
        if expr.startswith("0x") or expr.startswith("0X"):
            va = int(expr, 16)
            return (self.va_to_name.get(va, f"sub_{va:x}"), va)
        # Exact suffix match first, then substring match
        exact = [m for m in self.methods if f"{m[0]}.{m[1]}" == expr or f"{m[0]}.{m[1]}".endswith("." + expr)]
        if exact:
            m = exact[0]
            return (f"{m[0]}.{m[1]}", m[2])
        hits = self.find_methods(expr, 5)
        if not hits:
            raise SystemExit(f"Method not found: {expr}")
        return hits[0]

    def next_func_va(self, va: int) -> int:
        idx = bisect.bisect_right(self.sorted_vas, va)
        if idx < len(self.sorted_vas):
            return self.sorted_vas[idx]
        return va + 0x400

    def disasm(self, va: int, max_insns: int = 120) -> list:
        end_va = min(self.next_func_va(va), va + max_insns * 4)
        n_bytes = max(4, min(max_insns * 4, end_va - va))
        code = self.read_code_bytes(va, n_bytes)
        lines = []
        adrp_regs = {}
        for insn in self._cs.disasm(code, va):
            note = ""
            mn = insn.mnemonic
            ops = insn.op_str
            if mn == "adrp":
                parts = ops.split(",")
                if len(parts) == 2:
                    reg = parts[0].strip()
                    try:
                        adrp_regs[reg] = int(parts[1].strip().lstrip("#"), 16)
                    except ValueError:
                        pass
            elif mn in ("ldr", "add"):
                # 标注 adrp + ldr [reg, #imm] 或 adrp + add dst, reg, #imm 指向的 .data / .rodata 地址（含重排页还原）
                target = None
                if "[" in ops:
                    for reg, page in list(adrp_regs.items()):
                        if f"[{reg}, #" in ops:
                            try:
                                imm = int(ops.split(f"[{reg}, #", 1)[1].split("]", 1)[0], 0)
                                target = page + imm
                            except Exception:
                                pass
                            break
                elif mn == "add":
                    parts = [p.strip() for p in ops.split(",")]
                    if len(parts) == 3 and parts[1] in adrp_regs and parts[2].startswith("#"):
                        try:
                            target = adrp_regs[parts[1]] + int(parts[2].lstrip("#"), 0)
                        except Exception:
                            pass
                if target is not None:
                    note = f"  ; @{hex(target)}"
                    if RODATA_VA_START <= target < RODATA_VA_END:
                        try:
                            buf = self.read_va(target, 64)
                            nul = buf.find(b"\x00")
                            if 3 <= nul <= 60 and all(0x20 <= b < 0x7F for b in buf[:nul]):
                                s = buf[:nul].decode("ascii")
                                note += f' ("{s}")'
                            elif len(buf) >= 8:
                                f4 = struct.unpack("<f", buf[:4])[0]
                                d8 = struct.unpack("<d", buf[:8])[0]
                                u4 = struct.unpack("<I", buf[:4])[0]
                                note += f" (u32={u4}, f32={f4:.6g}, f64={d8:.6g})"
                        except Exception:
                            pass
                    elif GOT_VA_START <= target < GOT_VA_END:
                        meta_tag = self.resolve_got_metadata(target)
                        if meta_tag is not None:
                            note += f"  {meta_tag}"
            elif mn in ("bl", "b"):
                try:
                    tva = int(ops.strip().lstrip("#"), 16)
                    sym = self.va_to_name.get(tva)
                    if sym:
                        note = f"  ; {sym}"
                except ValueError:
                    pass
            lines.append(f"  0x{insn.address:08x}:  {mn:<8s} {ops}{note}")
            if mn == "ret" and len(lines) >= 3:
                # 若后面紧跟另一个函数或已超过 end_va 可继续展示到函数尾（最多遇到第2个ret前）
                pass
        return lines

    def xref_bl(self, target_va: int, limit: int = 30) -> list:
        """在 il2cpp 代码段内扫描调用 target_va 的 BL 指令（含非重排区；重排区通过 partner 索引）。"""
        import numpy as np

        hits = []
        # 扫描全部 64KB 块：非重排区直接扫描，重排区用 partner ^ 0x1e 还原后扫描
        first_blk = IL2CPP_VA_START >> 16
        last_blk = IL2CPP_VA_END >> 16
        for blk in range(first_blk, last_blk + 1):
            blk_va = blk << 16
            # 只扫描在 BL 范围 (±128MB) 内的块
            if abs(blk_va - target_va) > 0x0800_0000:
                continue
            fo = blk_va - CODE_DELTA
            self.so.seek(fo)
            raw = bytearray(self.so.read(0x10000))
            if len(raw) < 0x10000:
                continue
            # 替换 +0x1000..+0x4fff 为真实指令（使用精确 8 块置换闭式映射 + 尾块原地 XOR）
            if 0x0B5D <= blk <= 0x1A8C:
                p_blk = blk + WINDOW_PERM_8[(blk - 0x0B5D) & 7]
                self.so.seek(((p_blk << 16) + 0x1000) - CODE_DELTA)
                p_raw = np.frombuffer(self.so.read(0x4000), dtype=np.uint8) ^ np.uint8(0x1E)
                raw[0x1000:0x5000] = p_raw.tobytes()
            elif blk == 0x1A8D:
                raw[0x1000:0x5000] = (np.frombuffer(raw[0x1000:0x5000], dtype=np.uint8) ^ np.uint8(0x1E)).tobytes()
            w = np.frombuffer(raw, dtype="<u4")
            # BL opcode: (w & 0xFC000000) == 0x94000000
            is_bl = (w & 0xFC000000) == 0x94000000
            idxs = np.nonzero(is_bl)[0]
            if len(idxs) == 0:
                continue
            imm26 = (w[idxs] & 0x03FFFFFF).astype(np.int64)
            imm26 = np.where(imm26 >= 0x02000000, imm26 - 0x04000000, imm26)
            call_vas = blk_va + idxs * 4
            dests = call_vas + imm26 * 4
            matches = np.nonzero(dests == target_va)[0]
            for mi in matches:
                cva = int(call_vas[mi])
                # 找所属函数
                fi = bisect.bisect_right(self.sorted_vas, cva) - 1
                fn_va = self.sorted_vas[fi] if fi >= 0 else 0
                hits.append((cva, self.va_to_name.get(fn_va, f"sub_{fn_va:x}"), fn_va))
                if len(hits) >= limit:
                    return hits
        return hits


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_find = sub.add_parser("find")
    p_find.add_argument("needle")
    p_find.add_argument("--limit", type=int, default=30)

    p_dis = sub.add_parser("dis")
    p_dis.add_argument("target")
    p_dis.add_argument("--max-insns", type=int, default=120)

    p_xref = sub.add_parser("xref")
    p_xref.add_argument("target")
    p_xref.add_argument("--limit", type=int, default=30)

    p_read = sub.add_parser("read")
    p_read.add_argument("va")
    p_read.add_argument("--len", type=int, default=32)
    p_read.add_argument("--fmt", choices=("hex", "u32", "f32", "f64", "str"), default="hex")

    args = ap.parse_args()
    env = Il2CppEnv()
    if args.cmd == "find":
        for name, va in env.find_methods(args.needle, args.limit):
            print(f"  0x{va:08x}  {name}")
    elif args.cmd == "dis":
        name, va = env.resolve_target(args.target)
        in_win = resolve_window_phys(va) is not None
        print(f"=== {name} @ 0x{va:08x} (win16k={in_win}) ===")
        for ln in env.disasm(va, args.max_insns):
            print(ln)
    elif args.cmd == "xref":
        name, va = env.resolve_target(args.target)
        print(f"=== XREF BL -> {name} @ 0x{va:08x} ===")
        for cva, fn, fn_va in env.xref_bl(va, args.limit):
            print(f"  0x{cva:08x}  in {fn} (0x{fn_va:08x})")
    elif args.cmd == "read":
        va = int(args.va, 16)
        data = env.read_va(va, args.len)
        in_win = resolve_window_phys(va) is not None
        print(f"=== READ 0x{va:08x} ({len(data)}B, win16k={in_win}) ===")
        if args.fmt == "hex":
            print(" ", data.hex(" "))
        elif args.fmt == "u32":
            n = len(data) // 4
            print(" ", list(struct.unpack(f"<{n}I", data[: n * 4])))
        elif args.fmt == "f32":
            n = len(data) // 4
            print(" ", [round(x, 6) for x in struct.unpack(f"<{n}f", data[: n * 4])])
        elif args.fmt == "f64":
            n = len(data) // 8
            print(" ", [round(x, 9) for x in struct.unpack(f"<{n}d", data[: n * 8])])
        elif args.fmt == "str":
            nul = data.find(b"\x00")
            s = data[: nul if nul >= 0 else len(data)].decode("utf-8", "replace")
            print(" ", repr(s))


if __name__ == "__main__":
    main()
