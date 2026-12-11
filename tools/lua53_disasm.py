#!/usr/bin/env python3
"""Full Lua 5.3 bytecode disassembler (all 47 opcodes, iABC/iABx/iAsBx/iAx, locals, upvalues, lineinfo)."""
import os, sys, struct

OPCODES = [
    ("MOVE", "iABC"), ("LOADK", "iABx"), ("LOADKX", "iABx"), ("LOADBOOL", "iABC"),
    ("LOADNIL", "iABC"), ("GETUPVAL", "iABC"), ("GETTABUP", "iABC"), ("GETTABLE", "iABC"),
    ("SETTABUP", "iABC"), ("SETUPVAL", "iABC"), ("SETTABLE", "iABC"), ("NEWTABLE", "iABC"),
    ("SELF", "iABC"), ("ADD", "iABC"), ("SUB", "iABC"), ("MUL", "iABC"),
    ("MOD", "iABC"), ("POW", "iABC"), ("DIV", "iABC"), ("IDIV", "iABC"),
    ("BAND", "iABC"), ("BOR", "iABC"), ("BXOR", "iABC"), ("SHL", "iABC"),
    ("SHR", "iABC"), ("UNM", "iABC"), ("BNOT", "iABC"), ("NOT", "iABC"),
    ("LEN", "iABC"), ("CONCAT", "iABC"), ("JMP", "iAsBx"), ("EQ", "iABC"),
    ("LT", "iABC"), ("LE", "iABC"), ("TEST", "iABC"), ("TESTSET", "iABC"),
    ("CALL", "iABC"), ("TAILCALL", "iABC"), ("RETURN", "iABC"), ("FORLOOP", "iAsBx"),
    ("FORPREP", "iAsBx"), ("TFORCALL", "iABC"), ("TFORLOOP", "iAsBx"), ("SETLIST", "iABC"),
    ("CLOSURE", "iABx"), ("VARARG", "iABC"), ("EXTRAARG", "iAx"),
]


class Lua53Disassembler:
    def __init__(self, data):
        self.data = data
        self.p = 0

    def u8(self):
        v = self.data[self.p]; self.p += 1; return v

    def i32(self):
        v = struct.unpack_from("<i", self.data, self.p)[0]; self.p += 4; return v

    def u32(self):
        v = struct.unpack_from("<I", self.data, self.p)[0]; self.p += 4; return v

    def i64(self):
        v = struct.unpack_from("<q", self.data, self.p)[0]; self.p += 8; return v

    def u64(self):
        v = struct.unpack_from("<Q", self.data, self.p)[0]; self.p += 8; return v

    def f64(self):
        v = struct.unpack_from("<d", self.data, self.p)[0]; self.p += 8; return v

    def read_str(self):
        sz = self.u8()
        if sz == 0xFF:
            sz = self.u64()
        if sz == 0:
            return None
        s = self.data[self.p:self.p + sz - 1].decode("utf-8", errors="replace")
        self.p += sz - 1
        return s

    def parse_proto(self):
        src = self.read_str()
        linedef = self.i32()
        lastline = self.i32()
        numparams = self.u8()
        is_vararg = self.u8()
        maxstack = self.u8()

        code_n = self.i32()
        code = [self.u32() for _ in range(code_n)]

        const_n = self.i32()
        consts = []
        for _ in range(const_n):
            t = self.u8()
            if t == 0: consts.append(None)
            elif t == 1: consts.append(bool(self.u8()))
            elif t == 3: consts.append(self.f64())
            elif t == 0x13: consts.append(self.i64())
            elif t in (4, 0x14): consts.append(self.read_str())
            else: raise ValueError(f"Unknown const tag {hex(t)}")

        up_n = self.i32()
        upvals = [(self.u8(), self.u8()) for _ in range(up_n)]

        proto_n = self.i32()
        protos = [self.parse_proto() for _ in range(proto_n)]

        line_n = self.i32()
        lines = [self.i32() for _ in range(line_n)]

        loc_n = self.i32()
        locvars = [(self.read_str(), self.i32(), self.i32()) for _ in range(loc_n)]

        upname_n = self.i32()
        upnames = [self.read_str() for _ in range(upname_n)]

        return {
            "src": src, "linedef": linedef, "lastline": lastline,
            "numparams": numparams, "is_vararg": is_vararg, "maxstack": maxstack,
            "code": code, "consts": consts, "upvals": upvals, "protos": protos,
            "lines": lines, "locvars": locvars, "upnames": upnames,
        }

    def parse(self):
        assert self.data[:4] == b"\x1bLua", "Not Lua bytecode"
        self.p = 33
        self.u8() # sizeupvalues
        return self.parse_proto()

    def fmt_k(self, consts, idx):
        if 0 <= idx < len(consts):
            v = consts[idx]
            if isinstance(v, str):
                s = v.replace("\n", "\\n")
                return f'"{s[:50]}"'
            return repr(v)
        return f"K({idx})"

    def fmt_rk(self, consts, x):
        if x >= 256:
            return self.fmt_k(consts, x - 256)
        return f"R{x}"

    def format_proto(self, pr, path="main", out=None):
        if out is None:
            out = []
        params = [lv[0] for lv in pr["locvars"][:pr["numparams"]]]
        if pr["is_vararg"]:
            params.append("...")
        out.append(f"; === Function {path}({', '.join(params)}) [lines {pr['linedef']}-{pr['lastline']}, stack={pr['maxstack']}, code={len(pr['code'])}] ===")
        if pr["upnames"]:
            out.append(f";   upvalues: {pr['upnames']}")
        if pr["locvars"]:
            out.append(f";   locals:   {[x[0] for x in pr['locvars'][:16]]}")

        consts = pr["consts"]
        upnames = pr["upnames"]
        code = pr["code"]
        lines = pr["lines"]
        for pc, ins in enumerate(code):
            op = ins & 0x3F
            A = (ins >> 6) & 0xFF
            C = (ins >> 14) & 0x1FF
            B = (ins >> 23) & 0x1FF
            Bx = (ins >> 14) & 0x3FFFF
            sBx = Bx - 131071
            Ax = (ins >> 6) & 0x3FFFFFF
            name, mode = OPCODES[op] if op < len(OPCODES) else (f"OP_{op}", "iABC")
            ln = lines[pc] if pc < len(lines) else 0
            note = ""
            if name == "LOADK":
                note = f"R{A} = {self.fmt_k(consts, Bx)}"
            elif name == "GETTABUP":
                un = upnames[B] if B < len(upnames) else f"UP{B}"
                note = f"R{A} = {un}[{self.fmt_rk(consts, C)}]"
            elif name == "SETTABUP":
                un = upnames[A] if A < len(upnames) else f"UP{A}"
                note = f"{un}[{self.fmt_rk(consts, B)}] = {self.fmt_rk(consts, C)}"
            elif name == "GETTABLE":
                note = f"R{A} = R{B}[{self.fmt_rk(consts, C)}]"
            elif name == "SETTABLE":
                note = f"R{A}[{self.fmt_rk(consts, B)}] = {self.fmt_rk(consts, C)}"
            elif name == "SELF":
                note = f"R{A+1} = R{B}; R{A} = R{B}[{self.fmt_rk(consts, C)}]"
            elif name == "CALL":
                args = f"{B-1} args" if B > 0 else "varargs"
                rets = f"{C-1} rets" if C > 0 else "all rets"
                note = f"R{A}({args}) -> {rets}"
            elif name == "CLOSURE":
                sub = pr["protos"][Bx]
                note = f"R{A} = closure({path}.fn{Bx} @L{sub['linedef']})"
            elif name == "JMP":
                note = f"goto pc={pc+1+sBx}"
            elif name == "RETURN":
                note = f"return R{A}.. ({B-1} vals)" if B > 0 else f"return R{A}..top"
            elif name == "MOVE":
                note = f"R{A} = R{B}"
            elif name == "NEWTABLE":
                note = f"R{A} = {{}}"
            elif name == "GETUPVAL":
                un = upnames[B] if B < len(upnames) else f"UP{B}"
                note = f"R{A} = {un}"
            elif name == "SETUPVAL":
                un = upnames[B] if B < len(upnames) else f"UP{B}"
                note = f"{un} = R{A}"
            elif name in ("EQ", "LT", "LE"):
                note = f"if ({self.fmt_rk(consts, B)} {name} {self.fmt_rk(consts, C)}) ~= {A} then skip"
            elif name == "TEST":
                note = f"if bool(R{A}) ~= {C} then skip"
            elif name == "FORPREP":
                note = f"for-prep goto pc={pc+1+sBx}"
            elif name == "FORLOOP":
                note = f"for-loop goto pc={pc+1+sBx}"
            out.append(f"  {pc+1:4d} [L{ln:4d}]  {name:10s} {A:3d} {B:3d} {C:3d}  ; {note}")

        out.append("")
        for idx, sub in enumerate(pr["protos"]):
            self.format_proto(sub, f"{path}.fn{idx}", out)
        return out


def _disasm_one_worker(args):
    luac_dir, out_dir, rel = args
    fp = os.path.join(luac_dir, rel)
    out_rel = rel[:-5] + ".asm"
    out_p = os.path.join(out_dir, out_rel)
    os.makedirs(os.path.dirname(out_p), exist_ok=True)
    dis = Lua53Disassembler(open(fp, "rb").read())
    pr = dis.parse()
    lines = dis.format_proto(pr, rel[:-5])
    with open(out_p, "w", encoding="utf-8") as wf:
        wf.write("\n".join(lines) + "\n")
    return (rel, out_rel, len(lines), len(pr["protos"]))


if __name__ == "__main__":
    import json
    import time
    from concurrent.futures import ProcessPoolExecutor

    PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    LUA_DIR = os.path.join(PROJECT_ROOT, "extracted/lua_bytecode")
    OUT_DIR = os.path.join(PROJECT_ROOT, "extracted/lua_disasm")
    os.makedirs(OUT_DIR, exist_ok=True)
    t0 = time.time()
    all_luacs = []
    for root, _, fs in os.walk(LUA_DIR):
        for f in sorted(fs):
            if f.endswith(".luac"):
                all_luacs.append(os.path.relpath(os.path.join(root, f), LUA_DIR))
    workers = min(8, os.cpu_count() or 4)
    tasks = [(LUA_DIR, OUT_DIR, rel) for rel in all_luacs]
    with ProcessPoolExecutor(max_workers=workers) as ex:
        res = list(ex.map(_disasm_one_worker, tasks, chunksize=32))
    tot_lines = sum(r[2] for r in res)
    summary_doc = {
        "total_scripts": len(res),
        "total_asm_lines": tot_lines,
        "scripts": [{"luac": r[0], "asm": r[1], "lines": r[2], "sub_protos": r[3]} for r in res],
    }
    with open(os.path.join(OUT_DIR, "disasm_summary.json"), "w", encoding="utf-8") as sf:
        json.dump(summary_doc, sf, indent=2, ensure_ascii=False)
    print(f"Disassembled {len(res):,} .luac files ({tot_lines:,} lines of .asm) to {OUT_DIR} in {time.time() - t0:.2f}s")

