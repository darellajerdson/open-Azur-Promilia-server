#!/usr/bin/env python3
"""Pure-Python Lua 5.3 Bytecode Decompiler -> Human-readable .lua source (multiprocess)."""
import os, sys, re, time, json
from concurrent.futures import ProcessPoolExecutor

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(TOOLS_DIR)
LUA_DIR = os.path.join(BASE, "extracted/lua_bytecode")
OUT_DIR = os.path.join(BASE, "extracted/lua_src")

sys.path.insert(0, TOOLS_DIR)
from lua53_disasm import Lua53Disassembler, OPCODES

IDENT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
LUA_KEYWORDS = {
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function",
    "goto", "if", "in", "local", "nil", "not", "or", "repeat", "return",
    "then", "true", "until", "while",
}


def is_ident(s):
    return isinstance(s, str) and bool(IDENT_RE.match(s)) and s not in LUA_KEYWORDS


def fmt_const(v):
    if v is None:
        return "nil"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        if isinstance(v, float) and v.is_integer() and abs(v) < 1e15:
            return str(int(v))
        return repr(v)
    if isinstance(v, str):
        esc = (
            v.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t")
            .replace("\0", "\\0")
        )
        return f'"{esc}"'
    return repr(v)


def index_expr(base, key_val, key_is_const=True):
    if key_is_const and is_ident(key_val):
        if base == "_ENV":
            return key_val
        return f"{base}.{key_val}"
    k = fmt_const(key_val) if key_is_const else key_val
    if base == "_ENV":
        return f"_G[{k}]"
    return f"{base}[{k}]"


class Lua53Decompiler:
    def __init__(self):
        pass

    def decompile_file(self, data):
        pr = Lua53Disassembler(data).parse()
        lines = []
        if pr.get("src"):
            lines.append(f"-- Decompiled from: {pr['src']}")
        lines.extend(self.decompile_proto(pr, indent=0, is_main=True))
        return "\n".join(lines) + "\n"

    def build_local_map(self, pr):
        """Map register slot -> list of (startpc, endpc, name) from debug locvars."""
        # In Lua 5.3, locvars are stored in declaration order; allocate slots using stack intervals
        slot_intervals = {} # reg -> [(startpc, endpc, name)]
        active = [] # [(reg, endpc)]
        reg_for_loc = []
        for idx, (name, spc, epc) in enumerate(pr["locvars"]):
            # Free slots whose endpc <= spc (Lua 5.3 uses 0-based pc for startpc/endpc)
            active = [(r, e) for (r, e) in active if e > spc]
            used = {r for (r, _) in active}
            r = 0
            while r in used:
                r += 1
            active.append((r, epc))
            slot_intervals.setdefault(r, []).append((spc, epc, name))
            reg_for_loc.append((r, spc, epc, name))
        return slot_intervals, reg_for_loc

    def local_at(self, slot_intervals, reg, pc):
        for spc, epc, name in slot_intervals.get(reg, ()):
            if spc <= pc <= epc and not name.startswith("("):
                return name
        return None

    def is_declared_at(self, slot_intervals, reg, pc):
        for spc, epc, name in slot_intervals.get(reg, ()):
            if spc == pc and not name.startswith("("):
                return name
        return None

    def decompile_proto(self, pr, indent=0, is_main=False):
        code = pr["code"]
        consts = pr["consts"]
        upnames = pr["upnames"]
        slot_intervals, _ = self.build_local_map(pr)
        n = len(code)

        # Decode all instructions first
        ins_list = []
        for pc, ins in enumerate(code):
            op = ins & 0x3F
            A = (ins >> 6) & 0xFF
            C = (ins >> 14) & 0x1FF
            B = (ins >> 23) & 0x1FF
            Bx = (ins >> 14) & 0x3FFFF
            sBx = Bx - 131071
            Ax = (ins >> 6) & 0x3FFFFFF
            name = OPCODES[op][0] if op < len(OPCODES) else f"OP_{op}"
            ins_list.append((name, A, B, C, Bx, sBx, Ax))

        # Pre-scan structured blocks: FORPREP/FORLOOP, TFORCALL/TFORLOOP, IF/ELSE
        for_ends = {}      # pc_end -> kind ('for')
        tfor_loops = {}    # jmp_pc -> tforcall_pc
        for pc, (name, A, B, C, Bx, sBx, Ax) in enumerate(ins_list):
            if name == "FORPREP":
                loop_pc = pc + 1 + sBx
                if 0 <= loop_pc < n and ins_list[loop_pc][0] == "FORLOOP":
                    for_ends[loop_pc] = ("for", pc)
            elif name == "JMP":
                tgt = pc + 1 + sBx
                if 0 <= tgt < n and ins_list[tgt][0] == "TFORCALL":
                    tfor_loops[pc] = tgt

        # Symbolic register state: reg -> expression string (or dict for pending table/self)
        regs = {}
        declared_locals = set()
        # Initialize parameter locals
        for r in range(pr["numparams"]):
            lname = self.local_at(slot_intervals, r, 0) or f"arg{r+1}"
            regs[r] = lname
            declared_locals.add((r, lname))

        def upname(idx):
            if 0 <= idx < len(upnames) and upnames[idx]:
                return upnames[idx]
            return f"_up{idx}"

        def get_r(r, pc):
            if r in regs:
                val = regs[r]
                if isinstance(val, dict):
                    if val.get("kind") == "table":
                        return self.render_table(val)
                    return val.get("expr", f"v{r}")
                return val
            ln = self.local_at(slot_intervals, r, pc)
            return ln if ln else f"v{r}"

        def get_rk(x, pc):
            if x >= 256:
                return fmt_const(consts[x - 256])
            return get_r(x, pc)

        def get_rk_raw(x):
            if x >= 256:
                return True, consts[x - 256]
            return False, None

        out = []
        block_stack = [] # list of (end_pc, kind, else_pc_or_None)
        cur_indent = indent

        def emit(s):
            out.append("  " * cur_indent + s)

        def assign_reg(r, expr, pc, force_emit=False):
            # Check if a named local starts right after this instruction (pc+1) or at pc
            ln_next = self.is_declared_at(slot_intervals, r, pc + 1) or self.is_declared_at(slot_intervals, r, pc)
            ln_cur = self.local_at(slot_intervals, r, pc + 1) or self.local_at(slot_intervals, r, pc)
            if ln_next and (r, ln_next) not in declared_locals:
                declared_locals.add((r, ln_next))
                emit(f"local {ln_next} = {expr}")
                regs[r] = ln_next
                return True
            if ln_cur and (r, ln_cur) in declared_locals and (force_emit or expr != ln_cur):
                # Re-assignment to an active named local
                if force_emit or (ln_cur != expr and not expr.startswith("__TMP_")):
                    emit(f"{ln_cur} = {expr}")
                    regs[r] = ln_cur
                    return True
            regs[r] = expr
            return False

        pc = 0
        while pc < n:
            # Close any control-flow blocks ending at pc
            while block_stack and block_stack[-1][0] == pc:
                end_pc, bkind, extra = block_stack.pop()
                if bkind == "if_then_else":
                    cur_indent = max(indent, cur_indent - 1)
                    emit("else")
                    cur_indent += 1
                    block_stack.append((extra, "else", None))
                else:
                    cur_indent = max(indent, cur_indent - 1)
                    emit("end")

            name, A, B, C, Bx, sBx, Ax = ins_list[pc]

            # Skip trailing implicit empty RETURN at end of function
            if name == "RETURN" and B == 1 and pc == n - 1:
                pc += 1
                continue

            if name == "MOVE":
                expr = get_r(B, pc)
                assign_reg(A, expr, pc)

            elif name == "LOADK":
                expr = fmt_const(consts[Bx])
                assign_reg(A, expr, pc)

            elif name == "LOADKX":
                if pc + 1 < n and ins_list[pc + 1][0] == "EXTRAARG":
                    kidx = ins_list[pc + 1][6]
                    expr = fmt_const(consts[kidx]) if kidx < len(consts) else "nil"
                    pc += 1
                else:
                    expr = "nil"
                assign_reg(A, expr, pc)

            elif name == "LOADBOOL":
                expr = "true" if B else "false"
                assign_reg(A, expr, pc)
                if C:
                    pc += 1

            elif name == "LOADNIL":
                for r in range(A, A + B + 1):
                    assign_reg(r, "nil", pc)

            elif name == "GETUPVAL":
                assign_reg(A, upname(B), pc)

            elif name == "SETUPVAL":
                emit(f"{upname(B)} = {get_r(A, pc)}")

            elif name == "GETTABUP":
                un = upname(B)
                is_c, kv = get_rk_raw(C)
                expr = index_expr(un, kv if is_c else get_r(C, pc), is_c)
                assign_reg(A, expr, pc)

            elif name == "SETTABUP":
                un = upname(A)
                is_c, kv = get_rk_raw(B)
                lhs = index_expr(un, kv if is_c else get_r(B, pc), is_c)
                # Pretty-print top-level function definition: function Foo(...)
                if C < 256 and isinstance(regs.get(C), dict) and regs[C].get("kind") == "closure":
                    sub = regs[C]["proto"]
                    self.emit_func_def(lhs, sub, cur_indent, out)
                    regs.pop(C, None)
                else:
                    emit(f"{lhs} = {get_rk(C, pc)}")

            elif name == "GETTABLE":
                base = get_r(B, pc)
                is_c, kv = get_rk_raw(C)
                expr = index_expr(base, kv if is_c else get_r(C, pc), is_c)
                assign_reg(A, expr, pc)

            elif name == "SETTABLE":
                # If R[A] is a pending table literal being constructed, fold into it!
                if isinstance(regs.get(A), dict) and regs[A].get("kind") == "table":
                    is_k, kv = get_rk_raw(B)
                    if C < 256 and isinstance(regs.get(C), dict) and regs[C].get("kind") == "closure":
                        sub = regs[C]["proto"]
                        sub_lines = self.decompile_proto(sub, cur_indent + 1)
                        val_expr = f"function({self.fmt_params(sub)})\n" + "\n".join(sub_lines) + "\n" + ("  " * cur_indent) + "end"
                        regs.pop(C, None)
                    else:
                        val_expr = get_rk(C, pc)
                    regs[A]["entries"].append((is_k, kv if is_k else get_r(B, pc), val_expr))
                else:
                    base = get_r(A, pc)
                    is_c, kv = get_rk_raw(B)
                    lhs = index_expr(base, kv if is_c else get_r(B, pc), is_c)
                    if C < 256 and isinstance(regs.get(C), dict) and regs[C].get("kind") == "closure":
                        sub = regs[C]["proto"]
                        self.emit_func_def(lhs, sub, cur_indent, out)
                        regs.pop(C, None)
                    else:
                        emit(f"{lhs} = {get_rk(C, pc)}")

            elif name == "NEWTABLE":
                # If a local is declared right at pc+1, emit empty table or wait to fold fields
                ln_next = self.is_declared_at(slot_intervals, A, pc + 1)
                if ln_next and (A, ln_next) not in declared_locals:
                    declared_locals.add((A, ln_next))
                    emit(f"local {ln_next} = {{}}")
                    regs[A] = ln_next
                else:
                    regs[A] = {"kind": "table", "entries": [], "array": []}

            elif name == "SETLIST":
                cnt = B
                if cnt == 0:
                    cnt = max(0, max(regs.keys(), default=A) - A)
                items = [get_r(A + i, pc) for i in range(1, cnt + 1)]
                if isinstance(regs.get(A), dict) and regs[A].get("kind") == "table":
                    regs[A]["array"].extend(items)
                else:
                    base = get_r(A, pc)
                    emit(f"-- {base} = {{{', '.join(items)}}}")

            elif name == "SELF":
                obj = get_r(B, pc)
                is_c, kv = get_rk_raw(C)
                mname = kv if (is_c and is_ident(kv)) else None
                regs[A + 1] = obj
                regs[A] = {"kind": "self", "obj": obj, "method": mname, "expr": index_expr(obj, kv if is_c else get_r(C, pc), is_c)}

            elif name in ("ADD", "SUB", "MUL", "MOD", "POW", "DIV", "IDIV", "BAND", "BOR", "BXOR", "SHL", "SHR"):
                op_sym = {
                    "ADD": "+", "SUB": "-", "MUL": "*", "MOD": "%", "POW": "^", "DIV": "/", "IDIV": "//",
                    "BAND": "&", "BOR": "|", "BXOR": "~", "SHL": "<<", "SHR": ">>",
                }[name]
                expr = f"({get_rk(B, pc)} {op_sym} {get_rk(C, pc)})"
                assign_reg(A, expr, pc)

            elif name in ("UNM", "BNOT", "NOT", "LEN"):
                u_sym = {"UNM": "-", "BNOT": "~", "NOT": "not ", "LEN": "#"}[name]
                assign_reg(A, f"{u_sym}{get_r(B, pc)}", pc)

            elif name == "CONCAT":
                parts = [get_r(r, pc) for r in range(B, C + 1)]
                assign_reg(A, " .. ".join(parts), pc)

            elif name == "CLOSURE":
                sub = pr["protos"][Bx]
                # Check if next instruction immediately assigns this closure to a table or global or local
                nxt = ins_list[pc + 1] if pc + 1 < n else None
                ln_next = self.is_declared_at(slot_intervals, A, pc + 1)
                if nxt and nxt[0] in ("SETTABLE", "SETTABUP") and nxt[3] == A:
                    regs[A] = {"kind": "closure", "proto": sub}
                elif ln_next and (A, ln_next) not in declared_locals:
                    declared_locals.add((A, ln_next))
                    self.emit_func_def(f"local function {ln_next}", sub, cur_indent, out, raw_header=True)
                    regs[A] = ln_next
                else:
                    # Inline anonymous function
                    params = self.fmt_params(sub)
                    sub_lines = self.decompile_proto(sub, cur_indent + 1)
                    if len(sub_lines) <= 2:
                        body = "; ".join(s.strip() for s in sub_lines)
                        regs[A] = f"function({params}) {body} end"
                    else:
                        fn_txt = f"function({params})\n" + "\n".join(sub_lines) + "\n" + ("  " * cur_indent) + "end"
                        regs[A] = fn_txt

            elif name in ("CALL", "TAILCALL"):
                callee_info = regs.get(A)
                if isinstance(callee_info, dict) and callee_info.get("kind") == "self" and callee_info.get("method"):
                    call_head = f"{callee_info['obj']}:{callee_info['method']}"
                    arg_start = A + 2
                else:
                    call_head = get_r(A, pc)
                    arg_start = A + 1
                if B == 0:
                    args = [get_r(arg_start, pc), "..."]
                else:
                    args = [get_r(r, pc) for r in range(arg_start, A + B)]
                call_expr = f"{call_head}({', '.join(args)})"
                # Clear consumed temporary argument registers above A (unless named active locals)
                if B > 1:
                    for r in range(A + 1, A + B):
                        if not self.local_at(slot_intervals, r, pc + 1):
                            regs.pop(r, None)

                if name == "TAILCALL":
                    emit(f"return {call_expr}")
                    if pc + 1 < n and ins_list[pc + 1][0] == "RETURN":
                        pc += 1
                elif C == 1:
                    emit(call_expr)
                elif C == 2:
                    assign_reg(A, call_expr, pc)
                elif C == 4 and (pc + 1) in tfor_loops and ins_list[tfor_loops[pc + 1]][1] == A:
                    # Direct iterator setup for generic `for k, v in pairs(...) do`
                    regs[A] = call_expr
                else:
                    ret_cnt = (C - 1) if C > 2 else 1
                    ret_names = []
                    new_decls = []
                    for i in range(ret_cnt):
                        r = A + i
                        ln = self.is_declared_at(slot_intervals, r, pc + 1) or self.local_at(slot_intervals, r, pc + 1)
                        if ln and (r, ln) not in declared_locals:
                            declared_locals.add((r, ln))
                            new_decls.append(ln)
                            ret_names.append(ln)
                            regs[r] = ln
                        else:
                            nm = ln or f"v{r}"
                            ret_names.append(nm)
                            regs[r] = nm
                    if len(new_decls) == len(ret_names) and new_decls:
                        emit(f"local {', '.join(ret_names)} = {call_expr}")
                    elif ret_cnt == 1:
                        regs[A] = call_expr
                    else:
                        emit(f"{', '.join(ret_names)} = {call_expr}")

            elif name == "RETURN":
                if B == 1:
                    emit("return")
                elif B == 0:
                    emit(f"return {get_r(A, pc)}")
                else:
                    vals = [get_r(r, pc) for r in range(A, A + B - 1)]
                    emit(f"return {', '.join(vals)}")

            elif name == "VARARG":
                assign_reg(A, "...", pc)

            elif name == "FORPREP":
                loop_pc = pc + 1 + sBx
                ivar = self.local_at(slot_intervals, A + 3, pc + 1) or f"i{A}"
                declared_locals.add((A + 3, ivar))
                regs[A + 3] = ivar
                init_v, lim_v, step_v = get_r(A, pc), get_r(A + 1, pc), get_r(A + 2, pc)
                step_s = "" if step_v == "1" else f", {step_v}"
                emit(f"for {ivar} = {init_v}, {lim_v}{step_s} do")
                cur_indent += 1
                block_stack.append((loop_pc + 1, "for", None))

            elif name == "FORLOOP":
                pass # closed by block_stack at loop_pc + 1

            elif name == "JMP":
                if pc in tfor_loops:
                    # Generic for loop: TFORCALL at tgt
                    tgt = tfor_loops[pc]
                    ta, _, tc = ins_list[tgt][1], ins_list[tgt][2], ins_list[tgt][3]
                    iter_expr = get_r(ta, pc)
                    lvars = []
                    for i in range(tc):
                        r = ta + 3 + i
                        ln = self.local_at(slot_intervals, r, pc + 1) or f"v{r}"
                        declared_locals.add((r, ln))
                        regs[r] = ln
                        lvars.append(ln)
                    emit(f"for {', '.join(lvars)} in {iter_expr} do")
                    cur_indent += 1
                    # TFORLOOP is at tgt + 1
                    block_stack.append((tgt + 2, "tfor", None))
                else:
                    # Check if this JMP is an `else` jump at end of an `if` block
                    tgt = pc + 1 + sBx
                    if block_stack and block_stack[-1][0] == pc + 1 and block_stack[-1][1] == "if" and tgt > pc + 1:
                        end_pc, _, _ = block_stack.pop()
                        block_stack.append((end_pc, "if_then_else", tgt))
                    elif sBx > 0 and block_stack and any(b[1] in ("for", "tfor") and b[0] == tgt for b in block_stack):
                        emit("break")

            elif name in ("TFORCALL", "TFORLOOP"):
                pass

            elif name in ("EQ", "LT", "LE", "TEST", "TESTSET"):
                # Check for short-circuit boolean expression: `TESTSET A B C` (or `TEST A C`) + `JMP +1` + single RHS load into A
                if name in ("TEST", "TESTSET") and pc + 2 < n and ins_list[pc + 1][0] == "JMP" and ins_list[pc + 1][5] == 1:
                    lhs_expr = get_r(B, pc) if name == "TESTSET" else get_r(A, pc)
                    nxt_op, nxt_a, nxt_b, nxt_c, nxt_bx, _ = ins_list[pc + 2][:6]
                    if nxt_a == A and nxt_op in ("LOADK", "LOADKX", "LOADBOOL", "LOADNIL", "MOVE", "GETUPVAL", "GETTABUP", "GETTABLE"):
                        rhs_expr = None
                        if nxt_op == "LOADK":
                            rhs_expr = fmt_const(consts[nxt_bx])
                        elif nxt_op == "LOADKX" and pc + 3 < n and ins_list[pc + 3][0] == "EXTRAARG":
                            rhs_expr = fmt_const(consts[ins_list[pc + 3][4]])
                        elif nxt_op == "LOADBOOL" and nxt_c == 0:
                            rhs_expr = "true" if nxt_b else "false"
                        elif nxt_op == "LOADNIL" and nxt_b == 0:
                            rhs_expr = "nil"
                        elif nxt_op == "MOVE":
                            rhs_expr = get_r(nxt_b, pc + 2)
                        elif nxt_op == "GETUPVAL":
                            rhs_expr = upname(nxt_b)
                        elif nxt_op == "GETTABUP":
                            un = upname(nxt_b)
                            is_c, kv = get_rk_raw(nxt_c)
                            rhs_expr = index_expr(un, kv if is_c else get_r(nxt_c, pc + 2), is_c)
                        elif nxt_op == "GETTABLE":
                            base = get_r(nxt_b, pc + 2)
                            is_c, kv = get_rk_raw(nxt_c)
                            rhs_expr = index_expr(base, kv if is_c else get_r(nxt_c, pc + 2), is_c)
                        if rhs_expr is not None:
                            join_op = "or" if C else "and"
                            assign_reg(A, f"({lhs_expr} {join_op} {rhs_expr})", pc + 2)
                            pc += 3
                            continue

                # Standard Lua 5.3 pattern: cond followed by JMP to false_target
                if name == "EQ":
                    cond = f"{get_rk(B, pc)} {'~=' if A else '=='} {get_rk(C, pc)}"
                elif name == "LT":
                    cond = f"{get_rk(B, pc)} {'>=' if A else '<'} {get_rk(C, pc)}"
                elif name == "LE":
                    cond = f"{get_rk(B, pc)} {'>' if A else '<='} {get_rk(C, pc)}"
                elif name == "TEST":
                    cond = f"not {get_r(A, pc)}" if C else f"{get_r(A, pc)}"
                else: # TESTSET
                    cond = f"not {get_r(B, pc)}" if C else f"{get_r(B, pc)}"
                    assign_reg(A, get_r(B, pc), pc)

                if pc + 1 < n and ins_list[pc + 1][0] == "JMP":
                    jmp_sbx = ins_list[pc + 1][5]
                    tgt = pc + 2 + jmp_sbx
                    # In Lua 5.3: if condition is false, JMP is executed (jumps to tgt)
                    # Note: our cond above is the "skip JMP (enter then-block)" condition!
                    if jmp_sbx >= 0 and tgt <= n:
                        emit(f"if {cond} then")
                        cur_indent += 1
                        block_stack.append((tgt, "if", None))
                        pc += 1 # consume the JMP
                    else:
                        emit(f"if not ({cond}) then -- loop/jump to pc={tgt}")
                        pc += 1

            pc += 1

        while block_stack:
            block_stack.pop()
            cur_indent = max(indent, cur_indent - 1)
            emit("end")

        return out

    def render_table(self, tbl):
        parts = list(tbl["array"])
        for is_k, k, v in tbl["entries"]:
            if is_k and is_ident(k):
                parts.append(f"{k} = {v}")
            else:
                ks = fmt_const(k) if is_k else k
                parts.append(f"[{ks}] = {v}")
        return "{ " + ", ".join(parts) + " }" if parts else "{}"

    def fmt_params(self, sub):
        params = [lv[0] for lv in sub["locvars"][:sub["numparams"]]]
        if sub["is_vararg"]:
            params.append("...")
        return ", ".join(params)

    def emit_func_def(self, lhs, sub, indent, out, raw_header=False):
        params = self.fmt_params(sub)
        sp = "  " * indent
        hdr = f"{lhs}({params})" if raw_header else f"function {lhs}({params})"
        out.append("")
        out.append(f"{sp}{hdr}")
        out.extend(self.decompile_proto(sub, indent + 1))
        out.append(f"{sp}end")


def decompile_one(rel):
    src_p = os.path.join(LUA_DIR, rel)
    out_rel = rel[:-5] + ".lua"
    dst_p = os.path.join(OUT_DIR, out_rel)
    os.makedirs(os.path.dirname(dst_p), exist_ok=True)
    try:
        dec = Lua53Decompiler()
        code_txt = dec.decompile_file(open(src_p, "rb").read())
        with open(dst_p, "w", encoding="utf-8") as wf:
            wf.write(code_txt)
        return (True, out_rel, code_txt.count("\n"))
    except Exception as e:
        return (False, rel, str(e))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "full"
    os.makedirs(OUT_DIR, exist_ok=True)
    if mode == "sample":
        samples = [
            "main.luac",
            "baseMain.luac",
            "core/frameScheduler.luac",
            "launcher.luac",
            "ui/configTpl/accessoryTpl.luac",
        ]
        for rel in samples:
            ok, out_rel, info = decompile_one(rel)
            print(f"[{'OK' if ok else 'ERR'}] {rel} -> {out_rel} ({info})")
    else:
        t0 = time.time()
        all_luacs = []
        for root, _, fs in os.walk(LUA_DIR):
            for f in sorted(fs):
                if f.endswith(".luac"):
                    all_luacs.append(os.path.relpath(os.path.join(root, f), LUA_DIR))
        workers = min(8, os.cpu_count() or 4)
        with ProcessPoolExecutor(max_workers=workers) as ex:
            res = list(ex.map(decompile_one, all_luacs, chunksize=32))
        ok_cnt = sum(1 for x in res if x[0])
        err_list = [x for x in res if not x[0]]
        tot_lines = sum(x[2] for x in res if x[0])
        print(f"ALL DONE in {time.time()-t0:.2f}s! {ok_cnt}/{len(all_luacs)} decompiled ({len(err_list)} failed), {tot_lines:,} lines of .lua source!")
        if err_list:
            print("Errors:", err_list[:5])
