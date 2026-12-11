#!/usr/bin/env python3
"""Pure-Python Google Protobuf FileDescriptorSet (.pb) -> .proto decompiler."""
import os, sys, struct, json

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.path.join(os.getcwd(), "tools")
PROJECT_ROOT = os.path.dirname(TOOLS_DIR) if os.path.basename(TOOLS_DIR) == "tools" else os.getcwd()
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

PB_DIR = os.path.join(PROJECT_ROOT, "extracted/proto_descriptors")
OUT_DIR = os.path.join(PROJECT_ROOT, "extracted/protos")

FIELD_TYPES = {
    1: "double", 2: "float", 3: "int64", 4: "uint64",
    5: "int32", 6: "fixed64", 7: "fixed32", 8: "bool",
    9: "string", 10: "group", 11: "message", 12: "bytes",
    13: "uint32", 14: "enum", 15: "sfixed32", 16: "sfixed64",
    17: "sint32", 18: "sint64",
}
LABELS = {1: "optional", 2: "required", 3: "repeated"}


def read_varint(buf, p):
    res = 0
    shift = 0
    while p < len(buf):
        b = buf[p]; p += 1
        res |= (b & 0x7f) << shift
        if not (b & 0x80):
            break
        shift += 7
    return res, p


def decode_fields(buf):
    p = 0
    n = len(buf)
    fields = []
    while p < n:
        tag, p = read_varint(buf, p)
        fnum = tag >> 3
        wtype = tag & 7
        if wtype == 0:
            val, p = read_varint(buf, p)
            fields.append((fnum, wtype, val))
        elif wtype == 1:
            val = buf[p:p+8]; p += 8
            fields.append((fnum, wtype, val))
        elif wtype == 2:
            ln, p = read_varint(buf, p)
            val = buf[p:p+ln]; p += ln
            fields.append((fnum, wtype, val))
        elif wtype == 5:
            val = buf[p:p+4]; p += 4
            fields.append((fnum, wtype, val))
        else:
            break
    return fields


def to_signed32(v):
    v &= 0xffffffff
    return v - 0x100000000 if v >= 0x80000000 else v


def parse_enum(buf):
    name = ""
    values = []
    for fnum, wt, val in decode_fields(buf):
        if fnum == 1 and wt == 2:
            name = val.decode("utf-8", "replace")
        elif fnum == 2 and wt == 2:
            vname, vnum = "", 0
            for ef, ewt, eval_ in decode_fields(val):
                if ef == 1 and ewt == 2:
                    vname = eval_.decode("utf-8", "replace")
                elif ef == 2 and ewt == 0:
                    vnum = to_signed32(eval_)
            values.append((vname, vnum))
    return {"name": name, "values": values}


def parse_field(buf):
    f = {
        "name": "", "number": 0, "label": 1, "type": 0,
        "type_name": "", "default_value": None, "oneof_index": None,
        "proto3_optional": False, "packed": None, "deprecated": False,
    }
    for fnum, wt, val in decode_fields(buf):
        if fnum == 1 and wt == 2: f["name"] = val.decode("utf-8", "replace")
        elif fnum == 3 and wt == 0: f["number"] = val
        elif fnum == 4 and wt == 0: f["label"] = val
        elif fnum == 5 and wt == 0: f["type"] = val
        elif fnum == 6 and wt == 2: f["type_name"] = val.decode("utf-8", "replace")
        elif fnum == 7 and wt == 2: f["default_value"] = val.decode("utf-8", "replace")
        elif fnum == 9 and wt == 0: f["oneof_index"] = val
        elif fnum == 17 and wt == 0: f["proto3_optional"] = bool(val)
        elif fnum == 8 and wt == 2:
            for of, owt, oval in decode_fields(val):
                if of == 2 and owt == 0: f["packed"] = bool(oval)
                elif of == 3 and owt == 0: f["deprecated"] = bool(oval)
    return f


def parse_message(buf):
    m = {
        "name": "", "fields": [], "nested": [], "enums": [],
        "oneofs": [], "map_entry": False,
    }
    for fnum, wt, val in decode_fields(buf):
        if fnum == 1 and wt == 2: m["name"] = val.decode("utf-8", "replace")
        elif fnum == 2 and wt == 2: m["fields"].append(parse_field(val))
        elif fnum == 3 and wt == 2: m["nested"].append(parse_message(val))
        elif fnum == 4 and wt == 2: m["enums"].append(parse_enum(val))
        elif fnum == 8 and wt == 2:
            oname = ""
            for of, owt, oval in decode_fields(val):
                if of == 1 and owt == 2:
                    oname = oval.decode("utf-8", "replace")
            m["oneofs"].append(oname)
        elif fnum == 7 and wt == 2:
            for of, owt, oval in decode_fields(val):
                if of == 7 and owt == 0 and oval:
                    m["map_entry"] = True
    return m


def parse_file_desc(buf):
    fd = {
        "name": "", "package": "", "dependencies": [],
        "messages": [], "enums": [], "syntax": "",
    }
    for fnum, wt, val in decode_fields(buf):
        if fnum == 1 and wt == 2: fd["name"] = val.decode("utf-8", "replace")
        elif fnum == 2 and wt == 2: fd["package"] = val.decode("utf-8", "replace")
        elif fnum == 3 and wt == 2: fd["dependencies"].append(val.decode("utf-8", "replace"))
        elif fnum == 4 and wt == 2: fd["messages"].append(parse_message(val))
        elif fnum == 5 and wt == 2: fd["enums"].append(parse_enum(val))
        elif fnum == 12 and wt == 2: fd["syntax"] = val.decode("utf-8", "replace")
    return fd


def render_enum(e, indent=0):
    sp = "  " * indent
    lines = [f"{sp}enum {e['name']} {{"]
    for vn, num in e["values"]:
        lines.append(f"{sp}  {vn} = {num};")
    lines.append(f"{sp}}}")
    return lines


def render_field_line(f, syntax, map_types, indent_str, in_oneof=False):
    tname = f["type_name"].lstrip(".") if f["type_name"] else FIELD_TYPES.get(f["type"], f"type_{f['type']}")
    # Check if this repeated message field is a map<K, V>
    short_t = tname.split(".")[-1]
    if f["label"] == 3 and short_t in map_types:
        kt, vt = map_types[short_t]
        return f"{indent_str}map<{kt}, {vt}> {f['name']} = {f['number']};"

    if in_oneof:
        lbl = ""
    elif syntax == "proto3":
        if f["label"] == 3:
            lbl = "repeated "
        elif f["proto3_optional"]:
            lbl = "optional "
        else:
            lbl = ""
    else:
        lbl = LABELS.get(f["label"], "optional") + " "

    opts = []
    if f["default_value"] is not None:
        dv = f["default_value"]
        if f["type"] == 9:
            dv = json.dumps(dv)
        opts.append(f"default = {dv}")
    if f["packed"] is not None:
        opts.append(f"packed = {'true' if f['packed'] else 'false'}")
    if f["deprecated"]:
        opts.append("deprecated = true")
    opt_str = f" [{', '.join(opts)}]" if opts else ""
    return f"{indent_str}{lbl}{tname} {f['name']} = {f['number']}{opt_str};"


def render_message(m, syntax, indent=0):
    sp = "  " * indent
    lines = [f"{sp}message {m['name']} {{"]
    map_types = {}
    for nm in m["nested"]:
        if nm["map_entry"] and len(nm["fields"]) == 2:
            kf = nm["fields"][0]
            vf = nm["fields"][1]
            kt = kf["type_name"].lstrip(".") if kf["type_name"] else FIELD_TYPES.get(kf["type"], "string")
            vt = vf["type_name"].lstrip(".") if vf["type_name"] else FIELD_TYPES.get(vf["type"], "string")
            map_types[nm["name"]] = (kt, vt)

    for e in m["enums"]:
        lines.extend(render_enum(e, indent + 1))
    for nm in m["nested"]:
        if nm["map_entry"]:
            continue
        lines.extend(render_message(nm, syntax, indent + 1))

    oneof_groups = {}
    regular_fields = []
    for f in m["fields"]:
        if f["oneof_index"] is not None and not f["proto3_optional"]:
            oneof_groups.setdefault(f["oneof_index"], []).append(f)
        else:
            regular_fields.append(f)

    for f in regular_fields:
        lines.append(render_field_line(f, syntax, map_types, sp + "  ", in_oneof=False))

    for oidx, ofields in sorted(oneof_groups.items()):
        oname = m["oneofs"][oidx] if oidx < len(m["oneofs"]) else f"oneof_{oidx}"
        lines.append(f"{sp}  oneof {oname} {{")
        for f in ofields:
            lines.append(render_field_line(f, syntax, map_types, sp + "    ", in_oneof=True))
        lines.append(f"{sp}  }}")

    lines.append(f"{sp}}}")
    return lines


def render_file(fd):
    syntax = fd["syntax"] or "proto2"
    lines = [f'syntax = "{syntax}";', ""]
    if fd["package"]:
        lines.append(f'package {fd["package"]};')
        lines.append("")
    for dep in fd["dependencies"]:
        lines.append(f'import "{dep}";')
    if fd["dependencies"]:
        lines.append("")
    for e in fd["enums"]:
        lines.extend(render_enum(e, 0))
        lines.append("")
    for m in fd["messages"]:
        lines.extend(render_message(m, syntax, 0))
        lines.append("")
    return "\n".join(lines)


def extract_protocol_tables(msg_luac, err_luac, out_dir):
    """从 MsgGenCode.luac / ErrCode.luac 反编译并导出 protocol_list.json / msg_codes.json / err_codes.json。

    返回 (协议路由数, 错误码数)；供首包导出与 tools/onboard_new_hotupdate.py (热更 Lua) 复用。
    """
    import re
    from lua53_decompile import Lua53Decompiler
    dec = Lua53Decompiler()
    msg_src = dec.decompile_file(open(msg_luac, "rb").read())
    err_src = dec.decompile_file(open(err_luac, "rb").read())

    req_map, rsp_map, desc_map, name_to_id = {}, {}, {}, {}
    for line in msg_src.splitlines():
        line = line.strip()
        m_id = re.match(r'^M(?:\.([A-Za-z0-9_]+)|\["([A-Za-z0-9_]+)"\])\s*=\s*(\d+)$', line)
        if m_id:
            pname = m_id.group(1) or m_id.group(2)
            name_to_id[pname] = int(m_id.group(3))
            continue
        m_tbl = re.match(r'^M(?:\.(req|rsp|desc)|\["(req|rsp|desc)"\])\[(\d+)\]\s*=\s*"(.*)"$', line)
        if m_tbl:
            kind = m_tbl.group(1) or m_tbl.group(2)
            cid, val = m_tbl.group(3), m_tbl.group(4)
            if kind == "req":
                req_map[cid] = val
            elif kind == "rsp":
                rsp_map[cid] = val
            else:
                desc_map[cid] = val

    msg_codes_doc = {"req": req_map, "rsp": rsp_map, "desc": desc_map}
    msg_codes_doc.update(name_to_id)
    proto_list = [
        {
            "cmd_id": cid,
            "name": name,
            "req": req_map.get(str(cid), ""),
            "rsp": rsp_map.get(str(cid), ""),
            "desc": desc_map.get(str(cid), ""),
        }
        for name, cid in sorted(name_to_id.items(), key=lambda x: x[1])
    ]
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "msg_codes.json"), "w", encoding="utf-8") as f:
        json.dump(msg_codes_doc, f, indent=2, ensure_ascii=False)
    with open(os.path.join(out_dir, "protocol_list.json"), "w", encoding="utf-8") as f:
        json.dump(proto_list, f, indent=2, ensure_ascii=False)

    err_codes_doc = {}
    for m_err in re.finditer(r'(?:\["([A-Za-z0-9_]+)"\]|([A-Za-z_][A-Za-z0-9_]*))\s*=\s*(-?\d+)', err_src):
        ename = m_err.group(1) or m_err.group(2)
        ecode = int(m_err.group(3))
        err_codes_doc[ename] = ecode
        err_codes_doc[str(ecode)] = ename
    with open(os.path.join(out_dir, "err_codes.json"), "w", encoding="utf-8") as f:
        json.dump(err_codes_doc, f, indent=2, ensure_ascii=False)
    return len(proto_list), len(err_codes_doc) // 2


summary = []
total_files = 0
total_msgs = 0
total_enums = 0

for fn in sorted(os.listdir(PB_DIR)):
    if not fn.endswith(".pb"):
        continue
    data = open(os.path.join(PB_DIR, fn), "rb").read()
    # Could be a FileDescriptorSet (field 1 repeated FileDescriptorProto) OR a single FileDescriptorProto
    top_fields = decode_fields(data)
    file_descs = []
    # Heuristic: if field 1 is bytes containing a nested field 1 ending in .proto -> FileDescriptorSet
    is_set = False
    if top_fields and top_fields[0][0] == 1 and top_fields[0][1] == 2:
        inner = top_fields[0][2]
        if not inner.endswith(b".proto") and b".proto" in inner[:128]:
            is_set = True
    if is_set:
        for fnum, wt, val in top_fields:
            if fnum == 1 and wt == 2:
                file_descs.append(parse_file_desc(val))
    else:
        file_descs.append(parse_file_desc(data))

    for idx, fd in enumerate(file_descs):
        out_name = fd["name"] if fd["name"] else f"{fn[:-3]}_{idx}.proto"
        out_name = out_name.replace("/", "_")
        if not out_name.endswith(".proto"):
            out_name += ".proto"
        text = render_file(fd)
        with open(os.path.join(OUT_DIR, out_name), "w", encoding="utf-8") as wf:
            wf.write(text)
        m_cnt = len(fd["messages"])
        e_cnt = len(fd["enums"])
        total_files += 1
        total_msgs += m_cnt
        total_enums += e_cnt
        summary.append({
            "source_pb": fn,
            "proto_file": out_name,
            "syntax": fd["syntax"] or "proto2",
            "package": fd["package"],
            "messages": m_cnt,
            "enums": e_cnt,
            "sample_messages": [m["name"] for m in fd["messages"][:6]],
        })

with open(os.path.join(OUT_DIR, "proto_summary.json"), "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2, ensure_ascii=False)

print(f"Decompiled {total_files} .proto files ({total_msgs} top-level messages, {total_enums} top-level enums) to extracted/protos/")
for s in summary:
    print(f"  {s['proto_file']:32s} [{s['syntax']:6s}] pkg={s['package']:12s} msgs={s['messages']:3d} enums={s['enums']:2d}  e.g. {s['sample_messages'][:3]}")

# Extract protocol_list.json, msg_codes.json, and err_codes.json from Lua bytecode if present
msg_luac = os.path.join(PROJECT_ROOT, "extracted/lua_bytecode/proto/MsgGenCode.luac")
err_luac = os.path.join(PROJECT_ROOT, "extracted/lua_bytecode/proto/ErrCode.luac")
if os.path.exists(msg_luac) and os.path.exists(err_luac):
    n_routes, n_errs = extract_protocol_tables(msg_luac, err_luac, OUT_DIR)
    print(f"Extracted {n_routes} protocol routes (protocol_list.json / msg_codes.json) and {n_errs} error codes (err_codes.json)")

