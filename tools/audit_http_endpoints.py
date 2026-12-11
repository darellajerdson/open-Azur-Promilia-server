#!/usr/bin/env python3
"""全量清点客户端 HTTP 接口（global-metadata StringLiteral + Lua），可选与后端路由文件对照。

产出：
  - `extracted/audit/http_endpoints_audit.json`：已实现路由、缺失路由、开发期/外链归档。

用法：
  ./re/.venv/bin/python tools/audit_http_endpoints.py
"""
import argparse
import glob
import json
import os
import re
import struct
import time

_URL_PATH_RE = re.compile(
    r'((?:https?://[^\s"\'<>\\]+)|(?:/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_:{}.-]+)+))'
)
_ROUTE_RE = re.compile(r'\.route\(\s*"([^"]+)"')

_ASSET_PREFIXES = (
    "/Assets/", "/ResourcesAssets/", "/UI/", "/Arts/", "/Config/", "/Lua/", "/Audio/",
    "/Page/", "/Pages/", "/Panel/", "/Canvas/",
    "/Wwise", "/Shader", "/Prefab", "/Streaming", "/Volumes/", "/Users/", "/data/",
    "/storage/", "/sdcard/", "/Library/", "/var/", "/tmp/", "/proc/", "/dev/",
    "/System/", "/usr/", "/etc/", "/bin/", "/lib/", "/opt/", "/Applications/",
)
_HTTP_KEYWORDS = (
    "/api/", "/sdk/", "/version/", "/notice/", "/policy/", "/edge/", "/account/",
    "/login", "/cdntoken", "/playerdata", "/survey", "/feedback", "/report",
    "/pay", "/order", "/devserver/", "/project-3/", "/client/", "/v1", "/v2",
    "/serverlist", "/announcement", "/clientlog", "/cdn/", "/auth/", "/user/",
    "/cos/", "/upload", "/download", "/gacha", "/share", "/realname", "/antiaddict",
)


def extract_gateway_routes(gw_path: str) -> list:
    if not gw_path or not os.path.exists(gw_path):
        return []
    txt = open(gw_path, encoding="utf-8", errors="ignore").read()
    # Exclude `#[cfg(test)]` unit-test routers (e.g. `/lookup/:id`)
    prod_txt = txt.split("#[cfg(test)]", 1)[0]
    return sorted(set(_ROUTE_RE.findall(prod_txt)))


def normalize_route(p: str) -> str:
    p = p.split("?", 1)[0].rstrip("/")
    return p or "/"


def route_matches(client_path: str, gw_routes: list) -> bool:
    cp = normalize_route(client_path)
    for r in gw_routes:
        nr = normalize_route(r)
        if cp == nr:
            return True
        if ":" in nr or "*" in nr:
            pat = "^" + re.sub(r"[:*][^/]+", ".*", nr) + "$"
            if re.match(pat, cp):
                return True
    return False


def iter_metadata_string_literals(meta_path: str):
    if not os.path.exists(meta_path):
        return
    gm = open(meta_path, "rb").read()
    base = 0x150
    hdr = struct.unpack_from("<10I", gm, base)
    sl_off, sl_sz, sld_off, sld_sz = base + hdr[2], hdr[3], base + hdr[4], hdr[5]
    cnt = sl_sz // 8
    for i in range(cnt):
        ln, doff = struct.unpack_from("<II", gm, sl_off + i * 8)
        if 4 <= ln <= 240 and doff + ln <= sld_sz:
            s = gm[sld_off + doff : sld_off + doff + ln].decode("utf-8", "ignore")
            yield s


def main() -> None:
    t0 = time.time()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--gw", default="", help="可选：后端 HTTP 路由文件，留空则纯清点客户端 HTTP 端点")
    ap.add_argument("--lua-dir", default="extracted/lua_src/src")
    ap.add_argument("--meta", default="re/il2cpp/global-metadata.decrypted.dat")
    ap.add_argument("--out", default="extracted/audit/http_endpoints_audit.json")
    args = ap.parse_args()

    gw_routes = extract_gateway_routes(args.gw)
    found_urls = {}

    def consider(src_label: str, val: str):
        val = val.strip().rstrip(",;)")
        if len(val) < 5 or len(val) > 200:
            return
        if val in ("http://", "https://", "http://.", "https://.", "http://u@", "https://u@"):
            return
        if val.startswith(("http://", "https://")):
            rest = val.split("://", 1)[1]
            if not rest or "." not in rest.split("/", 1)[0]:
                return
        if val.startswith(_ASSET_PREFIXES) or any(
            ext in val.lower() for ext in (".png", ".prefab", ".asset", ".lua", ".bytes", ".mat", ".wav", ".ogg", ".anim", ".fbx", ".shader", ".cs", ".cpp", ".h", ".dll", ".so")
        ):
            return
        if val.startswith(("http://", "https://")) or any(kw in val.lower() for kw in _HTTP_KEYWORDS):
            found_urls.setdefault(val, set()).add(src_label)

    for s in iter_metadata_string_literals(args.meta):
        if "http" in s or "/" in s:
            for m in _URL_PATH_RE.finditer(s):
                consider("il2cpp:StringLiteral", m.group(1))

    for p in sorted(glob.glob(os.path.join(args.lua_dir, "**", "*.lua"), recursive=True)):
        txt = open(p, encoding="utf-8", errors="ignore").read()
        if "http" in txt or "playerdata" in txt or "/api/" in txt or "/version/" in txt:
            rel = "lua:" + os.path.relpath(p, args.lua_dir)
            for m in _URL_PATH_RE.finditer(txt):
                consider(rel, m.group(1))

    implemented, missing, dev_or_external = [], [], []
    for url, srcs in sorted(found_urls.items()):
        entry = {"endpoint": url, "sources": sorted(srcs)[:5]}
        ul = url.lower()
        if any(
            h in ul
            for h in (
                "192.168.", "10.", "127.0.0.1", "localhost", "/devserver/",
                "unity3d.com", "w3.org", "github.com", "schemas.", "xmlsoap",
                "microsoft.com", "google.com", "apple.com", "mozilla.org",
                "example.com", "apache.org", "creativecommons", "ietf.org",
                "opensource.org", "lua.org", "curl.haxx", "openssl.org",
                "json-schema", "ecma-international", "unicode.org", "khronos.org",
                "stackoverflow.com", "newtonking.com", "feishu.", "larkoffice.",
                "youtube.com", "youtu.be", "100.100.100.200", "bilibili.com",
                "taptap.", "discord.", "twitter.com", "x.com", "facebook.com",
            )
        ):
            dev_or_external.append(entry)
            continue
        path_part = url
        if url.startswith(("http://", "https://")):
            parts = url.split("/", 3)
            path_part = "/" + parts[3] if len(parts) > 3 else "/"
        if route_matches(path_part, gw_routes):
            implemented.append(entry)
        else:
            missing.append(entry)

    doc = {
        "_source": "Client HTTP endpoint audit (global-metadata StringLiteral + Lua)",
        "gateway_route_count": len(gw_routes),
        "gateway_routes": gw_routes,
        "summary": {
            "implemented_matches": len(implemented),
            "missing_or_unmatched": len(missing),
            "dev_or_external": len(dev_or_external),
        },
        "implemented": implemented,
        "missing": missing,
        "dev_or_external": dev_or_external,
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    print(
        f"[http_audit] gw_routes={len(gw_routes)} matched={len(implemented)} "
        f"missing={len(missing)} dev_ext={len(dev_or_external)} -> {args.out} ({time.time() - t0:.2f}s)"
    )


if __name__ == "__main__":
    main()
