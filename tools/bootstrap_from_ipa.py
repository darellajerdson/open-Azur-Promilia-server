#!/usr/bin/env python3
"""
从纯官方 iOS IPA 初始化本地逆向工作区：
1. 按需从 .ipa 提取 `Data/Raw/.res/` 与 `Data/Managed/Metadata/global-metadata.dat` 到 `unpacked_ios_1.0.2/`；
2. 将首包中 `XOR 0x40` 编码的 YooAsset 清单 (`00_*.bytes`) 还原为明文 `OOY\\x00`，
   写入 `hotupdate/.res/<pkg>/ManifestFiles/`，并通过软链接将首包 `.r` 包体接入
   `hotupdate/.res/<pkg>/BundleFiles/`（不覆盖已有热更文件），使后续全部解包脚本无需热更包也可直接跑通。

用法：
  ./re/.venv/bin/python tools/bootstrap_from_ipa.py --ipa /path/to/AzurPromilia.ipa
  ./re/.venv/bin/python tools/bootstrap_from_ipa.py --app-dir unpacked_ios_1.0.2/Payload/AzurPromilia.app
"""
import argparse
import os
import sys
import zipfile
from pathlib import Path

PACKAGES = (
    "raw_base_package",
    "raw_nostreaming_package",
    "raw_streaming_package",
    "default_package",
)


def extract_from_ipa(ipa_path: Path, out_root: Path, include_media: bool) -> Path:
    print(f"[1/2] 正在从 IPA 提取关键文件: {ipa_path}")
    app_dir = None
    extracted = 0
    with zipfile.ZipFile(ipa_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if info.is_dir():
                continue
            if app_dir is None and ".app/" in name and name.startswith("Payload/"):
                app_dir = out_root / (name.split(".app/", 1)[0] + ".app")
            is_meta = name.endswith("Data/Managed/Metadata/global-metadata.dat")
            is_res = "/Data/Raw/.res/" in name
            if not (is_meta or is_res):
                continue
            if is_res and not include_media and "/default_package/" in name and name.endswith(".r"):
                continue
            target = out_root / name
            if target.exists() and target.stat().st_size == info.file_size:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
            extracted += 1
    if app_dir is None:
        raise RuntimeError("IPA 中未找到 Payload/*.app 目录")
    print(f"      已提取 {extracted} 个文件 -> {app_dir}")
    return app_dir


def xor40_if_needed(raw: bytes) -> bytes:
    if raw[:4] == b"OOY\x00":
        return raw
    dec = bytes(b ^ 0x40 for b in raw)
    if dec[:4] != b"OOY\x00":
        raise ValueError(f"无法识别的 YooAsset 清单头: {raw[:4].hex()}")
    return dec


def stage_base_res_to_hotupdate(base_res: Path, hot_res: Path) -> None:
    print(f"[2/2] 正在将首包 .res 挂载为工具链兼容布局: {hot_res}")
    for pkg in PACKAGES:
        src_pkg = base_res / pkg
        if not src_pkg.is_dir():
            print(f"  - 跳过缺失包: {pkg}")
            continue
        mdir = hot_res / pkg / "ManifestFiles"
        bdir = hot_res / pkg / "BundleFiles"
        mdir.mkdir(parents=True, exist_ok=True)
        bdir.mkdir(parents=True, exist_ok=True)

        m_cnt = 0
        r_cnt = 0
        for item in sorted(src_pkg.iterdir()):
            if not item.is_file():
                continue
            if item.name.startswith("00_") and item.name.endswith(".bytes"):
                dst = mdir / item.name
                if not dst.exists():
                    dst.write_bytes(xor40_if_needed(item.read_bytes()))
                    m_cnt += 1
            elif item.name.endswith(".r"):
                dst = bdir / item.name
                if not dst.exists() and not dst.is_symlink():
                    os.symlink(item.resolve(), dst)
                    r_cnt += 1
        print(f"  - {pkg:24s}: 清单 +{m_cnt}, 软链 .r 包体 +{r_cnt}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--ipa", type=Path, default=None, help="官方 iOS .ipa 文件路径")
    ap.add_argument(
        "--app-dir",
        type=Path,
        default=Path("unpacked_ios_1.0.2/Payload/AzurPromilia.app"),
        help="已解压的 .app 目录路径（与 --ipa 二选一）",
    )
    ap.add_argument("--out-unpack", type=Path, default=Path("unpacked_ios_1.0.2"), help="IPA 解压目录")
    ap.add_argument("--hot-res", type=Path, default=Path("hotupdate/.res"), help="兼容资源根目录")
    ap.add_argument("--include-media", action="store_true", help="一并提取 default_package/*.r 音画资源包（体积较大）")
    args = ap.parse_args()

    app_dir = args.app_dir
    if args.ipa is not None:
        if not args.ipa.is_file():
            print(f"ERROR: IPA 不存在: {args.ipa}", file=sys.stderr)
            return 1
        app_dir = extract_from_ipa(args.ipa.resolve(), args.out_unpack.resolve(), args.include_media)

    base_res = app_dir / "Data" / "Raw" / ".res"
    if not base_res.is_dir():
        print(f"ERROR: 未找到首包资源目录: {base_res}", file=sys.stderr)
        return 1

    stage_base_res_to_hotupdate(base_res, args.hot_res.resolve())
    meta = app_dir / "Data" / "Managed" / "Metadata" / "global-metadata.dat"
    print("\n初始化完成！下一步可按 MANUAL.md 依次运行：")
    print("  1) ./re/.venv/bin/python tools/unpack_hotupdate_all.py --phases 1")
    print("  2) ./re/.venv/bin/python tools/export_all_tables_and_dlls.py --platform ios --skip-gmeta")
    print("  3) ./re/.venv/bin/python tools/pb_to_proto.py")
    print("  4) ./re/.venv/bin/python tools/lua53_decompile.py")
    if meta.is_file():
        print(f"  5) ./re/.venv/bin/python tools/il2cpp/decrypt_metadata.py --in {meta}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
