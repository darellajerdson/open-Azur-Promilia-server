#!/usr/bin/env python3
"""还原 `global-metadata.dat` 的 `CODEPHIL` 64 列 3 阶段块变换（基于 re/gmeta_cipher_key.json）。

用法：
  ./re/.venv/bin/python tools/il2cpp/decrypt_metadata.py \
      --in <path/to/global-metadata.dat> \
      [--out re/il2cpp/global-metadata.decrypted.dat]
"""
import argparse
import json
import os
import struct
import time

import numpy as np


def rol8(arr: np.ndarray, k: int) -> np.ndarray:
    a = arr.astype(np.uint16)
    return (((a << k) | (a >> (8 - k))) & 0xFF).astype(np.uint8)


def decrypt_global_metadata(raw: bytes, key_path: str = "re/gmeta_cipher_key.json") -> bytes:
    gk = json.load(open(key_path, encoding="utf-8"))
    base_off = int(gk["base_offset"])  # 0x148
    bs = int(gk["block_size"])         # 64
    perm = np.array(gk["perm"], dtype=np.int32)

    body = raw[base_off:]
    n_blocks = len(body) // bs
    tail = body[n_blocks * bs :]
    mat = np.frombuffer(body[: n_blocks * bs], dtype=np.uint8).reshape(n_blocks, bs)

    # Stage 1: 60 static column LUTs
    dec = np.empty_like(mat)
    for q_str, rule in gk["static_rules"].items():
        q = int(q_str)
        lut = np.array(rule["lut"], dtype=np.uint8)
        dec[:, q] = lut[mat[:, q]]

    # Stage 2: 4 dynamic coupled columns (2, 18, 42, 63)
    # q=2: plain[2] = (raw[2] - 3 - ((dec[20] << 1) & 0xFF)) & 0xFF
    dec[:, 2] = ((mat[:, 2].astype(np.int32) - 3 - ((dec[:, 20].astype(np.int32) << 1) & 0xFF)) & 0xFF).astype(np.uint8)
    # q=18: plain[18] = ((((raw[18] - raw[10] + 1) & 0xFF) ^ 19) - 13) & 0xFF
    t18 = ((mat[:, 18].astype(np.int32) - mat[:, 10].astype(np.int32) + 1) & 0xFF) ^ 19
    dec[:, 18] = ((t18 - 13) & 0xFF).astype(np.uint8)
    # q=42: 2D LUT indexed by [raw[6], raw[42]]
    lut42 = np.array(gk["dynamic_rules"]["42"]["lut_2d"], dtype=np.uint8)
    dec[:, 42] = lut42[mat[:, 6], mat[:, 42]]
    # q=63: f63 = ((((dec[10] << 1) & 0xFF) ^ 72) + 2 - (dec[10] >> 7)) & 0xFF; plain[63] = ((((raw[63] - f63 + 1) & 0xFF) ^ 19) - 13) & 0xFF
    d10 = dec[:, 10].astype(np.int32)
    f63 = ((((d10 << 1) & 0xFF) ^ 72) + 2 - (d10 >> 7)) & 0xFF
    t63 = ((mat[:, 63].astype(np.int32) - f63 + 1) & 0xFF) ^ 19
    dec[:, 63] = ((t63 - 13) & 0xFF).astype(np.uint8)

    # Stage 3: Column permutation (apply perm: out[:, i] = dec[:, perm[i]])
    out_mat = dec[:, perm]
    out = raw[:base_off] + out_mat.tobytes() + tail

    # Sanity check: CODEPHIL @ 0x148 & IL2CPP magic 0xFAB11BAF @ 0x150
    sig = out[base_off : base_off + 8]
    if sig != b"CODEPHIL":
        # Fallback if perm direction is inverse
        inv_perm = np.argsort(perm)
        out_mat = dec[:, inv_perm]
        out = raw[:base_off] + out_mat.tobytes() + tail
        sig = out[base_off : base_off + 8]
    magic, ver = struct.unpack_from("<II", out, base_off + 8)
    if sig != b"CODEPHIL" or magic not in (0xFAB11BAF, 0xFABD1BAF):
        raise RuntimeError(f"Decryption verification failed: sig={sig!r} magic={hex(magic)} ver={ver}")
    return out


def main() -> None:
    t0 = time.time()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--in", dest="inp", required=True, help="待还原的加密 global-metadata.dat 路径")
    ap.add_argument("--out", default="re/il2cpp/global-metadata.decrypted.dat")
    ap.add_argument("--key", default="re/gmeta_cipher_key.json")
    args = ap.parse_args()

    raw = open(args.inp, "rb").read()
    dec = decrypt_global_metadata(raw, args.key)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "wb") as fh:
        fh.write(dec)
    magic, ver = struct.unpack_from("<II", dec, 0x150)
    print(f"[decrypt_metadata] OK ({len(dec):,} B, sig=CODEPHIL, magic=0x{magic:08X}, ver={ver}) -> {args.out} ({time.time() - t0:.2f}s)")


if __name__ == "__main__":
    main()
