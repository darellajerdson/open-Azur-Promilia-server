#!/usr/bin/env python3
"""导出音游玩法（MusicGame）全局判定常量、6 档评级阈值与曲目谱面索引 -> extracted/exported/music_game_tracks.json。

数据源（按优先级融合）：
  1. `hotupdate/.res/default_package/ManifestFiles/00_default_package_<ver>.bytes`（OOY 清单内全部
     `Assets/ResourcesAssets/Config/MusicGame/*.asset` 谱面与 `music_game_config.asset` 索引；
     若对应 `.r` UnityFS 资源包已在本地镜像，则自动用 UnityPy + UnityCN 密钥解析真实音符数/BPM/时长/参数）；
  2. `re/il2cpp/libil2cpp.so` 实证常量基线：
     - `MusicGameConfig..ctor @ 0x0e7b5e50`（单键判定窗 `0.03/0.10/0.30s`、5 档权重 `1.0/0.8/0.6/0.0/0.0`、
       6 档评级阈值 `1.00/0.95/0.90/0.85/0.80/0.60` 输出 7 级 `0..6`、长按额外连击分 `0.5`）
     - `MusicGameLogicManager.IsInBothDownWindow @ 0x0e7b99e0`（`.rodata @ 0x04aa0af8 = 0.04f` 即 40ms 双押容差）
  3. `extracted/config_tables/json/playable_track.json`（10 行）与 `playable.json`（含 `playScore` / `statusReward` 的评分玩法）。

用法：
  ./re/.venv/bin/python tools/export_music_game.py [--platform ios|android] [--version <ver>]
"""
import argparse
import json
import os
import re
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from export_all_tables_and_dlls import (  # noqa: E402
    find_pack_in_res,
    parse_ooy_vid_to_r,
    resolve_hotupdate_paths,
)

UNITYCN_KEY = "z4l23bh5#35h&321"
MANJUU_UNITYCN_SIGNATURE = b"#$manjuuunity*!@"
MANJUU_FALLBACK_UNITY_VERSION = "2022.3.50f1"
_BPM_RE = re.compile(r"(?:BPM|T)_?(\d{2,3})", re.I)


def configure_unitypy_manjuu():
    """配置 UnityPy 以兼容蛮啾定制 UnityCN 块签名（#$manjuuunity*!@）与无头版本回退。"""
    import warnings  # noqa: WPS433

    import UnityPy  # noqa: WPS433
    from UnityPy.helpers import ArchiveStorageManager  # noqa: WPS433

    ArchiveStorageManager.UNITY3D_SIGNATURE = MANJUU_UNITYCN_SIGNATURE
    UnityPy.config.FALLBACK_UNITY_VERSION = MANJUU_FALLBACK_UNITY_VERSION
    if hasattr(UnityPy, "set_assetbundle_decrypt_key"):
        UnityPy.set_assetbundle_decrypt_key(UNITYCN_KEY)
    warnings.filterwarnings("ignore", message="No valid Unity version found")
    return UnityPy


def self_test_unitycn(res_dir: str, max_files: int = 3) -> dict:
    """使用本地 default_package 真实 .r 包验证 Manjuu UnityCN 块解密与对象反序列化链路。"""
    import glob  # noqa: WPS433

    UnityPy = configure_unitypy_manjuu()
    rfiles = sorted(glob.glob(os.path.join(res_dir, "default_package", "BundleFiles", "*.r")))
    if not rfiles:
        return {"tested_files": 0, "ok_sub_bundles": 0, "failed_sub_bundles": 0, "objects": 0}
    ok_subs = 0
    fail_subs = 0
    total_objs = 0
    for rf in rfiles[:max_files]:
        raw = open(rf, "rb").read()
        for sub in _split_vfs_unityfs(raw)[:2]:
            try:
                env = UnityPy.load(sub)
                total_objs += sum(1 for _ in env.objects)
                ok_subs += 1
            except Exception:
                fail_subs += 1
    return {
        "tested_files": min(len(rfiles), max_files),
        "ok_sub_bundles": ok_subs,
        "failed_sub_bundles": fail_subs,
        "objects": total_objs,
    }

# 从 libil2cpp.so MusicGameConfig..ctor (0x0e7b5e50) 与 IsInBothDownWindow (0x0e7b99e0) 实读的客户端真值常量
IL2CPP_MUSIC_GAME_DEFAULTS = {
    "both_down_window_sec": 0.04,  # .rodata @ 0x04aa0af8 (40ms)
    "note_create_window_sec": 2.0,  # DefaultNoteCreateWindow
    "judge_windows_sec": {
        "perfect": 0.03,  # GoodPerfectThreshold
        "good": 0.10,     # BadGoodThreshold
        "normal": 0.30,   # MissBadThreshold
    },
    "score_weights": {
        "perfect": 1.0,   # SingleScorePerfect
        "good": 0.8,      # SingleScoreGood
        "normal": 0.6,    # SingleScoreNormal
        "wrong": 0.0,     # SingleScoreWrong
        "miss": 0.0,      # SingleScoreMiss
    },
    "long_note_combo_score": 0.5,            # SingleScoreLongNoteCombo
    "long_note_combo_add_time_sec": 0.5,     # SingleScoreLongNoteComboAddTime
    "fever_threshold": 0.6,                  # FeverThreshold
    "rating_thresholds": [
        {"rate": 6, "grade": "SSS", "min_ratio": 1.00},  # SSS_SS
        {"rate": 5, "grade": "SS", "min_ratio": 0.95},   # SS_S
        {"rate": 4, "grade": "S", "min_ratio": 0.90},    # S_A
        {"rate": 3, "grade": "A", "min_ratio": 0.85},    # A_B
        {"rate": 2, "grade": "B", "min_ratio": 0.80},    # B_C
        {"rate": 1, "grade": "C", "min_ratio": 0.60},    # C_D
        {"rate": 0, "grade": "D", "min_ratio": 0.00},    # < C_D
    ],
    "lag_adjustment_per_level_sec": 0.017,
    "lag_adjustment_level_count": 25,
}


def _split_vfs_unityfs(raw: bytes) -> list[bytes]:
    """切分 VFS .r 合并容器中的所有 UnityFS 子包。"""
    subs = []
    pos = 0
    n = len(raw)
    while pos < n:
        idx = raw.find(b"UnityFS\x00", pos)
        if idx < 0:
            break
        p = idx + 12
        try:
            p = raw.index(b"\x00", p) + 1
            p = raw.index(b"\x00", p) + 1
            total_sz = struct.unpack_from(">Q", raw, p)[0]
        except (ValueError, struct.error):
            break
        if total_sz <= 0 or idx + total_sz > n:
            break
        subs.append(raw[idx : idx + total_sz])
        pos = idx + total_sz
    return subs


def _try_parse_bundle_tracks(rpath: str) -> tuple[dict | None, dict]:
    """若本地存在对应 .r 包，则通过 Manjuu UnityCN 补丁后的 UnityPy 提取 MusicGameConfig 与 MusicGameTrackConfig。"""
    if not rpath or not os.path.exists(rpath):
        return None, {}
    try:
        UnityPy = configure_unitypy_manjuu()
    except Exception:
        return None, {}

    cfg_override = None
    parsed_tracks = {}
    raw = open(rpath, "rb").read()
    for sub in _split_vfs_unityfs(raw):
        try:
            env = UnityPy.load(sub)
        except Exception:
            continue
        for obj in env.objects:
            if obj.type.name == "TextAsset":
                try:
                    d = obj.read()
                    nm = getattr(d, "m_Name", "")
                    if not nm:
                        continue
                    txt = d.m_Script if isinstance(d.m_Script, str) else bytes(d.m_Script).decode("utf-8", "ignore")
                    jdoc = json.loads(txt)
                    notes = jdoc.get("notes") or []
                    if isinstance(notes, list):
                        long_cnt = sum(1 for x in notes if isinstance(x, dict) and float(x.get("duration") or 0) > 0)
                        parsed_tracks[nm] = {
                            "duration_sec": round(float(jdoc.get("duration") or 0.0), 3),
                            "bpm": round(float(jdoc.get("bpm") or 0.0), 3),
                            "note_count": len(notes),
                            "long_note_count": long_cnt,
                            "parsed_from": "unityfs_json",
                        }
                except Exception:
                    continue
            elif obj.type.name == "MonoBehaviour":
                try:
                    tt = obj.read_typetree()
                except Exception:
                    continue
                nm = str(tt.get("m_Name") or "")
                if "SingleScorePerfect" in tt and "SSS_SS" in tt:
                    cfg_override = {
                        "note_create_window_sec": round(float(tt.get("DefaultNoteCreateWindow", 2.0)), 4),
                        "judge_windows_sec": {
                            "perfect": round(float(tt.get("GoodPerfectThreshold", 0.03)), 4),
                            "good": round(float(tt.get("BadGoodThreshold", 0.10)), 4),
                            "normal": round(float(tt.get("MissBadThreshold", 0.30)), 4),
                        },
                        "score_weights": {
                            "perfect": round(float(tt.get("SingleScorePerfect", 1.0)), 4),
                            "good": round(float(tt.get("SingleScoreGood", 0.8)), 4),
                            "normal": round(float(tt.get("SingleScoreNormal", 0.6)), 4),
                            "wrong": round(float(tt.get("SingleScoreWrong", 0.0)), 4),
                            "miss": round(float(tt.get("SingleScoreMiss", 0.0)), 4),
                        },
                        "long_note_combo_score": round(float(tt.get("SingleScoreLongNoteCombo", 0.5)), 4),
                        "long_note_combo_add_time_sec": round(float(tt.get("SingleScoreLongNoteComboAddTime", 0.5)), 4),
                        "fever_threshold": round(float(tt.get("FeverThreshold", 0.6)), 4),
                        "rating_thresholds": [
                            {"rate": 6, "grade": "SSS", "min_ratio": round(float(tt.get("SSS_SS", 1.00)), 4)},
                            {"rate": 5, "grade": "SS", "min_ratio": round(float(tt.get("SS_S", 0.95)), 4)},
                            {"rate": 4, "grade": "S", "min_ratio": round(float(tt.get("S_A", 0.90)), 4)},
                            {"rate": 3, "grade": "A", "min_ratio": round(float(tt.get("A_B", 0.85)), 4)},
                            {"rate": 2, "grade": "B", "min_ratio": round(float(tt.get("B_C", 0.80)), 4)},
                            {"rate": 1, "grade": "C", "min_ratio": round(float(tt.get("C_D", 0.60)), 4)},
                            {"rate": 0, "grade": "D", "min_ratio": 0.00},
                        ],
                    }
                elif "notes" in tt and "bpm" in tt:
                    notes = tt.get("notes") or []
                    long_cnt = sum(1 for x in notes if isinstance(x, dict) and float(x.get("duration") or 0) > 0)
                    parsed_tracks[nm] = {
                        "duration_sec": round(float(tt.get("duration") or 0.0), 3),
                        "bpm": round(float(tt.get("bpm") or 0.0), 3),
                        "note_count": len(notes),
                        "long_note_count": long_cnt,
                        "parsed_from": "unityfs_monobehaviour",
                    }
    return cfg_override, parsed_tracks


def _load_rows(cfg_dir: str, name: str) -> list[dict]:
    p = os.path.join(cfg_dir, name)
    if not os.path.exists(p):
        return []
    return json.load(open(p, encoding="utf-8")).get("rows", [])


def main() -> None:
    t0 = time.time()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--platform", choices=["android", "ios"], default="ios")
    ap.add_argument("--version", default=None)
    ap.add_argument("--cfg-dir", default=None)
    ap.add_argument("--out", default="extracted/exported/music_game_tracks.json")
    ap.add_argument("--self-test-unitycn", action="store_true", help="使用本地真实 .r 包自检 Manjuu UnityCN 解密后退出")
    args = ap.parse_args()

    paths = resolve_hotupdate_paths(args.platform, args.version)
    res_dir, ver, vlist = paths["res_dir"], paths["version"], paths["vlist"]
    if args.self_test_unitycn:
        st = self_test_unitycn(res_dir)
        print(f"[music_game:unitycn_self_test] {json.dumps(st, ensure_ascii=False)}")
        if st["tested_files"] > 0 and (st["ok_sub_bundles"] == 0 or st["failed_sub_bundles"] > 0 or st["objects"] == 0):
            raise SystemExit(1)
        return
    cfg_dir = args.cfg_dir or "extracted/config_tables/json"

    constants = json.loads(json.dumps(IL2CPP_MUSIC_GAME_DEFAULTS))
    config_source = "il2cpp_rodata_defaults"
    config_bundle = None
    config_bundle_present = False

    # 1. 从 default_package OOY 清单收集全部 MusicGame 资产并检测本地 .r 包
    dp_manifest = os.path.join(res_dir, "default_package", "ManifestFiles", f"00_default_package_{ver}.bytes")
    tracks = {}
    bundles_to_try = set()
    if os.path.exists(dp_manifest):
        vid_to_r = parse_ooy_vid_to_r(dp_manifest)
        for vid, rname in vid_to_r.items():
            if vid >= len(vlist):
                continue
            apath = vlist[vid]
            if "/Config/MusicGame/" not in apath:
                continue
            rpath = find_pack_in_res(res_dir, "default_package", rname)
            exists = bool(rpath and os.path.exists(rpath))
            if exists:
                bundles_to_try.add(rpath)
            bname = os.path.basename(apath)
            stem, ext = os.path.splitext(bname)
            if bname == "music_game_config.asset":
                config_bundle = rname
                config_bundle_present = exists
                continue
            if ext.lower() not in (".asset", ".json"):
                continue
            ent = tracks.setdefault(
                stem,
                {
                    "track_id": stem,
                    "asset_path": apath if ext.lower() == ".asset" else "",
                    "json_path": apath if ext.lower() == ".json" else "",
                    "bundle_file": rname,
                    "bundle_present": exists,
                    "bpm": None,
                    "duration_sec": None,
                    "note_count": None,
                    "long_note_count": None,
                    "max_theoretical_score": None,
                },
            )
            if ext.lower() == ".asset":
                ent["asset_path"] = apath
                ent["bundle_file"] = rname
                ent["bundle_present"] = exists
            elif ext.lower() == ".json":
                ent["json_path"] = apath
            mb = _BPM_RE.search(stem)
            if mb and ent["bpm"] is None:
                ent["bpm"] = int(mb.group(1))

    # 2. 若本地已镜像对应 UnityFS .r 包，自动解包覆盖真实参数与音符数
    parsed_bundles = 0
    for rpath in sorted(bundles_to_try):
        cfg_ov, pt = _try_parse_bundle_tracks(rpath)
        if cfg_ov:
            constants.update(cfg_ov)
            config_source = "unityfs_bundle"
        for tname, info in pt.items():
            if tname in tracks:
                tracks[tname].update(info)
                w_perf = constants["score_weights"]["perfect"]
                tracks[tname]["max_theoretical_score"] = round(info["note_count"] * w_perf, 4)
        parsed_bundles += 1

    # 3. 关联 playable_track.json（10 行）与 playable.json 中携带 playScore 的评分玩法
    playable_tracks = {
        str(r["id"]): {
            "id": int(r["id"]),
            "playable_type": int(r.get("playableType") or 0),
            "track_type": str(r.get("trackType") or ""),
            "mark_type": int(r.get("markType") or 0),
        }
        for r in _load_rows(cfg_dir, "playable_track.json")
    }

    scored_playables = {}
    for r in _load_rows(cfg_dir, "playable.json"):
        ps = str(r.get("playScore") or "").strip()
        if not ps:
            continue
        scores = [int(t) for t in ps.split("|") if t.strip().isdigit()]
        rewards = [int(t) for t in str(r.get("statusReward") or "").split("|") if t.strip().isdigit()]
        scored_playables[str(r["id"])] = {
            "playable_id": int(r["id"]),
            "type": int(r.get("type") or 0),
            "step_max": int(r.get("stepMax") or 0),
            "play_score_thresholds": scores,
            "status_rewards": rewards,
        }

    doc = {
        "_source": (
            f"S-26 MusicGame constants ({config_source}) + OOY default_package Config/MusicGame ({len(tracks)} tracks) "
            f"+ playable_track.json ({len(playable_tracks)}) + playable.json scored ({len(scored_playables)})"
        ),
        "version": ver,
        "config_asset": {
            "asset_path": "Assets/ResourcesAssets/Config/MusicGame/music_game_config.asset",
            "bundle_file": config_bundle,
            "bundle_present": config_bundle_present,
            "constants_source": config_source,
        },
        "constants": constants,
        "summary": {
            "track_count": len(tracks),
            "tracks_parsed_from_bundle": sum(1 for t in tracks.values() if t.get("note_count") is not None),
            "playable_track_count": len(playable_tracks),
            "scored_playable_count": len(scored_playables),
            "rating_grade_count": len(constants["rating_thresholds"]),
            "both_down_window_ms": round(constants["both_down_window_sec"] * 1000),
        },
        "tracks": dict(sorted(tracks.items())),
        "playable_tracks": playable_tracks,
        "scored_playables": scored_playables,
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    sz_kb = os.path.getsize(args.out) / 1024.0
    print(
        f"[music_game] v{ver} constants={config_source} tracks={len(tracks)} "
        f"(bundle_parsed={doc['summary']['tracks_parsed_from_bundle']}) "
        f"playable_tracks={len(playable_tracks)} scored_playables={len(scored_playables)} "
        f"-> {args.out} ({sz_kb:.1f} KB, {time.time() - t0:.2f}s)"
    )


if __name__ == "__main__":
    main()
