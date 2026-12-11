#!/usr/bin/env python3
"""从 AzurConfig.bytes 导出全量技能时间轴、子弹触发元素与关键行为帧窗 -> extracted/exported/skill_timelines.json。

数据源：
  - `ConfigSkillControlConfig` (`skill_control_<skillId>.asset`)
  - `ConfigBulletConfig`（全量 5,230 条，经 `bulletLogicObjects -> actionObjects -> actionElementParameter -> elementInfos` 精确关联子弹触发 ElementId）
  - 关键战斗行为帧窗：`ConfigSkillTimelineData`、`ConfigHeroReboundBehaviorData`（弹反窗）、
    `ConfigDodgeBehaviorData`（闪避/魔女时间窗）、`ConfigSpecialStateBehaviorData`（无敌/霸体窗）、
    `ConfigSummonBehaviorData`（召唤物 ID 与数量上限）、`ConfigPreCheckBehaviorV2Data` / `ConfigPreCheckBehaviorData`、
    `ConfigBattleQTEBehaviorData`
  - `skillsub_logic.json`（技能冷却、时长与消耗）

向后兼容约束：
  - 保留 `timelines[skill_id].{elements, bullets, bullet_count, media, record_bytes, cd_ms, sp_cost}`
    及顶层 `version`, `behavior_record_counts`, `skill_count`, `timelines`；
  - 解除 `bullets` 8 条截断，并向后兼容地增补 `timelines[skill_id].{bullet_elements, behavior_windows}`
    与顶层 `bullets`、`behaviors`。

用法：
  ./re/.venv/bin/python tools/export_skill_timelines.py [--platform ios|android] [--version <ver>]
"""
import argparse
import collections
import json
import math
import os
import re
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from export_all_tables_and_dlls import fast_decrypt_paginated_file, resolve_hotupdate_paths  # noqa: E402
from export_battle_elements import iter_section_records, locate_azurconfig, parse_type_directory  # noqa: E402

_SCC_RE = re.compile(r"skill_control_(\d+)\.asset$")
_AST_RE = re.compile(r"ast_(\d+)\.asset$")


def _read_f32(blob: bytes, off: int) -> float:
    if off + 4 > len(blob):
        return 0.0
    v = struct.unpack_from("<f", blob, off)[0]
    return round(float(v), 4) if math.isfinite(v) and abs(v) < 1e9 else 0.0


def _read_int_array(blob: bytes, ptr_off: int) -> list[int]:
    if ptr_off + 4 > len(blob):
        return []
    ptr = struct.unpack_from("<I", blob, ptr_off)[0]
    if not (0x1018 < ptr < len(blob) - 4):
        return []
    n = struct.unpack_from("<I", blob, ptr)[0]
    if not (0 < n <= 256) or ptr + 4 + n * 4 > len(blob):
        return []
    return list(struct.unpack_from(f"<{n}i", blob, ptr + 4))


def parse_bullets(blob: bytes, vlist: list, sec_map: dict) -> dict:
    """精确解析全量 ConfigBulletConfig（5,230 条）并追踪子弹命中注入的 ElementId。"""
    sec = sec_map.get("ConfigBulletConfig")
    if not sec:
        return {}
    out = {}
    blob_len = len(blob)
    for path, ro in iter_section_records(blob, vlist, sec["off"]):
        if ro + 0x1F6 > blob_len:
            continue
        bname = os.path.basename(path)
        bid = struct.unpack_from("<I", blob, ro + 0x1DD)[0]
        btype = struct.unpack_from("<i", blob, ro + 0x169)[0]
        ctype = struct.unpack_from("<i", blob, ro + 0x149)[0]
        mtype = struct.unpack_from("<i", blob, ro + 0x151)[0]
        reb_sid = struct.unpack_from("<i", blob, ro + 0x16D)[0]
        reb_sub = struct.unpack_from("<i", blob, ro + 0x175)[0]
        dur = struct.unpack_from("<i", blob, ro + 0x179)[0]
        dmg_eff = struct.unpack_from("<i", blob, ro + 0x17D)[0]
        spd = _read_f32(blob, ro + 0x185)
        rad = _read_f32(blob, ro + 0x1A9)
        can_reb = bool(blob[ro + 0x1F5])

        # 追踪 bulletLogicObjects(0x119) -> actionObjects(0x04) -> actionElementParameter(0x0c) -> elementInfos(0x00) -> elementId(0x00)
        elems = set()
        blo_ptr = struct.unpack_from("<I", blob, ro + 0x119)[0]
        if 0x1018 < blo_ptr < blob_len - 4:
            blo_n = struct.unpack_from("<I", blob, blo_ptr)[0]
            if 0 < blo_n <= 128 and blo_ptr + 4 + blo_n * 4 <= blob_len:
                for i in range(blo_n):
                    lo = struct.unpack_from("<I", blob, blo_ptr + 4 + i * 4)[0]
                    if not (0x1018 < lo < blob_len - 12):
                        continue
                    ao_ptr = struct.unpack_from("<I", blob, lo + 0x04)[0]
                    if not (0x1018 < ao_ptr < blob_len - 4):
                        continue
                    ao_n = struct.unpack_from("<I", blob, ao_ptr)[0]
                    if not (0 < ao_n <= 128) or ao_ptr + 4 + ao_n * 4 > blob_len:
                        continue
                    for j in range(ao_n):
                        ao = struct.unpack_from("<I", blob, ao_ptr + 4 + j * 4)[0]
                        if not (0x1018 < ao < blob_len - 0x48):
                            continue
                        aep = struct.unpack_from("<I", blob, ao + 0x0C)[0]
                        if not (0x1018 < aep < blob_len - 5):
                            continue
                        ei_ptr = struct.unpack_from("<I", blob, aep)[0]
                        if not (0x1018 < ei_ptr < blob_len - 4):
                            continue
                        ei_n = struct.unpack_from("<I", blob, ei_ptr)[0]
                        if not (0 < ei_n <= 128) or ei_ptr + 4 + ei_n * 4 > blob_len:
                            continue
                        for k in range(ei_n):
                            ei = struct.unpack_from("<I", blob, ei_ptr + 4 + k * 4)[0]
                            if 0x1018 < ei < blob_len - 4:
                                eid = struct.unpack_from("<i", blob, ei)[0]
                                if eid > 0:
                                    elems.add(eid)

        ent = {
            "bullet_id": bid,
            "bullet_type": btype,
            "collision_type": ctype,
            "move_type": mtype,
            "speed": spd,
            "radius": rad,
            "duration_ms": dur,
        }
        if can_reb:
            ent["can_be_rebound"] = True
        if reb_sid > 0:
            ent["rebound_skill_id"] = reb_sid
        if reb_sub > 0:
            ent["rebound_sub_skill_id"] = reb_sub
        if dmg_eff > 0:
            ent["damage_effect_id"] = dmg_eff
        if elems:
            ent["elements"] = sorted(elems)
        out[bname] = ent
    return out


def parse_behavior_windows(blob: bytes, vlist: list, sec_map: dict) -> tuple[dict, dict]:
    """解析关键行为时间窗数据，返回 (by_type_summary, asset_path_to_window_list)。

    注意：同一 SubSkill `.asset` 路径在同一行为类型内可包含多条帧窗记录（如 153 条弹反窗分布在 108 个路径、
    325 条召唤分布在 136 个路径、16,118 条特殊状态分布在 7,334 个路径），且不同行为类型也共用同一
    SubSkill `.asset` 路径。因此按列表保留全部记录，绝不按路径/文件名互相覆盖。
    """
    blob_len = len(blob)
    path_index = collections.defaultdict(list)
    behaviors_out = {}

    def _parse_section(tname: str, short_key: str, extractor) -> None:
        sec = sec_map.get(tname)
        if not sec:
            return
        items = collections.defaultdict(list)
        for path, ro in iter_section_records(blob, vlist, sec["off"]):
            rec = extractor(ro)
            if rec is None:
                continue
            key = os.path.basename(path)
            items[key].append(rec)
            path_index[path].append((short_key, key, rec))
        behaviors_out[short_key] = dict(items)

    def _ext_timeline(ro: int):
        if ro + 0x55 > blob_len:
            return None
        rec = {
            "start_frame": struct.unpack_from("<i", blob, ro + 0x28)[0],
            "frame_count": struct.unpack_from("<i", blob, ro + 0x24)[0],
            "bind_type": struct.unpack_from("<i", blob, ro + 0x1C)[0],
        }
        ccf = struct.unpack_from("<i", blob, ro + 0x40)[0]
        if ccf:
            rec["cancel_camera_frame"] = ccf
        el = _read_int_array(blob, ro + 0x10)
        if el:
            rec["elements"] = el
        return rec

    def _ext_rebound(ro: int):
        if ro + 0x3D > blob_len:
            return None
        rec = {
            "start_frame": struct.unpack_from("<i", blob, ro + 0x2C)[0],
            "frame_count": struct.unpack_from("<i", blob, ro + 0x30)[0],
            "supported_rebound_types": struct.unpack_from("<i", blob, ro + 0x34)[0],
            "ignore_rebound_mark": bool(blob[ro + 0x38]),
        }
        el = _read_int_array(blob, ro + 0x04)
        if el:
            rec["elements"] = el
        return rec

    def _ext_dodge(ro: int):
        if ro + 0x2C > blob_len:
            return None
        rec = {
            "start_frame": struct.unpack_from("<i", blob, ro + 0x1C)[0],
            "frame_count": struct.unpack_from("<i", blob, ro + 0x20)[0],
            "dodge_hit_recover_time": struct.unpack_from("<i", blob, ro + 0x0C)[0],
        }
        el = _read_int_array(blob, ro + 0x04)
        if el:
            rec["elements"] = el
        return rec

    def _ext_special_state(ro: int):
        if ro + 0xAF > blob_len:
            return None
        rec = {
            "start_frame": struct.unpack_from("<i", blob, ro + 0x73)[0],
            "frame_count": struct.unpack_from("<i", blob, ro + 0x77)[0],
            "special_state_type": struct.unpack_from("<i", blob, ro + 0x5F)[0],
            "special_state": struct.unpack_from("<i", blob, ro + 0x63)[0],
        }
        el = _read_int_array(blob, ro + 0x4B)
        if el:
            rec["elements"] = el
        return rec

    def _ext_summon(ro: int):
        if ro + 0xE2 > blob_len:
            return None
        rec = {
            "start_frame": struct.unpack_from("<i", blob, ro + 0x90)[0],
            "frame_count": struct.unpack_from("<i", blob, ro + 0x94)[0],
            "summon_unit_id": struct.unpack_from("<i", blob, ro + 0xA0)[0],
            "summon_life_time": struct.unpack_from("<i", blob, ro + 0xA8)[0],
            "summon_count": struct.unpack_from("<i", blob, ro + 0xAC)[0],
            "summon_total_max_count": struct.unpack_from("<i", blob, ro + 0xB0)[0],
            "summon_level": struct.unpack_from("<i", blob, ro + 0xBC)[0],
            "die_with_owner": bool(blob[ro + 0xD5]),
            "die_with_out_battle": bool(blob[ro + 0xD6]),
        }
        el = _read_int_array(blob, ro + 0x58)
        if el:
            rec["elements"] = el
        return rec

    def _ext_precheck_v2(ro: int):
        if ro + 0x89 > blob_len:
            return None
        rec = {
            "start_frame": struct.unpack_from("<i", blob, ro + 0x6C)[0],
            "frame_count": struct.unpack_from("<i", blob, ro + 0x68)[0],
            "inject_type": struct.unpack_from("<i", blob, ro + 0x58)[0],
            "inject_directly_target_type": struct.unpack_from("<i", blob, ro + 0x5C)[0],
            "lock_type": struct.unpack_from("<i", blob, ro + 0x60)[0],
            "ring_angle": _read_f32(blob, ro + 0x80),
        }
        el = _read_int_array(blob, ro + 0x54)
        if el:
            rec["elements"] = el
        return rec

    def _ext_precheck_v1(ro: int):
        if ro + 0x89 > blob_len:
            return None
        rec = {
            "start_frame": struct.unpack_from("<i", blob, ro + 0x54)[0],
            "frame_count": struct.unpack_from("<i", blob, ro + 0x50)[0],
            "collision_type": struct.unpack_from("<i", blob, ro + 0x64)[0],
            "lock_type": struct.unpack_from("<i", blob, ro + 0x70)[0],
            "precheck_type": struct.unpack_from("<i", blob, ro + 0x74)[0],
            "radius": _read_f32(blob, ro + 0x7C),
        }
        el = _read_int_array(blob, ro + 0x2C)
        if el:
            rec["elements"] = el
        return rec

    def _ext_qte(ro: int):
        if ro + 0x7B > blob_len:
            return None
        rec = {
            "start_frame": struct.unpack_from("<i", blob, ro + 0x4C)[0],
            "frame_count": struct.unpack_from("<i", blob, ro + 0x48)[0],
            "input_type": struct.unpack_from("<i", blob, ro + 0x1C)[0],
            "qte_duration": _read_f32(blob, ro + 0x5C),
        }
        el = _read_int_array(blob, ro + 0x18)
        if el:
            rec["elements"] = el
        return rec

    _parse_section("ConfigSkillTimelineData", "skill_timeline", _ext_timeline)
    _parse_section("ConfigHeroReboundBehaviorData", "hero_rebound", _ext_rebound)
    _parse_section("ConfigDodgeBehaviorData", "dodge", _ext_dodge)
    _parse_section("ConfigSpecialStateBehaviorData", "special_state", _ext_special_state)
    _parse_section("ConfigSummonBehaviorData", "summon", _ext_summon)
    _parse_section("ConfigPreCheckBehaviorV2Data", "precheck_v2", _ext_precheck_v2)
    _parse_section("ConfigPreCheckBehaviorData", "precheck", _ext_precheck_v1)
    _parse_section("ConfigBattleQTEBehaviorData", "battle_qte", _ext_qte)

    return behaviors_out, path_index


def main() -> None:
    t0 = time.time()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--platform", choices=["android", "ios"], default="ios")
    ap.add_argument("--version", default=None)
    ap.add_argument("--cfg-dir", default=None)
    ap.add_argument("--out", default="extracted/exported/skill_timelines.json")
    args = ap.parse_args()

    paths = resolve_hotupdate_paths(args.platform, args.version)
    az_path = locate_azurconfig(paths)
    cfg_dir = args.cfg_dir or "extracted/config_tables/json"
    blob = fast_decrypt_paginated_file(az_path)
    vlist = paths["vlist"]
    directory = parse_type_directory(blob, vlist)
    sec_map = {d["short"]: d for d in directory}

    # 1. 解析全量 ConfigBulletConfig（5,230 条）及关联元素
    bullets_catalog = parse_bullets(blob, vlist, sec_map)
    bullets_with_elems = sum(1 for v in bullets_catalog.values() if v.get("elements"))

    # 2. 解析全部关键行为时间窗
    behaviors_catalog, path_to_beh = parse_behavior_windows(blob, vlist, sec_map)

    # 3. 预索引 VString -> (elem / bullet / media / behavior)
    vid_to_elem = {}
    vid_to_bullet = {}
    vid_to_media = {}
    vid_to_beh = {}
    for i, s in enumerate(vlist):
        if s in path_to_beh:
            vid_to_beh[i] = path_to_beh[s]
        if "/Battle/Element/" in s and s.endswith(".asset"):
            m = _AST_RE.search(s)
            if m:
                vid_to_elem[i] = int(m.group(1))
        elif ("/Bullet/" in s or "/BulletList/" in s) and s.endswith(".asset"):
            vid_to_bullet[i] = os.path.basename(s)
        elif s.startswith(("Play_SFX_", "Play_VO_", "eff_", "FX_")):
            vid_to_media[i] = s

    # 4. 从 skillsub_logic.json 收集技能基础冷却与消耗（主键为 skillId）
    logic_by_skill = {}
    sl_path = os.path.join(cfg_dir, "skillsub_logic.json")
    if os.path.exists(sl_path):
        for r in json.load(open(sl_path, encoding="utf-8"))["rows"]:
            sid = int(r.get("skillId", 0) or r.get("id", 0))
            if sid:
                logic_by_skill[sid] = {
                    "cd_ms": int(r.get("coolDown", 0) or 0),
                    "sp_cost": int(r.get("spCost", 0) or 0),
                }

    # 5. 遍历 ConfigSkillControlConfig，取消 bullets 截断，并关联子弹触发元素与行为帧窗
    timelines = {}
    scc_sec = sec_map.get("ConfigSkillControlConfig")
    skills_with_bullet_elems = 0
    skills_with_windows = 0
    skills_with_rebound = 0
    skills_with_positive_cd = 0
    if scc_sec:
        scc_soff = scc_sec["off"]
        scc_recs = sorted(iter_section_records(blob, vlist, scc_soff), key=lambda x: x[1])
        for idx, (path, ro) in enumerate(scc_recs):
            m = _SCC_RE.search(path)
            if not m:
                continue
            sid = int(m.group(1))
            end = scc_recs[idx + 1][1] if idx + 1 < len(scc_recs) else scc_soff
            elems = set()
            bullets = set()
            media = set()
            win_by_kind = collections.defaultdict(list)
            seen_beh_vids = set()
            for pos in range(ro, end - 3, 2):
                v = struct.unpack_from("<I", blob, pos)[0]
                e = vid_to_elem.get(v)
                if e is not None:
                    elems.add(e)
                else:
                    b = vid_to_bullet.get(v)
                    if b is not None:
                        bullets.add(b)
                    else:
                        md = vid_to_media.get(v)
                        if md is not None and len(media) < 16:
                            media.add(md)
                if v not in seen_beh_vids:
                    behs = vid_to_beh.get(v)
                    if behs is not None:
                        seen_beh_vids.add(v)
                        for bkind, _bkey, brec in behs:
                            win_by_kind[bkind].append(brec)

            # 汇总该技能所有子弹触发的元素（解决子弹注入元素无法反查回技能的盲区）
            bullet_elems = set()
            for bn in bullets:
                binfo = bullets_catalog.get(bn)
                if binfo and binfo.get("elements"):
                    bullet_elems.update(binfo["elements"])

            ent = {
                "elements": sorted(elems),
                "bullet_count": len(bullets),
                "record_bytes": end - ro,
            }
            if bullets:
                # 取消旧版 [:8] 截断，完整保留全部子弹引用
                ent["bullets"] = sorted(bullets)
            if bullet_elems:
                ent["bullet_elements"] = sorted(bullet_elems)
                skills_with_bullet_elems += 1
            if media:
                ent["media"] = sorted(media)
            if win_by_kind:
                ent["behavior_windows"] = {
                    k: v for k, v in sorted(win_by_kind.items())
                }
                skills_with_windows += 1
                if "hero_rebound" in win_by_kind:
                    skills_with_rebound += 1
            if sid in logic_by_skill:
                ent.update(logic_by_skill[sid])
                if logic_by_skill[sid]["cd_ms"] > 0:
                    skills_with_positive_cd += 1
            timelines[str(sid)] = ent

    behavior_counts = {
        nm: sec_map[nm]["records"]
        for nm in (
            "ConfigSkillControlConfig",
            "ConfigSkillTimelineData",
            "ConfigBulletConfig",
            "ConfigAnimatorStateTimeLineData",
            "ConfigEventBridgeBehaviorData",
            "ConfigInjectToOwnElementBehaviorData",
            "ConfigInjectToTargetKeyFrameBehaviorData",
            "ConfigInjectToTargetBehaviorV2Data",
            "ConfigCreateBulletBehaviorData",
            "ConfigCreateThrowableBehaviorData",
            "ConfigSpecialStateBehaviorData",
            "ConfigPreCheckBehaviorData",
            "ConfigPreCheckBehaviorV2Data",
            "ConfigHeroReboundBehaviorData",
            "ConfigDodgeBehaviorData",
            "ConfigSummonBehaviorData",
            "ConfigBattleQTEBehaviorData",
            "ConfigSkillEarlyWaringBehaviorData",
            "ConfigAnimatorTimelineSoundBehaviorData",
            "ConfigEffectBehaviorData",
            "ConfigFxBehaviorData",
            "ConfigCameraBehaviorData",
            "ConfigBehaviorlineTrackControlData",
        )
        if nm in sec_map
    }

    # 精简 top-level behaviors：保留中小型高频关键窗全量（rebound/dodge/summon/skill_timeline/battle_qte/precheck/precheck_v2），
    # 对 16,118 条 special_state 导出按 (special_state_type, special_state) 聚合统计以控制文件体积
    special_state_all = behaviors_catalog.pop("special_state", {})
    ss_summary = collections.Counter()
    ss_total = 0
    for recs in special_state_all.values():
        for rec in recs:
            ss_summary[f"{rec['special_state_type']}:{rec['special_state']}"] += 1
            ss_total += 1

    doc = {
        "_source": (
            f"AzurConfig.bytes ({args.platform} v{paths['version']}) E1/I-24 skill timelines, "
            f"ConfigBulletConfig ({len(bullets_catalog)}), and behavior frame windows"
        ),
        "version": paths["version"],
        "behavior_record_counts": behavior_counts,
        "summary": {
            "skill_count": len(timelines),
            "skills_with_positive_cd": skills_with_positive_cd,
            "bullet_count": len(bullets_catalog),
            "bullets_with_elements": bullets_with_elems,
            "skills_with_bullet_elements": skills_with_bullet_elems,
            "skills_with_behavior_windows": skills_with_windows,
            "skills_with_rebound_windows": skills_with_rebound,
            "behavior_window_counts": {
                **{k: sum(len(recs) for recs in v.values()) for k, v in behaviors_catalog.items()},
                "special_state": ss_total,
            },
            "special_state_distribution": dict(ss_summary.most_common(50)),
        },
        "skill_count": len(timelines),
        "bullets": bullets_catalog,
        "behaviors": behaviors_catalog,
        "timelines": timelines,
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, separators=(",", ":"))
    sz_kb = os.path.getsize(args.out) / 1024.0
    print(
        f"[skill_timelines] skills={len(timelines)} bullets={len(bullets_catalog)} "
        f"(with_elems={bullets_with_elems}, skill_bullet_links={skills_with_bullet_elems}) "
        f"skill_windows={skills_with_windows} behaviors={len(behavior_counts)} "
        f"-> {args.out} ({sz_kb:.1f} KB, {time.time() - t0:.2f}s)"
    )


if __name__ == "__main__":
    main()
