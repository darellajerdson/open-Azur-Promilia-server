#!/usr/bin/env python3
"""解析 sodata.bytes（90 份 ColliderConfigData2SOData 真实几何包围盒）、全量 worldmap_*.json 空间坐标、
区域触发器、实体碰撞体以及 27 WorldPlayable + 10 Blueprint 配置索引 -> extracted/exported/world_collision_bounds.json。

数据源：
  1. `sodata.bytes`：90 份 `ColliderConfigData2SOData`（243,677 个 95B `ColliderInfo2Runtime` 碰撞体，解析类型分布、层级、3D AABB 与空气墙/触发器摘要）
  2. `worldmap_*.json`（1,073 场景 / 32,787 物件）：每场景 AABB 与 64m 粗粒度高度网格 `[min, median, max]`
  3. `world_area_trigger.json`（36 条）+ `world_area_unit_define.json`（88 条）：区域触发器与区域 Buff 几何定义
  4. `unit_collider.json`（54 条）+ `unit_collider_runtime.json`（1,102 条）：实体/奇波/坐骑碰撞体尺寸
  5. `playable.json`（600 条）+ `playable_type.json`（43 条）+ `playable_object.json`（709 条）+
     `world_blueprint.json`（456 条）+ `playable_chiyo_wave.json`（8 条）+ `playable_track.json`（10 条）

向后兼容约束：
  - 保留 `sodata_colliders[scene_key].{asset, offset, bytes}`；
  - 保留 `scenes[city_id].{count, aabb_min, aabb_max, cell_size_m, height_cells}` 供服务端直接读取。

用法：
  ./re/.venv/bin/python tools/export_world_collision.py [--platform ios|android] [--version <ver>]
"""
import argparse
import collections
import glob
import json
import math
import os
import re
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from export_all_tables_and_dlls import (  # noqa: E402
    fast_decrypt_paginated_file,
    find_pack_in_res,
    parse_ooy_vid_to_r,
    resolve_hotupdate_paths,
)

# ColliderInfo2Runtime.colliderType (95B struct byte[9])
_COLLIDER_TYPE_NAMES = {
    0: "box",
    1: "sphere",
    2: "mesh",
    3: "capsule",
    4: "rebound",
}


def parse_vec3(raw) -> tuple | None:
    if not raw or not isinstance(raw, str):
        return None
    parts = raw.split("|")
    if len(parts) != 3:
        return None
    try:
        x, y, z = float(parts[0]), float(parts[1]), float(parts[2])
        if all(math.isfinite(v) and abs(v) < 100_000.0 for v in (x, y, z)):
            return (x, y, z)
    except ValueError:
        pass
    return None


def _load_rows(cfg_dir: str, name: str) -> list[dict]:
    p = os.path.join(cfg_dir, name)
    if not os.path.exists(p):
        return []
    return json.load(open(p, encoding="utf-8")).get("rows", [])


def parse_sodata_collider_record(so: bytes, doff: int, rec_bytes: int) -> dict:
    """反序列化单份 ColliderConfigData2SOData（含 95B ColliderInfo2Runtime 数组）。"""
    if rec_bytes < 44 or doff + 44 > len(so):
        return {"parsed": False}
    pay_len, ver, data_len = struct.unpack_from("<III", so, doff)
    d_start = doff + 12
    if ver != 1 or d_start + 32 > len(so):
        return {"parsed": False, "payload_len": pay_len, "so_version": ver}

    d_ver, block_size = struct.unpack_from("<II", so, d_start)
    c_cnt = struct.unpack_from("<I", so, d_start + 28)[0]
    expected_len = 32 + c_cnt * 95
    if expected_len != data_len or d_start + expected_len > len(so):
        return {
            "parsed": False,
            "so_version": ver,
            "data_version": d_ver,
            "block_size": block_size,
            "data_len": data_len,
            "collider_count": c_cnt,
        }

    type_counts = collections.Counter()
    layer_counts = collections.Counter()
    aabb_min = [math.inf, math.inf, math.inf]
    aabb_max = [-math.inf, -math.inf, -math.inf]
    valid_bounds = 0
    airwall_count = 0

    for ci in range(c_cnt):
        base = d_start + 32 + ci * 95
        ctype = so[base + 9]
        # radius @ +15, height @ +19, layer @ +23, attribBits @ +27
        rad, height, layer, attrib = struct.unpack_from("<ffii", so, base + 15)
        px, py, pz = struct.unpack_from("<3f", so, base + 35)
        sx, sy, sz = struct.unpack_from("<3f", so, base + 59)
        cx, cy, cz = struct.unpack_from("<3f", so, base + 71)
        bx, by, bz = struct.unpack_from("<3f", so, base + 83)

        tname = _COLLIDER_TYPE_NAMES.get(ctype, f"type_{ctype}")
        type_counts[tname] += 1
        layer_counts[str(layer)] += 1
        if attrib & 0x04 or ctype == 4:
            airwall_count += 1

        # 过滤原点占位空记录（pos==0 && size==0）
        if (
            all(math.isfinite(v) and abs(v) < 100_000.0 for v in (px, py, pz, sx, sy, sz, cx, cy, cz, bx, by, bz))
            and (px != 0.0 or py != 0.0 or pz != 0.0 or bx != 0.0 or by != 0.0 or bz != 0.0)
        ):
            # 计算近似世界空间半尺寸
            hx = abs(bx * sx) * 0.5 if bx > 0 else (abs(rad * sx) if math.isfinite(rad) and 0 < rad < 10_000 else 0.0)
            hy = abs(by * sy) * 0.5 if by > 0 else (abs(height * sy) * 0.5 if math.isfinite(height) and 0 < height < 10_000 else 0.0)
            hz = abs(bz * sz) * 0.5 if bz > 0 else (abs(rad * sz) if math.isfinite(rad) and 0 < rad < 10_000 else 0.0)
            wx, wy, wz = px + cx * sx, py + cy * sy, pz + cz * sz
            if all(abs(v) < 100_000.0 for v in (wx - hx, wx + hx, wy - hy, wy + hy, wz - hz, wz + hz)):
                aabb_min[0] = min(aabb_min[0], wx - hx)
                aabb_min[1] = min(aabb_min[1], wy - hy)
                aabb_min[2] = min(aabb_min[2], wz - hz)
                aabb_max[0] = max(aabb_max[0], wx + hx)
                aabb_max[1] = max(aabb_max[1], wy + hy)
                aabb_max[2] = max(aabb_max[2], wz + hz)
                valid_bounds += 1

    res = {
        "parsed": True,
        "so_version": ver,
        "data_version": d_ver,
        "block_size": block_size,
        "collider_count": c_cnt,
        "bounded_colliders": valid_bounds,
        "type_counts": dict(sorted(type_counts.items())),
        "layer_counts": dict(sorted(layer_counts.items())),
    }
    if airwall_count:
        res["airwall_count"] = airwall_count
    if valid_bounds > 0:
        res["aabb_min"] = [round(v, 2) for v in aabb_min]
        res["aabb_max"] = [round(v, 2) for v in aabb_max]
    return res


def _parse_float_tokens(raw: str, sep: str) -> list[float]:
    if not raw:
        return []
    out = []
    for tok in str(raw).split(sep):
        tok = tok.strip()
        if not tok:
            continue
        try:
            v = float(tok)
            if math.isfinite(v):
                out.append(round(v, 4))
        except ValueError:
            pass
    return out


def build_area_triggers(cfg_dir: str) -> dict:
    triggers = {}
    for r in _load_rows(cfg_dir, "world_area_trigger.json"):
        tid = str(r["id"])
        triggers[tid] = {
            "id": int(r["id"]),
            "asset_path": str(r.get("assetPath") or ""),
        }
    unit_defines = {}
    for r in _load_rows(cfg_dir, "world_area_unit_define.json"):
        uid = str(r["id"])
        pos = parse_vec3(r.get("areaPos"))
        verts = []
        raw_v = str(r.get("vertices") or "").strip()
        if raw_v:
            for item in raw_v.split("|"):
                nums = _parse_float_tokens(item, "#")
                if nums:
                    verts.append(nums)
        ent = {
            "id": int(r["id"]),
            "scene_id": int(r.get("sceneId") or 0),
            "type": int(r.get("type") or 0),
            "height": round(float(r.get("height") or 0.0), 3),
            "trigger_action_id": int(r.get("triggerActionId") or 0),
            "auto_create": bool(r.get("autoCreate")),
        }
        if pos:
            ent["pos"] = [round(v, 2) for v in pos]
        if verts:
            ent["vertices"] = verts
        if r.get("gamePlayTagCondt"):
            ent["gameplay_tag_cond"] = str(r["gamePlayTagCondt"])
        unit_defines[uid] = ent
    return {
        "world_area_triggers": triggers,
        "world_area_unit_defines": unit_defines,
    }


def build_unit_colliders(cfg_dir: str) -> dict:
    static_map = {}
    for r in _load_rows(cfg_dir, "unit_collider.json"):
        raw = str(r.get("colliderList") or "").strip()
        shapes = [_parse_float_tokens(seg, "#") for seg in raw.split("|") if seg.strip()] if raw else []
        static_map[str(r["id"])] = {
            "id": int(r["id"]),
            "raw": raw,
            "shapes": shapes,
        }

    runtime_map = {}
    for r in _load_rows(cfg_dir, "unit_collider_runtime.json"):
        ent = {"id": int(r["id"])}
        for src_k, dst_k in (
            ("colliderList", "collider"),
            ("kiboColliderList", "kibo_collider"),
            ("mountColliderList", "mount_collider"),
        ):
            raw = str(r.get(src_k) or "").strip()
            if raw:
                vals = _parse_float_tokens(raw, "|")
                ent[dst_k] = vals if vals else raw
        runtime_map[str(r["id"])] = ent
    return {
        "static": static_map,
        "runtime": runtime_map,
    }


def _classify_blueprint_domain(path: str) -> str:
    """严格基于 world_blueprint.json::path 目录与资产前缀归类蓝图子域。"""
    p = str(path or "").replace("\\", "/").strip()
    low = p.lower()
    if "/ast_multiplayer_dungeon/" in low:
        return "multiplayer_dungeon"
    if "/ast_kiboduel/" in low:
        return "kiboduel"
    if "/ast_abyss/" in low:
        return "abyss"
    bn = os.path.splitext(os.path.basename(low))[0]
    if bn.startswith("ast_playable_"):
        tok = bn[len("ast_playable_"):].split("_", 1)[0]
        return f"playable_{tok}" if tok else "playable_misc"
    if bn.startswith("ast_"):
        tok = bn[len("ast_"):].split("_", 1)[0]
        return f"world_{tok}" if tok else "world_misc"
    return "other"


def build_playables_and_blueprints(cfg_dir: str) -> tuple[dict, dict, dict]:
    # world_spawner.json::damageSourceElements（WorldItem.get_NeedsServerDamageSync 客户端真值判据）
    damage_sync_spawners = {}
    for r in _load_rows(cfg_dir, "world_spawner.json"):
        raw_dse = str(r.get("damageSourceElements") or "").strip()
        if not raw_dse:
            continue
        eids = [int(tok) for tok in re.findall(r"\d+", raw_dse)]
        sid = int(r["id"])
        damage_sync_spawners[str(sid)] = {
            "id": sid,
            "damage_source_elements": eids,
            "raw": raw_dse,
        }

    # playable_type.json (43 rows)
    ptypes = {}
    for r in _load_rows(cfg_dir, "playable_type.json"):
        ptypes[str(r["id"])] = {
            "id": int(r["id"]),
            "condition": str(r.get("condition") or ""),
            "is_forbid_fly": bool(r.get("isForbidFly")),
            "is_forbid_mount": bool(r.get("isForbidMount")),
            "can_restart": bool(r.get("canRestart")),
            "range": round(float(r.get("range") or 0.0), 2),
            "track_type": int(r.get("trackType") or 0),
            "is_forbid_speed_check": bool(r.get("isForbidSpeedCheck")),
            "function_mutex_id": int(r.get("functionMutexId") or 0),
            "is_show_on_map": bool(r.get("isShowOnMap")),
        }

    # playable_object.json (709 rows) grouped by playableId + cross-linked to world_spawner damageSourceElements
    objs_by_playable = collections.defaultdict(list)
    total_playable_objects = 0
    damage_linked_playable_objects = 0
    for r in _load_rows(cfg_dir, "playable_object.json"):
        pid = str(r.get("playableId") or 0)
        pos = parse_vec3(r.get("position"))
        rot = parse_vec3(r.get("rotation"))
        spawner_id = int(r.get("spawnerId") or 0)
        sp_dmg = damage_sync_spawners.get(str(spawner_id))
        is_dmg_src = bool(r.get("isDamageSource"))
        if is_dmg_src or sp_dmg is not None:
            damage_linked_playable_objects += 1
        obj = {
            "id": int(r["id"]),
            "object_id": int(r.get("objectId") or 0),
            "spawner_id": spawner_id,
            "expand_id": int(r.get("expandId") or 0),
            "is_damage_source": is_dmg_src,
        }
        if sp_dmg is not None:
            obj["spawner_needs_server_damage_sync"] = True
            obj["damage_source_elements"] = sp_dmg["damage_source_elements"]
        if pos:
            obj["pos"] = [round(v, 2) for v in pos]
        if rot:
            obj["rot"] = [round(v, 2) for v in rot]
        if r.get("expandParams"):
            obj["expand_params"] = str(r["expandParams"])
        objs_by_playable[pid].append(obj)
        total_playable_objects += 1

    # playable.json (600 rows)
    playables = {}
    type_dist = collections.Counter()
    for r in _load_rows(cfg_dir, "playable.json"):
        pid = str(r["id"])
        pos = parse_vec3(r.get("position"))
        ptype_id = int(r.get("type") or 0)
        type_dist[str(ptype_id)] += 1
        ent = {
            "id": int(r["id"]),
            "type": ptype_id,
            "step_max": int(r.get("stepMax") or 0),
            "can_reset": bool(r.get("canReset")),
            "can_restart": bool(r.get("canRestart")),
            "aoi_range": round(float(r.get("aoiRange") or 0.0), 2),
            "range": round(float(r.get("range") or 0.0), 2),
            "parent_id": int(r.get("parentID") or 0),
        }
        if pos:
            ent["pos"] = [round(v, 2) for v in pos]
        for fk, dk in (
            ("statusReward", "status_reward"),
            ("playScore", "play_score"),
            ("stepRewards", "step_rewards"),
            ("cost", "cost"),
        ):
            if r.get(fk):
                ent[dk] = str(r[fk])
        if pid in objs_by_playable:
            ent["objects"] = objs_by_playable[pid]
        playables[pid] = ent

    # playable_chiyo_wave.json (8 rows) & playable_track.json (10 rows)
    chiyo_waves = {str(r["id"]): r for r in _load_rows(cfg_dir, "playable_chiyo_wave.json")}
    playable_tracks = {str(r["id"]): r for r in _load_rows(cfg_dir, "playable_track.json")}

    world_playables = {
        "summary": {
            "playable_count": len(playables),
            "playable_type_count": len(ptypes),
            "playable_distinct_types": len(type_dist),
            "playable_object_count": total_playable_objects,
            "damage_linked_playable_objects": damage_linked_playable_objects,
            "damage_sync_spawner_count": len(damage_sync_spawners),
            "chiyo_wave_count": len(chiyo_waves),
            "playable_track_count": len(playable_tracks),
            "playable_type_distribution": dict(sorted(type_dist.items(), key=lambda kv: (-kv[1], int(kv[0])))),
        },
        "types": ptypes,
        "playables": playables,
        "chiyo_waves": chiyo_waves,
        "tracks": playable_tracks,
    }

    # world_blueprint.json (456 rows)
    blueprints = {}
    bp_domains = collections.Counter()
    for r in _load_rows(cfg_dir, "world_blueprint.json"):
        bid = str(r["id"])
        bpath = str(r.get("path") or "")
        dom = _classify_blueprint_domain(bpath)
        bp_domains[dom] += 1
        ent = {
            "id": int(r["id"]),
            "path": bpath,
            "domain_family": dom,
            "collision_type": int(r.get("collisionType") or 0),
            "param_template": int(r.get("paramTemplate") or 0),
        }
        for fk in ("param", "stringParam", "intParam", "boolParam"):
            if r.get(fk):
                ent[fk] = str(r[fk])
        blueprints[bid] = ent

    return world_playables, blueprints, {
        "damage_sync_spawners": damage_sync_spawners,
        "blueprint_domain_counts": dict(sorted(bp_domains.items(), key=lambda kv: (-kv[1], kv[0]))),
    }


def main() -> None:
    t0 = time.time()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--platform", choices=["android", "ios"], default="ios")
    ap.add_argument("--version", default=None)
    ap.add_argument("--cfg-dir", default=None)
    ap.add_argument("--out", default="extracted/exported/world_collision_bounds.json")
    args = ap.parse_args()

    paths = resolve_hotupdate_paths(args.platform, args.version)
    vlist = paths["vlist"]
    cfg_dir = args.cfg_dir or "extracted/config_tables/json"

    # 1. 解析 sodata.bytes 全部 90 份 ColliderConfigData2SOData（真实几何包围盒 + 保留 offset/bytes 兼容）
    rb_m = os.path.join(paths["res_dir"], "raw_base_package", "ManifestFiles", f"00_raw_base_package_{paths['version']}.bytes")
    so_path = None
    for vid, rname in parse_ooy_vid_to_r(rb_m).items():
        if vid < len(vlist) and vlist[vid].lower().endswith("/sodata.bytes"):
            so_path = find_pack_in_res(paths["res_dir"], "raw_base_package", rname)
            break
    sodata_colliders = {}
    total_sodata_instances = 0
    parsed_sodata_scenes = 0
    if so_path:
        so = fast_decrypt_paginated_file(so_path)
        cnt = struct.unpack_from("<I", so, 0x1018)[0]
        entries = []
        for i in range(cnt):
            vid, doff = struct.unpack_from("<II", so, 0x101C + i * 8)
            nm = vlist[vid] if 0 < vid < len(vlist) else ""
            entries.append((nm, doff))
        entries.sort(key=lambda x: x[1])
        for idx, (nm, doff) in enumerate(entries):
            if "collider" not in nm.lower():
                continue
            nxt = entries[idx + 1][1] if idx + 1 < len(entries) else len(so)
            rec_bytes = nxt - doff
            m = re.search(r"StreamingScene/([^/]+)/", nm)
            scene_key = m.group(1) if m else os.path.basename(nm)
            geom = parse_sodata_collider_record(so, doff, rec_bytes)
            if geom.get("parsed"):
                parsed_sodata_scenes += 1
                total_sodata_instances += geom.get("collider_count", 0)
            sodata_colliders[scene_key] = {
                "asset": nm,
                "offset": doff,
                "bytes": rec_bytes,
                **geom,
            }

    # 2. 扫描全量 worldmap_*.json（1,076+ 张地图）构建每个 cityId 的 AABB 与 64m 粗粒度高度网格
    scenes = {}
    total_points = 0
    for p in sorted(glob.glob(os.path.join(cfg_dir, "worldmap_*.json"))):
        try:
            rows = json.load(open(p, encoding="utf-8"))["rows"]
        except Exception:
            continue
        if not rows:
            continue
        for r in rows:
            pos = parse_vec3(r.get("position"))
            if not pos:
                continue
            cid = str(r.get("cityId") or os.path.basename(p).replace("worldmap_", "").replace(".json", ""))
            x, y, z = pos
            total_points += 1
            sc = scenes.get(cid)
            if sc is None:
                sc = {
                    "min": [x, y, z],
                    "max": [x, y, z],
                    "count": 0,
                    "cells": collections.defaultdict(list),
                }
                scenes[cid] = sc
            sc["count"] += 1
            sc["min"][0] = min(sc["min"][0], x)
            sc["min"][1] = min(sc["min"][1], y)
            sc["min"][2] = min(sc["min"][2], z)
            sc["max"][0] = max(sc["max"][0], x)
            sc["max"][1] = max(sc["max"][1], y)
            sc["max"][2] = max(sc["max"][2], z)
            cx, cz = int(math.floor(x / 64.0)), int(math.floor(z / 64.0))
            sc["cells"][f"{cx},{cz}"].append(y)

    scenes_out = {}
    for cid, sc in sorted(scenes.items()):
        grid = {}
        for ck, ys in sc["cells"].items():
            ys.sort()
            grid[ck] = [round(ys[0], 2), round(ys[len(ys) // 2], 2), round(ys[-1], 2)]
        scenes_out[cid] = {
            "count": sc["count"],
            "aabb_min": [round(v, 2) for v in sc["min"]],
            "aabb_max": [round(v, 2) for v in sc["max"]],
            "cell_size_m": 64,
            "height_cells": grid,
        }

    # 3. 增补区域触发器、实体碰撞体、WorldPlayable、WorldBlueprint 与受击同步 Spawner 聚合段
    area_triggers = build_area_triggers(cfg_dir)
    unit_colliders = build_unit_colliders(cfg_dir)
    world_playables, world_blueprints, pb_extra = build_playables_and_blueprints(cfg_dir)
    damage_sync_spawners = pb_extra["damage_sync_spawners"]
    blueprint_domain_counts = pb_extra["blueprint_domain_counts"]

    doc = {
        "_source": (
            f"E4/I-26 sodata.bytes ({parsed_sodata_scenes}/{len(sodata_colliders)} colliders, "
            f"{total_sodata_instances} shapes) + worldmap_*.json ({len(scenes_out)} scenes, {total_points} objs) + "
            f"area_triggers + unit_colliders + world_playables ({world_playables['summary']['playable_count']}) + "
            f"world_blueprints ({len(world_blueprints)}) + damage_sync_spawners ({len(damage_sync_spawners)})"
        ),
        "version": paths["version"],
        "summary": {
            "sodata_collider_scenes": len(sodata_colliders),
            "sodata_collider_parsed_scenes": parsed_sodata_scenes,
            "sodata_collider_total_instances": total_sodata_instances,
            "worldmap_scenes": len(scenes_out),
            "worldmap_points": total_points,
            "world_area_triggers": len(area_triggers["world_area_triggers"]),
            "world_area_unit_defines": len(area_triggers["world_area_unit_defines"]),
            "unit_colliders_static": len(unit_colliders["static"]),
            "unit_colliders_runtime": len(unit_colliders["runtime"]),
            "world_playables": world_playables["summary"]["playable_count"],
            "world_playable_types": world_playables["summary"]["playable_type_count"],
            "world_playable_objects": world_playables["summary"]["playable_object_count"],
            "damage_linked_playable_objects": world_playables["summary"]["damage_linked_playable_objects"],
            "damage_sync_spawners": len(damage_sync_spawners),
            "world_blueprints": len(world_blueprints),
            "blueprint_domain_counts": blueprint_domain_counts,
        },
        "sodata_colliders": sodata_colliders,
        "scenes": scenes_out,
        "area_triggers": area_triggers,
        "unit_colliders": unit_colliders,
        "damage_sync_spawners": damage_sync_spawners,
        "world_playables": world_playables,
        "world_blueprints": world_blueprints,
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, separators=(",", ":"))
    sz_kb = os.path.getsize(args.out) / 1024.0
    print(
        f"[world_collision] colliders={parsed_sodata_scenes}/{len(sodata_colliders)} ({total_sodata_instances} shapes) "
        f"scenes={len(scenes_out)} points={total_points} area_triggers={len(area_triggers['world_area_triggers'])}+{len(area_triggers['world_area_unit_defines'])} "
        f"unit_colliders={len(unit_colliders['static'])}+{len(unit_colliders['runtime'])} "
        f"playables={world_playables['summary']['playable_count']} blueprints={len(world_blueprints)} "
        f"-> {args.out} ({sz_kb:.1f} KB, {time.time() - t0:.2f}s)"
    )


if __name__ == "__main__":
    main()
