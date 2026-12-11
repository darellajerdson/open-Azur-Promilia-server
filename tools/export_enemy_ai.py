#!/usr/bin/env python3
"""全量还原 AI 行为树拓扑并打通 enemy_group -> enemy -> world_ai -> battle_behaviortree 映射链
-> extracted/exported/enemy_ai.json。

数据源：
  1. `extracted/behavior_trees/**/*.json`（321 棵 Lua/引导/解谜行为树完整节点、父子边与黑板变量）
  2. `extracted/config_tables/json/world_ai.json`（1,400 条大世界 AI 资产路径与战斗树映射）
  3. `extracted/config_tables/json/battle_behaviortree.json`（132 条战斗/奇波/擂台行为树映射）
  4. `extracted/config_tables/json/world_monster_ai_map.json`（4 条单位状态默认 AI 映射）
  5. `extracted/config_tables/json/world_enemy_group.json`（3,160 组怪群 `enemyList`/`enemyAI` 管道拆分及战斗范围/脱战/限时参数）
  6. `extracted/config_tables/json/enemy.json`（390 条怪物技能、被动与跨表 AI 关联）

向后兼容约束：
  - 保留 `enemies[enemy_id].{name, skills, passive_skills, ai}` 供服务端读取；
  - 保留 `trees[name].{node_count, skills, blackboard, flags, top_nodes}` 及 `group_ai`、`summary`。

用法：
  ./re/.venv/bin/python tools/export_enemy_ai.py [--cfg-dir extracted/config_tables/json] [--version <ver>]
"""
import argparse
import collections
import glob
import json
import os
import re
import time


def _resolve_version(cli_ver: str | None) -> str:
    if cli_ver:
        return str(cli_ver)
    env_v = os.environ.get("PROMILIA_HOT_VERSION")
    if env_v:
        return env_v
    manifests = sorted(glob.glob(os.path.join("hotupdate", ".res", "raw_base_package", "ManifestFiles", "00_raw_base_package_*.bytes")))
    if manifests:
        bn = os.path.basename(manifests[-1])
        return bn.removeprefix("00_raw_base_package_").removesuffix(".bytes")
    return "unknown"


def _stem(path: str) -> str:
    if not path:
        return ""
    return os.path.splitext(os.path.basename(str(path).strip()))[0]


def _split_pipe_ints(raw) -> list[int]:
    if raw is None:
        return []
    return [int(tok.strip()) for tok in str(raw).split("|") if tok.strip().isdigit()]


def parse_bt_json(doc: dict) -> dict:
    tasks = doc.get("tasks", []) if isinstance(doc, dict) else []
    node_types = collections.Counter()
    skills = set()
    blackboard = set()
    edges = {}
    nodes = []
    puzzle_nodes = []
    flags = {
        "has_enter_battle": False,
        "has_leave_battle": False,
        "has_reset_home": False,
        "has_can_enter": False,
        "has_puzzle_nodes": False,
        "is_guide_tree": False,
    }
    for t in tasks:
        if not isinstance(t, dict):
            continue
        tid = t.get("id")
        cn = str(t.get("className") or "")
        if cn:
            node_types[cn] += 1
        cl = cn.lower()
        if "canplayerenterbattle" in cl:
            flags["has_can_enter"] = True
        if "enterbattle" in cl:
            flags["has_enter_battle"] = True
        if "leavebattle" in cl or "exitbattle" in cl:
            flags["has_leave_battle"] = True
        if "reset" in cl or "home" in cl or "return" in cl:
            flags["has_reset_home"] = True
        if "puzzle" in cl:
            flags["has_puzzle_nodes"] = True
            puzzle_nodes.append(cn)
        if cl.startswith("guide."):
            flags["is_guide_tree"] = True

        children = t.get("children")
        if tid is not None:
            nodes.append({
                "id": tid,
                "className": cn,
                "taskType": t.get("taskType", 0),
                "abortType": t.get("abortType", 0),
            })
            if isinstance(children, list) and children:
                edges[str(tid)] = children

        param = t.get("param")
        if isinstance(param, dict):
            for k, v in param.items():
                kl = k.lower()
                if "skill" in kl and isinstance(v, (int, str)):
                    for m in re.findall(r"\d{5,9}", str(v)):
                        skills.add(int(m))
        tpn = t.get("treeParamsNames")
        if isinstance(tpn, dict):
            for v in tpn.values():
                if v:
                    blackboard.add(str(v))

    out = {
        "node_count": len(tasks),
        "skills": sorted(skills),
        "blackboard": sorted(blackboard),  # 解除旧版 [:32] 截断
        "flags": flags,
        "top_nodes": dict(node_types.most_common()),  # 解除旧版 most_common(12) 截断
        "edges": edges,
        "nodes": nodes,
    }
    if puzzle_nodes:
        out["puzzle_nodes"] = sorted(set(puzzle_nodes))
    return out


def _load_rows(cfg_dir: str, name: str) -> list[dict]:
    p = os.path.join(cfg_dir, name)
    if not os.path.exists(p):
        return []
    return json.load(open(p, encoding="utf-8")).get("rows", [])


def main() -> None:
    t0 = time.time()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bt-dir", default="extracted/behavior_trees")
    ap.add_argument("--cfg-dir", default="extracted/config_tables/json")
    ap.add_argument("--version", default=None)
    ap.add_argument("--out", default="extracted/exported/enemy_ai.json")
    args = ap.parse_args()

    version = _resolve_version(args.version)

    # 1. 全量行为树 JSON（含完整拓扑边、节点与黑板）
    trees = {}
    global_node_stats = collections.Counter()
    puzzle_tree_count = 0
    for p in sorted(glob.glob(os.path.join(args.bt_dir, "**", "*.json"), recursive=True)):
        name = os.path.splitext(os.path.basename(p))[0]
        try:
            doc = json.load(open(p, encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        parsed = parse_bt_json(doc)
        trees[name] = parsed
        if parsed["flags"].get("has_puzzle_nodes"):
            puzzle_tree_count += 1
        for k, v in parsed["top_nodes"].items():
            global_node_stats[k] += v

    # 2. world_ai.json（1,400 行）
    world_ai = {}
    for r in _load_rows(args.cfg_dir, "world_ai.json"):
        aid = int(r["id"])
        ent = {
            "id": aid,
            "path": str(r.get("path") or ""),
            "tree_name": _stem(r.get("path") or ""),
            "battle_tree_id": int(r.get("battleTreeId") or 0),
            "change_battle_tree_id": int(r.get("changeBattleTreeId") or 0),
        }
        sub = str(r.get("subTrees") or "").strip()
        if sub:
            ent["sub_trees"] = [s.strip() for s in sub.split("|") if s.strip()]
        world_ai[str(aid)] = ent

    # 3. battle_behaviortree.json（132 行）
    battle_bt = {}
    for r in _load_rows(args.cfg_dir, "battle_behaviortree.json"):
        bid = int(r["id"])
        ent = {
            "id": bid,
            "behavior_tree": str(r.get("behaviorTree") or ""),
            "tree_name": _stem(r.get("behaviorTree") or ""),
            "kibo_behavior_tree": str(r.get("kiboBehaviorTree") or ""),
            "kibo_arena_behavior_tree": str(r.get("kiboArenaBehaviorTree") or ""),
        }
        sub = str(r.get("subTrees") or "").strip()
        if sub:
            ent["sub_trees"] = [s.strip() for s in sub.split("|") if s.strip()]
        battle_bt[str(bid)] = ent

    # 4. world_monster_ai_map.json（4 行）
    monster_ai_map = []
    monster_ai_by_unit = collections.defaultdict(dict)
    for r in _load_rows(args.cfg_dir, "world_monster_ai_map.json"):
        uid = int(r.get("unitId") or 0)
        st = str(r.get("stateEnum") or "")
        btid = int(r.get("behavTreeId") or 0)
        wai_ent = world_ai.get(str(btid))
        item = {
            "id": int(r["id"]),
            "unit_id": uid,
            "state": st,
            "behav_tree_id": btid,
            "world_ai_path": wai_ent["path"] if wai_ent else "",
        }
        monster_ai_map.append(item)
        monster_ai_by_unit[uid][st] = btid

    # 5. world_enemy_group.json（3,160 行）：拆分管道符 enemyAI & enemyList，提取完整怪群战斗参数
    group_ai = {}
    enemy_groups = {}
    enemy_to_world_ais = collections.defaultdict(set)
    enemy_to_groups = collections.defaultdict(set)
    groups_with_ai = 0
    groups_matched_world_ai = 0
    for r in _load_rows(args.cfg_dir, "world_enemy_group.json"):
        gid = str(r["id"])
        raw_ai = str(r.get("enemyAI") or "").strip()
        ai_ids = _split_pipe_ints(raw_ai)
        enemy_ids = _split_pipe_ints(r.get("enemyList"))
        resolved_ai_paths = []
        resolved_battle_trees = []
        matched_any = False
        for aid in ai_ids:
            wai = world_ai.get(str(aid))
            if wai:
                matched_any = True
                if wai["path"]:
                    resolved_ai_paths.append(wai["path"])
                bt_id = wai["battle_tree_id"]
                if bt_id and str(bt_id) in battle_bt:
                    resolved_battle_trees.append(battle_bt[str(bt_id)]["behavior_tree"])

        if raw_ai:
            group_ai[gid] = raw_ai
        if ai_ids:
            groups_with_ai += 1
            if matched_any:
                groups_matched_world_ai += 1

        # 逐槽位把怪群 AI 反绑回每个 enemy_id
        for idx, eid in enumerate(enemy_ids):
            enemy_to_groups[eid].add(int(gid))
            if ai_ids:
                slot_ai = ai_ids[idx] if idx < len(ai_ids) else ai_ids[0]
                enemy_to_world_ais[eid].add(slot_ai)

        enemy_groups[gid] = {
            "enemy_ids": enemy_ids,
            "ai_ids": ai_ids,
            "world_ai_paths": sorted(set(resolved_ai_paths)),
            "battle_trees": sorted(set(resolved_battle_trees)),
            "world_fsm": str(r.get("worldFsm") or ""),
            "enemy_group_ai": int(r.get("enemyGroupAI") or 0),
            "enter_battle_range": float(r.get("enterBattleRange") or 0.0),
            "battle_radius": float(r.get("battleRadius") or 0.0),
            "no_escape": bool(r.get("noEscape")),
            "time_limit": int(r.get("timeLimit") or 0),
            "disable_auto_heal": bool(r.get("disableAutoHeal")),
            "can_force_kill": bool(r.get("canForceKill")),
            "camp_type": int(r.get("campType") or 0),
            "group_type": int(r.get("groupType") or 0),
        }

    # 6. enemy.json（390 行）：关联 skills / passive_skills / world_ai / battle_behaviortree / world_monster_ai_map
    enemies = {}
    enemies_with_ai = 0
    enemies_with_world_ai = 0
    enemies_with_battle_bt = 0
    default_fight_ai = monster_ai_by_unit.get(0, {}).get("Fight", 0)
    default_battle_bt = battle_bt.get("300000")

    for r in _load_rows(args.cfg_dir, "enemy.json"):
        eid = int(r["id"])
        uid = int(r.get("unitId") or 0)
        raw_sl = str(r.get("skillList") or "")
        sids = sorted({int(tok.split("#")[-1]) for tok in raw_sl.split("|") if tok.strip() and tok.split("#")[-1].isdigit()})
        raw_ps = str(r.get("passiveSkillList") or "")
        psids = sorted({int(tok) for tok in raw_ps.split("|") if tok.strip().isdigit()})

        wai_ids = sorted(enemy_to_world_ais.get(eid, ()))
        wai_paths = sorted({world_ai[str(aid)]["path"] for aid in wai_ids if str(aid) in world_ai and world_ai[str(aid)]["path"]})

        # 优先取 battle_behaviortree[eid]，次选 world_ai.battleTreeId，再看 unitId 对应项
        bt_ent = battle_bt.get(str(eid))
        if bt_ent is None:
            for aid in wai_ids:
                wai = world_ai.get(str(aid))
                if wai and wai["battle_tree_id"] and str(wai["battle_tree_id"]) in battle_bt:
                    bt_ent = battle_bt[str(wai["battle_tree_id"])]
                    break
        if bt_ent is None and uid and str(uid) in battle_bt:
            bt_ent = battle_bt[str(uid)]

        unit_states = dict(monster_ai_by_unit.get(uid, {}))

        # 主 AI 标识符（非空代表已建立真实关联）
        primary_ai = ""
        if bt_ent and bt_ent["tree_name"]:
            primary_ai = bt_ent["tree_name"]
        elif wai_paths:
            primary_ai = _stem(wai_paths[0])
        elif unit_states:
            first_tid = next(iter(unit_states.values()))
            if str(first_tid) in world_ai:
                primary_ai = world_ai[str(first_tid)]["tree_name"]

        if primary_ai:
            enemies_with_ai += 1
        if wai_ids:
            enemies_with_world_ai += 1
        if bt_ent:
            enemies_with_battle_bt += 1

        ent = {
            "name": str(r.get("name") or ""),
            "unit_id": uid,
            "skills": sids,
            "passive_skills": psids,
            "ai": primary_ai,
            "world_ai_ids": wai_ids,
            "world_ai_paths": wai_paths,
            "battle_tree_id": bt_ent["id"] if bt_ent else (default_battle_bt["id"] if default_battle_bt else 0),
            "battle_tree_path": bt_ent["behavior_tree"] if bt_ent else (default_battle_bt["behavior_tree"] if default_battle_bt else ""),
            "battle_tree_explicit": bt_ent is not None,
        }
        if bt_ent and bt_ent.get("kibo_behavior_tree"):
            ent["kibo_behavior_tree"] = bt_ent["kibo_behavior_tree"]
        if bt_ent and bt_ent.get("kibo_arena_behavior_tree"):
            ent["kibo_arena_behavior_tree"] = bt_ent["kibo_arena_behavior_tree"]
        if unit_states:
            ent["monster_ai_states"] = unit_states
        elif default_fight_ai:
            ent["default_fight_ai_id"] = default_fight_ai
        if eid in enemy_to_groups:
            ent["group_count"] = len(enemy_to_groups[eid])
        enemies[str(eid)] = ent

    doc = {
        "_source": (
            f"E2/I-25 Behavior trees ({len(trees)} JSONs) + world_ai ({len(world_ai)}) + "
            f"battle_behaviortree ({len(battle_bt)}) + world_monster_ai_map ({len(monster_ai_map)}) + "
            f"world_enemy_group ({len(enemy_groups)}) + enemy ({len(enemies)})"
        ),
        "version": version,
        "summary": {
            "total_trees": len(trees),
            "puzzle_trees": puzzle_tree_count,
            "total_world_ai": len(world_ai),
            "total_battle_behaviortrees": len(battle_bt),
            "total_monster_ai_map": len(monster_ai_map),
            "total_enemies": len(enemies),
            "enemies_with_explicit_ai": enemies_with_ai,
            "enemies_with_world_ai": enemies_with_world_ai,
            "enemies_with_battle_bt": enemies_with_battle_bt,
            "total_enemy_groups": len(enemy_groups),
            "enemy_groups_with_ai": groups_with_ai,
            "enemy_groups_matched_world_ai": groups_matched_world_ai,
            "top_node_classes": dict(global_node_stats.most_common(50)),
        },
        "trees": trees,
        "world_ai": world_ai,
        "battle_behaviortrees": battle_bt,
        "monster_ai_map": monster_ai_map,
        "enemies": enemies,
        "group_ai": group_ai,
        "enemy_groups": enemy_groups,
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, separators=(",", ":"))
    sz_kb = os.path.getsize(args.out) / 1024.0
    print(
        f"[enemy_ai] v{version} trees={len(trees)} (puzzle={puzzle_tree_count}) "
        f"world_ai={len(world_ai)} battle_bt={len(battle_bt)} "
        f"enemies={len(enemies)} (explicit_ai={enemies_with_ai}/{len(enemies)}) "
        f"groups={len(enemy_groups)} (matched_ai={groups_matched_world_ai}/{groups_with_ai}) "
        f"-> {args.out} ({sz_kb:.1f} KB, {time.time() - t0:.2f}s)"
    )


if __name__ == "__main__":
    main()
