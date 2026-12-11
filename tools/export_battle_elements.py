#!/usr/bin/env python3
"""通用 AzurConfig.bytes 战斗元素族（全量 43 类 ConfigT*Params / *Paramas）解析与导出工具（A0 / I-22 / C-10）。

从 raw_base_package 中的 `AzurConfig.bytes`（0x1010 分页 MMap 容器）尾部类型目录读取全量
120 种 MMap 类型的 HashMap 索引（AssetPath -> record_offset），精准解析全部 43 类实存战斗元素参数表
（全部字段偏移经 `libil2cpp.so` ARM64 getter 反汇编 1:1 校准），并关联 `skillsub_ele_value.json`、
`ConfigSkillControlConfig`、`enemy_pack.json`，输出服务端可直接加载的
`extracted/exported/battle_elements.json`。

用法：
  ./re/.venv/bin/python tools/export_battle_elements.py --list-types
  ./re/.venv/bin/python tools/export_battle_elements.py --verify-damage-regression
  ./re/.venv/bin/python tools/export_battle_elements.py [--platform ios|android] [--version <ver>]
"""
import argparse
import collections
import json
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

# 全量 43 类战斗元素（AzurConfig.bytes v3325092 实存全部 *Params / *Paramas）已校准字段布局（全部相对 record_offset）：
#   eid_off  : u32 elementConfigId 偏移
#   name_off : u32 elementNameVS 偏移
#   desc_off : u32 describeVS 偏移
#   fp_off   : u32 formulaParams 指针偏移（指向 (u32 fn_ptr, u32 formula_id, u32 ref_id)，fn_ptr -> [26][i32 A..Z]）
#   fields   : {field_name: (offset, fmt)}，其中 fmt 为 struct 格式（如 '<i' / '<I' / '<f' / '<B'）
#   int_arrays: 可选 {field_name: offset}，读取 MMap 指针指向的 `[u32 len][i32 * len]` 数组（如 shieldParams）
#   vstrings  : 可选 {field_name: offset}，读取 MMap VString 索引
TYPE_SPECS = {
    "ConfigTDamageElementParams": {
        "eid_off": 0xC0,
        "name_off": 0x34,
        "desc_off": 0x3C,
        "fp_off": 0x60,
        "fields": {
            "damageMinimunValueType": (0x68, "<i"),
            "combineType": (0x6C, "<i"),
            "damageElementalType": (0x70, "<i"),
            "damageSourceType": (0x78, "<i"),
            "damageType": (0x7C, "<i"),
            "hitType": (0x98, "<i"),
            "reboundType": (0x9C, "<i"),
            "magicPenetration": (0xA4, "<i"),
            "magicRatio": (0xB4, "<i"),
            "armerPenetration": (0xB8, "<i"),
            "healUp": (0xC4, "<i"),
            "elementCalFactor": (0xC8, "<i"),
            "knockBackId": (0xCC, "<i"),
            "leech": (0xD0, "<i"),
            "physicalRatio": (0xD4, "<i"),
            "weakBreakDamageRate": (0xD8, "<i"),
            "function_3": (0xDC, "<i"),
            "fxRandomID": (0xE0, "<i"),
            "recoverSP": (0xE4, "<i"),
            "petRecoverSP": (0xE8, "<i"),
            "recoverInterval": (0xEC, "<i"),
            "areaType": (0xF0, "<i"),
            "maxCount": (0xF4, "<i"),
            "interruptPriority": (0xF8, "<i"),
            "knockBackForce": (0xFC, "<i"),
            "rebound": (0x100, "<i"),
            "mercy": (0x11B, "<B"),
            "isLasting": (0x11D, "<B"),
            "useOneBreak": (0x123, "<B"),
        },
    },
    "ConfigTSpElementParams": {
        "eid_off": 0x7C,
        "name_off": 0x1C,
        "desc_off": 0x10,
        "fp_off": 0x38,
        "fields": {
            "cdRecoveryType": (0x3C, "<i"),
            "combineType": (0x40, "<i"),
            "clearType": (0x44, "<i"),
            "inheritType": (0x48, "<i"),
            "elementType": (0x4C, "<i"),
            "executeTargetType": (0x50, "<i"),
            "kiBoApplyType": (0x54, "<i"),
            "recoverTagType": (0x58, "<i"),
            "petShareType": (0x5C, "<i"),
            "shareType": (0x60, "<i"),
            "mainPetShareType": (0x64, "<i"),
            "switchEnergyPointType": (0x68, "<i"),
            "recoverType": (0x6C, "<i"),  # 0=SP, 1=战意, 3=CD
            "slot": (0x80, "<i"),
            "areaType": (0x84, "<i"),
            "maxCount": (0x88, "<i"),
            "isLasting": (0x8C, "<B"),
            "stopSharing": (0x8D, "<B"),
            "snapshot": (0x8E, "<B"),
            "enhanceable": (0x8F, "<B"),
            "exitBattleClear": (0x90, "<B"),
        },
    },
    "ConfigTLockHpElementParams": {
        "eid_off": 0x60,
        "name_off": 0x10,
        "desc_off": 0x14,
        "fp_off": 0x38,
        "fields": {
            "combineType": (0x3C, "<i"),
            "clearType": (0x40, "<i"),
            "hpFull": (0x64, "<i"),     # 上限万分比（如 2000=20%，10000=100%）
            "hpPercent": (0x68, "<i"),  # 下限万分比（如 100=1%，1000=10%，10000=100%）
            "areaType": (0x6C, "<i"),
            "maxCount": (0x70, "<i"),
        },
    },
    "ConfigTShieldElementParams": {
        "eid_off": 0x68,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": 0x3C,
        "int_arrays": {
            "shieldParams": 0x2C,
        },
        "fields": {
            "combineType": (0x40, "<i"),
            "clearType": (0x44, "<i"),
            "inheritType": (0x48, "<i"),
            "executeTargetType": (0x50, "<i"),
            "kiBoApplyType": (0x54, "<i"),
            "calculateType": (0x58, "<i"),  # 0=按值盾(ShieldOutputValue), 1=按次盾(ShieldHitValue)
            "combineMaxShieldFuncId": (0x6C, "<i"),
            "interruptionLevel": (0x70, "<i"),
            "maxCount": (0x74, "<i"),
            "areaType": (0x78, "<i"),
            "snapshot": (0x7C, "<B"),
            "teamShield": (0x7D, "<B"),
            "exitBattleClear": (0x7E, "<B"),
            "isLasting": (0x7F, "<B"),
            "showShield": (0x80, "<B"),
        },
    },
    "ConfigTShieldBarElementParams": {
        "eid_off": 0x60,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": None,
        "fields": {
            "maxCount": (0x68, "<i"),           # IL2CPP get_maxCount @ 0x0dee0890 -> ReadInt32(+0x68)
            "shieldElementId": (0x6C, "<i"),    # IL2CPP get_shieldElementid @ 0x0dee08fc -> ReadInt32(+0x6C)
            "shieldBarExistTime": (0x70, "<f"), # IL2CPP get_shieldBarExistTime @ 0x0dee0968 -> ReadSingle(+0x70)
        },
    },
    "ConfigTReviveElementParams": {
        "eid_off": 0x68,
        "name_off": 0x10,
        "desc_off": 0x14,
        "fp_off": 0x38,
        "fields": {
            "combineType": (0x3C, "<i"),
            "clearType": (0x40, "<i"),
            "inheritType": (0x44, "<i"),
            "elementType": (0x48, "<i"),
            "executeTargetType": (0x4C, "<i"),
            "kiBoApplyType": (0x50, "<i"),
            "areaType": (0x60, "<i"),
            "maxCount": (0x64, "<i"),
            "exitBattleClear": (0x6C, "<B"),
            "isLasting": (0x6E, "<B"),
            "snapshot": (0x6F, "<B"),
        },
    },
    "ConfigTDotDamageElementParams": {
        "eid_off": 0xFC,
        "name_off": 0x34,
        "desc_off": 0x38,
        "fp_off": 0x68,
        "fields": {
            "petRecoverSP": (0x100, "<i"),
            "interruptPriority": (0x104, "<i"),
            "fxRandomID": (0x108, "<i"),
            "recoverSP": (0x10C, "<i"),
            "recoverInterval": (0x114, "<i"),
        },
    },
    "ConfigTSummonElementParams": {
        "eid_off": 0xEC,
        "name_off": 0x4C,
        "desc_off": 0x60,
        "fp_off": None,
        "fields": {
            "dieWithOwnerSkill": (0xF4, "<i"),  # IL2CPP get_dieWithOwnerSkill @ 0x0dee9344 -> ReadInt32(+0xF4)
        },
    },
    "ConfigTBuffElementParams": {
        "eid_off": 0x84,
        "name_off": 0x18,
        "desc_off": 0x1C,
        "fp_off": 0x50,
        "fields": {
            "frequency": (0x88, "<i"),
            "time": (0x8C, "<i"),  # ms, -1/9999999 = 常驻
        },
    },
    "ConfigTChangePropertyElementParams": {
        "eid_off": 0x88,
        "name_off": 0x1C,
        "desc_off": 0x18,
        "fp_off": 0x44,
        "fields": {
            "attributeID": (0x48, "<i"),        # IL2CPP get_attributeID @ 0x0deb62e4 -> ReadInt32(+0x48)
            "playerProperty": (0x70, "<i"),     # IL2CPP get_playerProperty @ 0x0deb671c -> ReadInt32(+0x70)
            "calculateType": (0x74, "<i"),
            "time": (0x8C, "<i"),
            "frequency": (0x90, "<i"),
            "areaType": (0x94, "<i"),
            "maxCount": (0x98, "<i"),
        },
    },
    "ConfigTStackElementParams": {
        "eid_off": 0x68,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": 0x40,
        "fields": {
            "areaType": (0x6C, "<i"),
            "maxCount": (0x70, "<i"),
            "stackTextCount": (0x74, "<i"),
        },
    },
    "ConfigTImmuneElementParams": {
        "eid_off": 0x80,
        "name_off": 0x18,
        "desc_off": 0x10,
        "fp_off": 0x48,
        "fields": {
            "destroySelf": (0x84, "<i"),
            "areaType": (0x88, "<i"),
        },
    },
    "ConfigTControlElementParams": {
        "eid_off": 0x74,
        "name_off": 0x18,
        "desc_off": 0x14,
        "fp_off": 0x3C,
        "fields": {
            "maxCount": (0x78, "<i"),
            "frozenCd": (0x7C, "<i"),
            "areaType": (0x80, "<i"),
        },
    },
    "ConfigTChangeBreakParams": {
        "eid_off": 0x60,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": 0x38,
        "fields": {
            "areaType": (0x64, "<i"),
            "maxCount": (0x68, "<i"),
        },
    },
    "ConfigTEffectElementParams": {
        "eid_off": 0x7C,
        "name_off": 0x14,
        "desc_off": 0x10,
        "fp_off": 0x38,
        "fields": {
            "combineNumber": (0x80, "<i"),      # IL2CPP get_combineNumber @ 0x0dec0194 -> ReadInt32(+0x80)
            "outPut_5": (0x88, "<i"),           # IL2CPP get_outPut_5 @ 0x0dec026c -> ReadInt32(+0x88)
        },
    },
    "ConfigTSpecialElementParams": {
        "eid_off": 0xD8,
        "name_off": 0x24,
        "desc_off": 0x1C,
        "fp_off": 0x50,
        "fields": {
            "combineType": (0x54, "<i"),
            "clearType": (0x58, "<i"),
            "frequencyType": (0x5C, "<i"),
            "resonanceCompareType": (0x70, "<i"),
            "resonanceRecordType": (0x74, "<i"),
            "checkSkillTag": (0x78, "<i"),
            "specialElementType": (0x7C, "<i"),
            "selectResonance": (0x80, "<i"),
            "frequencyCount": (0x84, "<i"),
            "maxCount": (0x88, "<i"),
            "areaType": (0x8C, "<i"),
            "time": (0x90, "<i"),
            "intParam1": (0x94, "<i"),
            "intParam2": (0x98, "<i"),
            "intParam3": (0x9C, "<i"),
            "intParam4": (0xA0, "<i"),
            "intParam5": (0xA4, "<i"),
            "lockHpPercent": (0xBC, "<i"),
            "lockHpFullPercent": (0xCC, "<i"),
            "lockBreakPercent": (0xD0, "<i"),
            "spPercent": (0xD4, "<i"),
            "compareNum": (0xDC, "<i"),
            "exitBattleClear": (0xE0, "<B"),
            "isLasting": (0xE2, "<B"),
            "canBreak": (0xE3, "<B"),
            "snapshot": (0xE4, "<B"),
            "boolParam1": (0xE5, "<B"),
        },
    },
    "ConfigTDisplacementElementParams": {
        "eid_off": 0xB8,
        "name_off": 0x50,
        "desc_off": 0x54,
        "fp_off": 0x74,
        "fields": {
            "combineType": (0x7C, "<i"),
            "displacementType": (0x80, "<i"),
            "clearType": (0x84, "<i"),
            "moveType": (0x98, "<i"),
            "positionType": (0x9C, "<i"),
            "rayCastType": (0xA0, "<i"),
            "targetType": (0xA4, "<i"),
            "maxCount": (0xAC, "<i"),
            "interruptPriority": (0xB4, "<i"),
            "areaType": (0xBC, "<i"),
            "durationTime": (0xC0, "<i"),
            "radius": (0xC8, "<f"),
            "speed": (0xCC, "<f"),
            "maxDistance": (0xD0, "<f"),
            "isLasting": (0xD4, "<B"),
            "isFollowTarget": (0xD6, "<B"),
            "followDirection": (0xD9, "<B"),
            "exitBattleClear": (0xDA, "<B"),
        },
    },
    "ConfigTFreezeFrameElementParams": {
        "eid_off": 0x74,
        "name_off": 0x14,
        "desc_off": 0x10,
        "fp_off": 0x38,
        "fields": {
            "combineType": (0x40, "<i"),
            "maxCount": (0x5C, "<i"),
            "areaType": (0x60, "<i"),
            "freezeFrameCount": (0x64, "<i"),
            "interpolateFrameCount": (0x68, "<i"),
            "freezeBullet": (0x78, "<B"),
            "freezeEffect": (0x79, "<B"),
            "freezeTarget": (0x7B, "<B"),
            "freezeSource": (0x7E, "<B"),
            "exitBattleClear": (0x7F, "<B"),
            "isLasting": (0x82, "<B"),
        },
    },
    "ConfigTFxElementParams": {
        "eid_off": 0x178,
        "name_off": 0xEC,
        "desc_off": 0xE0,
        "fp_off": 0x11C,
        "fields": {
            "shakeType": (0x124, "<i"),
            "combineType": (0x128, "<i"),
            "fxElementType": (0x144, "<i"),
            "knockBackId": (0x14C, "<i"),
            "maxCount": (0x158, "<i"),
            "areaType": (0x160, "<i"),
            "intParam1": (0x164, "<i"),
            "intParam2": (0x168, "<i"),
            "intParam3": (0x16C, "<i"),
            "intParam4": (0x170, "<i"),
            "knockBackForce": (0x174, "<i"),
            "currentFrame": (0x17C, "<i"),
            "limitHeight": (0x180, "<f"),
            "exitBattleClear": (0x18E, "<B"),
            "isLasting": (0x191, "<B"),
        },
    },
    "ConfigTTriggerElementParams": {
        "eid_off": 0x8C,
        "name_off": 0x1C,
        "desc_off": 0x14,
        "fp_off": 0x50,
        "fields": {
            "combineType": (0x54, "<i"),
            "clearType": (0x58, "<i"),
            "triggerConditionType": (0x60, "<i"),
            "zeroTriggerConditionType": (0x64, "<i"),
            "finishTriggerConditionType": (0x68, "<i"),
            "triggerTargetType": (0x6C, "<i"),
            "zeroTriggerTargetType": (0x70, "<i"),
            "finishTriggerTargetType": (0x74, "<i"),
            "triggerType": (0x78, "<i"),
            "stackTriggerType": (0x88, "<i"),
            "maxCount": (0x90, "<i"),
            "areaType": (0x94, "<i"),
            "triggerFrequency": (0x98, "<i"),
            "triggerParam1": (0x9C, "<i"),
            "triggerParam2": (0xA0, "<i"),
            "triggerTargetParam1": (0xA4, "<i"),
            "triggerTargetParam2": (0xA8, "<i"),
            "triggerIntervalTimes": (0xB0, "<i"),
            "triggerInv": (0xC8, "<i"),
            "triggerCounter": (0xCC, "<i"),
            "sustainElement": (0xD0, "<i"),
            "duration": (0xD8, "<i"),
            "exitBattleClear": (0xDC, "<B"),
            "timeExeFirstFrame": (0xDD, "<B"),
            "isLasting": (0xDF, "<B"),
            "deleteChildElement": (0xE0, "<B"),
            "snapshot": (0xE1, "<B"),
        },
    },
    # ===== 以下 23 类为 I-22 / C-10 补齐的 AzurConfig.bytes v3325092 实存全量 *Params / *Paramas =====
    "ConfigStealthElementParamas": {
        "eid_off": 0x70,
        "name_off": 0x18,
        "desc_off": 0x14,
        "fp_off": 0x38,
        "fields": {
            "combineType": (0x3C, "<i"),
            "clearType": (0x40, "<i"),
            "stealthType": (0x54, "<i"),
            "areaType": (0x58, "<i"),
            "maxCount": (0x5C, "<i"),
            "time": (0x64, "<i"),
            "remotePercent": (0x74, "<i"),
            "percent": (0x78, "<i"),
            "transitionTime": (0x7C, "<f"),
            "exitTransitionTime": (0x80, "<f"),
            "cannotBeSelected": (0x86, "<B"),
            "cannotLookAt": (0x87, "<B"),
            "ignoreCollision": (0x88, "<B"),
            "exitBattleClear": (0x89, "<B"),
            "alertDisabled": (0x8A, "<B"),
            "isLasting": (0x8B, "<B"),
            "threatDisabled": (0x8C, "<B"),
            "hitExitStealth": (0x8D, "<B"),
        },
    },
    "ConfigTAccumulatedBloodChangeElementParams": {
        "eid_off": 0x88,
        "name_off": 0x18,
        "desc_off": 0x14,
        "fp_off": 0x44,
        "fields": {
            "accumulateCamp": (0x48, "<i"),
            "combineType": (0x4C, "<i"),
            "clearType": (0x50, "<i"),
            "triggerType": (0x64, "<i"),
            "injectTargetType": (0x68, "<i"),
            "maxCount": (0x70, "<i"),
            "areaType": (0x74, "<i"),
            "time": (0x78, "<i"),
            "timeInterval": (0x7C, "<i"),
            "thresholdFormulaId": (0x80, "<i"),
            "protectDuration": (0x84, "<i"),
            "isLasting": (0x95, "<B"),
            "exitBattleClear": (0x96, "<B"),
        },
    },
    "ConfigTAccumulatedConsumeElementParams": {
        "eid_off": 0x94,
        "name_off": 0x1C,
        "desc_off": 0x18,
        "fp_off": 0x48,
        "fields": {
            "countType": (0x4C, "<i"),
            "combineType": (0x50, "<i"),
            "clearType": (0x54, "<i"),
            "countConditionType": (0x5C, "<i"),
            "effectConditionType": (0x60, "<i"),
            "conditionWithCount": (0x64, "<i"),
            "recorderDamageElementalType": (0x6C, "<i"),
            "allowEntityType": (0x70, "<i"),
            "maxCount": (0x7C, "<i"),
            "areaType": (0x80, "<i"),
            "time": (0x84, "<i"),
            "consumeCount": (0x98, "<i"),
            "isConsumeCount": (0x9D, "<B"),
            "recordByElementType": (0x9F, "<B"),
            "exitBattleClear": (0xA0, "<B"),
            "isLasting": (0xA1, "<B"),
        },
    },
    "ConfigTAccumulatedHitElementParams": {
        "eid_off": 0x68,
        "name_off": 0x10,
        "desc_off": 0x14,
        "fp_off": 0x40,
        "fields": {
            "combineType": (0x44, "<i"),
            "clearType": (0x48, "<i"),
            "time": (0x6C, "<i"),
            "areaType": (0x70, "<i"),
            "maxCount": (0x74, "<i"),
            "exitBattleClear": (0x78, "<B"),
            "isLasting": (0x7A, "<B"),
        },
    },
    "ConfigTAreaElementParams": {
        "eid_off": 0x94,
        "name_off": 0x3C,
        "desc_off": 0x38,
        "fp_off": 0x60,
        "fields": {
            "combineType": (0x64, "<i"),
            "clearType": (0x68, "<i"),
            "ShapeType": (0x7C, "<i"),
            "areaType": (0x80, "<i"),
            "maxCount": (0x84, "<i"),
            "CheckInterval": (0x98, "<i"),
            "Duration": (0x9C, "<i"),
            "Height": (0xA0, "<f"),
            "Radius": (0xA4, "<f"),
            "isLasting": (0xA9, "<B"),
            "OnlyAffectTargetsInBattle": (0xAA, "<B"),
            "InjectOnEnter": (0xAB, "<B"),
            "OnGround": (0xAC, "<B"),
            "FollowWithY": (0xAD, "<B"),
            "FollowWithXZ": (0xAE, "<B"),
            "exitBattleClear": (0xB0, "<B"),
        },
    },
    "ConfigTArenaControlElementParams": {
        "eid_off": 0x64,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": 0x38,
        "fields": {
            "ArenaControlType": (0x3C, "<i"),
            "combineType": (0x40, "<i"),
            "clearType": (0x44, "<i"),
            "Duration": (0x68, "<i"),
            "areaType": (0x6C, "<i"),
            "maxCount": (0x70, "<i"),
            "isLasting": (0x75, "<B"),
            "exitBattleClear": (0x77, "<B"),
        },
    },
    "ConfigTBoardCastElementParams": {
        "eid_off": 0x64,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": 0x38,
        "fields": {
            "combineType": (0x3C, "<i"),
            "clearType": (0x40, "<i"),
            "eventType": (0x54, "<i"),
            "eventValue": (0x68, "<i"),
            "areaType": (0x6C, "<i"),
            "maxCount": (0x70, "<i"),
            "isLasting": (0x75, "<B"),
            "exitBattleClear": (0x77, "<B"),
        },
    },
    "ConfigTChangeKiBoVersusCostParams": {
        "eid_off": 0x68,
        "name_off": 0x10,
        "desc_off": 0x14,
        "fp_off": 0x38,
        "fields": {
            "combineType": (0x3C, "<i"),
            "clearType": (0x40, "<i"),
            "executeTargetType": (0x4C, "<i"),
            "kiBoApplyType": (0x50, "<i"),
            "areaType": (0x60, "<i"),
            "maxCount": (0x64, "<i"),
            "exitBattleClear": (0x6C, "<B"),
            "isLasting": (0x6E, "<B"),
        },
    },
    "ConfigTChangeLockTargetElementParams": {
        "eid_off": 0x78,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": 0x38,
        "fields": {
            "battlePropertyPriority": (0x3C, "<i"),
            "combineType": (0x40, "<i"),
            "lockElementType": (0x50, "<i"),
            "petType": (0x5C, "<i"),
            "maxCount": (0x60, "<i"),
            "areaType": (0x64, "<i"),
            "battlePropertyType": (0x68, "<i"),
            "exitBattleClear": (0x7C, "<B"),
            "onlyLockSelect": (0x7D, "<B"),
            "immediate": (0x7E, "<B"),
            "isLasting": (0x7F, "<B"),
        },
    },
    "ConfigTChangeMaterialParamsElementParams": {
        "eid_off": 0x68,
        "name_off": 0x18,
        "desc_off": 0x1C,
        "fp_off": 0x3C,
        "fields": {
            "combineType": (0x40, "<i"),
            "changeMatType": (0x58, "<i"),
            "time": (0x6C, "<i"),
            "areaType": (0x70, "<i"),
            "maxCount": (0x74, "<i"),
            "lerpTime": (0x78, "<f"),
            "exitBattleClear": (0x7C, "<B"),
            "isLasting": (0x7E, "<B"),
        },
    },
    "ConfigTClearBloodDecayCountElementParams": {
        "eid_off": 0x60,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": 0x38,
        "fields": {
            "combineType": (0x3C, "<i"),
            "areaType": (0x64, "<i"),
            "maxCount": (0x68, "<i"),
            "targetElementId": (0x6C, "<i"),
            "isLasting": (0x71, "<B"),
            "exitBattleClear": (0x73, "<B"),
        },
    },
    "ConfigTConditionalSelectionElementParams": {
        "eid_off": 0x68,
        "name_off": 0x10,
        "desc_off": 0x14,
        "fp_off": 0x3C,
        "fields": {
            "combineType": (0x40, "<i"),
            "conditionalSelectionType": (0x44, "<i"),
            "areaType": (0x6C, "<i"),
            "maxCount": (0x70, "<i"),
            "lastTime": (0x74, "<f"),
            "exitBattleClear": (0x78, "<B"),
            "isLasting": (0x7A, "<B"),
        },
    },
    "ConfigTConsumePackElementParams": {
        "eid_off": 0x9C,
        "name_off": 0x1C,
        "desc_off": 0x18,
        "fp_off": 0x50,
        "int_arrays": {
            "elementArr": 0x44,
            "injectElementList_1": 0x2C,
            "injectElementList_2": 0x28,
        },
        "fields": {
            "combineType": (0x54, "<i"),
            "clearType": (0x58, "<i"),
            "areaType": (0x6C, "<i"),
            "maxCount": (0x70, "<i"),
            "skillId_1": (0x78, "<i"),
            "consumeMode": (0x7C, "<i"),
            "checkTarget": (0x80, "<i"),
            "executeTarget": (0x84, "<i"),
            "consumeLayerNum": (0x88, "<i"),
            "consumeLayerMaxNum": (0x8C, "<i"),
            "skillIndex_1": (0x90, "<i"),
            "judgmentType": (0x94, "<i"),
            "skillIndex_2": (0x98, "<i"),
            "skillId_2": (0xA8, "<i"),
            "canConsume": (0xAD, "<B"),
            "consume": (0xAE, "<B"),
            "isLasting": (0xAF, "<B"),
            "exitBattleClear": (0xB1, "<B"),
        },
    },
    "ConfigTGuideMoveElementParams": {
        "eid_off": 0x7C,
        "name_off": 0x2C,
        "desc_off": 0x24,
        "fp_off": 0x4C,
        "vstrings": {
            "stateName": 0x28,
        },
        "fields": {
            "combineType": (0x50, "<i"),
            "guideMoveType": (0x68, "<i"),
            "duration": (0x70, "<i"),
            "maxCount": (0x80, "<i"),
            "areaType": (0x84, "<i"),
            "gravity": (0x88, "<f"),
            "landHeight": (0x8C, "<f"),
            "isPlayAnim": (0x91, "<B"),
            "allowMove": (0x92, "<B"),
            "exitBattleClear": (0x93, "<B"),
            "isLasting": (0x95, "<B"),
            "allowUseSkill": (0x96, "<B"),
        },
    },
    "ConfigTLayerControlElementParams": {
        "eid_off": 0x6C,
        "name_off": 0x10,
        "desc_off": 0x14,
        "fp_off": 0x44,
        "int_arrays": {
            "injectElementList": 0x24,
            "intParams": 0x2C,
        },
        "fields": {
            "combineType": (0x48, "<i"),
            "clearType": (0x4C, "<i"),
            "areaType": (0x70, "<i"),
            "maxCount": (0x74, "<i"),
            "injectType": (0x78, "<i"),
            "exitBattleClear": (0x7C, "<B"),
            "isLasting": (0x7E, "<B"),
        },
    },
    "ConfigTLinkElementParams": {
        "eid_off": 0x78,
        "name_off": 0x18,
        "desc_off": 0x1C,
        "fp_off": 0x40,
        "fields": {
            "combineType": (0x44, "<i"),
            "clearType": (0x48, "<i"),
            "endPointType": (0x54, "<i"),
            "forkedTargetDeadProcess": (0x5C, "<i"),
            "linkTargetDeadProcess": (0x64, "<i"),
            "linkType": (0x68, "<i"),
            "startPointType": (0x6C, "<i"),
            "time": (0x7C, "<i"),
            "interval": (0x80, "<i"),
            "maxLimit": (0x84, "<i"),
            "areaType": (0x88, "<i"),
            "maxCount": (0x8C, "<i"),
            "isLasting": (0x95, "<B"),
            "deleteChildElement": (0x96, "<B"),
            "closeLink": (0x98, "<B"),
            "exitBattleClear": (0x99, "<B"),
        },
    },
    "ConfigTLocalStaggerElementParams": {
        "eid_off": 0x6C,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": 0x38,
        "fields": {
            "combineType": (0x44, "<i"),
            "chainType": (0x5C, "<i"),
            "areaType": (0x70, "<i"),
            "maxCount": (0x74, "<i"),
            "duration": (0x78, "<f"),
            "isLasting": (0x7D, "<B"),
            "exitBattleClear": (0x81, "<B"),
        },
    },
    "ConfigTPartyStateElementParams": {
        "eid_off": 0x9C,
        "name_off": 0x3C,
        "desc_off": 0x30,
        "fp_off": 0x6C,
        "vstrings": {
            "stateName": 0x40,
        },
        "fields": {
            "combineType": (0x70, "<i"),
            "clearType": (0x78, "<i"),
            "partyStateType": (0x90, "<i"),
            "knockBackId": (0x94, "<i"),
            "knockBackForce": (0x98, "<i"),
            "areaType": (0xA0, "<i"),
            "maxCount": (0xA4, "<i"),
            "duration": (0xB4, "<i"),
            "limitHeight": (0xBC, "<f"),
            "allowUseSkill": (0xC5, "<B"),
            "exitBattleClear": (0xCA, "<B"),
            "isLasting": (0xCC, "<B"),
            "allowMove": (0xCD, "<B"),
        },
    },
    "ConfigTPauseSkillCDElementParams": {
        "eid_off": 0x60,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": 0x38,
        "fields": {
            "combineType": (0x3C, "<i"),
            "clearType": (0x40, "<i"),
            "areaType": (0x64, "<i"),
            "maxCount": (0x68, "<i"),
            "duration": (0x6C, "<i"),
            "isLasting": (0x71, "<B"),
            "exitBattleClear": (0x73, "<B"),
        },
    },
    "ConfigTPetHenshinElementParams": {
        "eid_off": 0x60,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": 0x38,
        "fields": {
            "combineType": (0x3C, "<i"),
            "clearType": (0x40, "<i"),
            "endSkillID": (0x64, "<i"),
            "areaType": (0x68, "<i"),
            "maxCount": (0x6C, "<i"),
            "targetPetConfigID": (0x70, "<i"),
            "isLasting": (0x75, "<B"),
            "exitBattleClear": (0x77, "<B"),
        },
    },
    "ConfigTSwitchSkillIndexElementParams": {
        "eid_off": 0x60,
        "name_off": 0x18,
        "desc_off": 0x1C,
        "fp_off": 0x38,
        "fields": {
            "combineType": (0x3C, "<i"),
            "clearType": (0x40, "<i"),
            "skillSlot": (0x54, "<i"),
            "areaType": (0x58, "<i"),
            "customSkillCDOnFree": (0x64, "<i"),
            "maxCount": (0x68, "<i"),
            "customSkillCDOnExecute": (0x6C, "<i"),
            "duration": (0x70, "<i"),
            "subSkillIndex": (0x74, "<i"),
            "skillID": (0x78, "<i"),
            "isLasting": (0x86, "<B"),
            "useCustomSkillCDOnFree": (0x87, "<B"),
            "setSkillCDOnFree": (0x88, "<B"),
            "overrideSkillCDOnExecute": (0x89, "<B"),
            "exitBattleClear": (0x8A, "<B"),
            "switchOriginalSkill": (0x8B, "<B"),
        },
    },
    "ConfigTTrackGroupSelectElementParams": {
        "eid_off": 0x64,
        "name_off": 0x14,
        "desc_off": 0x18,
        "fp_off": 0x3C,
        "fields": {
            "combineType": (0x40, "<i"),
            "clearType": (0x44, "<i"),
            "time": (0x68, "<i"),
            "priority": (0x6C, "<i"),
            "areaType": (0x70, "<i"),
            "maxCount": (0x74, "<i"),
            "whitelistTrackGroups": (0x78, "<i"),
            "exitBattleClear": (0x7C, "<B"),
            "isLasting": (0x7E, "<B"),
        },
    },
    "ConfigTWeatherControlElementParams": {
        "eid_off": 0x70,
        "name_off": 0x18,
        "desc_off": 0x1C,
        "fp_off": 0x44,
        "fields": {
            "combineType": (0x48, "<i"),
            "clearType": (0x4C, "<i"),
            "weatherType": (0x60, "<i"),
            "duration": (0x74, "<i"),
            "areaType": (0x78, "<i"),
            "maxCount": (0x7C, "<i"),
            "exitBattleClear": (0x80, "<B"),
            "isLasting": (0x82, "<B"),
        },
    },
}

_AST_ID_RE = re.compile(r"ast_(\d+)\.asset$")
_SCC_ID_RE = re.compile(r"skill_control_(\d+)\.asset$")


def locate_azurconfig(paths: dict) -> str:
    res_dir, ver, vlist = paths["res_dir"], paths["version"], paths["vlist"]
    rb_m = os.path.join(res_dir, "raw_base_package", "ManifestFiles", f"00_raw_base_package_{ver}.bytes")
    for vid, rname in parse_ooy_vid_to_r(rb_m).items():
        if vid < len(vlist) and vlist[vid].lower().endswith("/azurconfig.bytes"):
            return find_pack_in_res(res_dir, "raw_base_package", rname)
    raise RuntimeError(f"AzurConfig.bytes not found in {rb_m}")


def parse_type_directory(blob: bytes, vlist: list) -> list:
    """读取 AzurConfig.bytes 尾部 120 种 MMap 类型目录。"""
    hdr = struct.unpack_from("<12I", blob, 0x1018)
    tf_off = hdr[5]
    cnt = struct.unpack_from("<I", blob, tf_off)[0]
    raw = []
    for i in range(cnt):
        vid, soff = struct.unpack_from("<II", blob, tf_off + 4 + i * 24)
        md5 = blob[tf_off + 12 + i * 24 : tf_off + 28 + i * 24].hex()
        full_name = vlist[vid] if 0 < vid < len(vlist) else ""
        short_name = full_name.split(",")[0].split(".")[-1]
        raw.append({"name": full_name, "short": short_name, "off": soff, "md5": md5})
    by_off = sorted(raw, key=lambda x: x["off"])
    for idx, item in enumerate(by_off):
        nxt = by_off[idx + 1]["off"] if idx + 1 < len(by_off) else tf_off
        item["size"] = nxt - item["off"]
        # UObjectId 不是 HashMap，其余表首字为记录数
        if item["short"] != "UObjectId" and item["off"] + 8 <= len(blob):
            rcnt, bcnt = struct.unpack_from("<II", blob, item["off"])
            item["records"] = rcnt if bcnt < 200000 else 0
        else:
            item["records"] = 0
    return by_off


def iter_section_records(blob: bytes, vlist: list, soff: int) -> list:
    """解析单个 MMap 类型区段的 HashMap，返回 [(asset_path, record_offset), ...]。"""
    rcnt, bcnt = struct.unpack_from("<II", blob, soff)
    p = soff + 8 + bcnt * 4
    ecnt = struct.unpack_from("<I", blob, p)[0]
    p += 4
    keys = [struct.unpack_from("<III", blob, p + i * 12)[2] for i in range(ecnt)]
    p += ecnt * 12
    vcnt = struct.unpack_from("<I", blob, p)[0]
    p += 4
    vals = [struct.unpack_from("<II", blob, p + i * 8)[0] for i in range(vcnt)]
    n = len(vlist)
    return [(vlist[k] if 0 < k < n else "", ro) for k, ro in zip(keys, vals)]


def read_formula_params(blob: bytes, roff: int, fp_off: int) -> dict:
    """解析 formulaParams: (fn_ptr, formula_id, ref_id) -> {formulaId, A, params}。"""
    if fp_off is None or roff + fp_off + 4 > len(blob):
        return {}
    pt = struct.unpack_from("<I", blob, roff + fp_off)[0]
    if not (0x1018 < pt < len(blob) - 12):
        return {}
    fn_ptr, fid, ref_id = struct.unpack_from("<III", blob, pt)
    if not (0x1018 < fn_ptr < len(blob) - 108):
        return {"formulaId": fid} if fid else {}
    arr_len = struct.unpack_from("<I", blob, fn_ptr)[0]
    if arr_len != 26:
        return {"formulaId": fid} if fid else {}
    vals = struct.unpack_from("<26i", blob, fn_ptr + 4)
    # 仅保留非零项（A=0..Z=25）以压缩 JSON 体积
    nz = {chr(65 + i): v for i, v in enumerate(vals) if v != 0}
    out = {"formulaId": fid, "A": vals[0]}
    if ref_id and ref_id != 1:
        out["refId"] = ref_id
    if nz:
        out["params"] = nz
    return out


def parse_element_type(blob: bytes, vlist: list, soff: int, spec: dict) -> dict:
    """解析指定元素类型的全量记录 -> {str(elementId): {...}}。"""
    n_v = len(vlist)

    def vs(off: int) -> str:
        if off is None or off + 4 > len(blob):
            return ""
        idx = struct.unpack_from("<I", blob, off)[0]
        return vlist[idx] if 0 < idx < n_v else ""

    eid_off = spec["eid_off"]
    name_off = spec["name_off"]
    desc_off = spec["desc_off"]
    fp_off = spec["fp_off"]
    fields = spec["fields"]
    int_arrays = spec.get("int_arrays") or {}
    vstrings = spec.get("vstrings") or {}

    def read_int_array(off: int) -> list:
        if off + 4 > len(blob):
            return []
        ptr = struct.unpack_from("<I", blob, off)[0]
        if not (0x1018 < ptr < len(blob) - 4):
            return []
        alen = struct.unpack_from("<I", blob, ptr)[0]
        if not (0 < alen <= 64) or ptr + 4 + alen * 4 > len(blob):
            return []
        return list(struct.unpack_from(f"<{alen}i", blob, ptr + 4))

    out = {}
    for path, roff in iter_section_records(blob, vlist, soff):
        m = _AST_ID_RE.search(path)
        eid = (
            struct.unpack_from("<I", blob, roff + eid_off)[0]
            if (eid_off is not None and roff + eid_off + 4 <= len(blob))
            else 0
        )
        if eid == 0 and m:
            eid = int(m.group(1))
        if eid == 0:
            continue

        rec = {}
        nm = vs(roff + name_off) if name_off is not None else ""
        ds = vs(roff + desc_off) if desc_off is not None else ""
        if nm:
            rec["name"] = nm
        if ds:
            rec["desc"] = ds

        for fname, voff in vstrings.items():
            s = vs(roff + voff)
            if s:
                rec[fname] = s

        for fname, aoff in int_arrays.items():
            arr = read_int_array(roff + aoff)
            if arr:
                rec[fname] = arr

        for fname, (foff, fmt) in fields.items():
            pos = roff + foff
            sz = struct.calcsize(fmt)
            if pos + sz <= len(blob):
                val = struct.unpack_from(fmt, blob, pos)[0]
                if fmt == "<B":
                    val = bool(val)
                elif fmt == "<f":
                    val = round(float(val), 4) if abs(val) < 1e9 and val == val else 0.0
                rec[fname] = val

        fp = read_formula_params(blob, roff, fp_off)
        if fp:
            rec["formula"] = fp

        key = str(eid)
        # 若同 ID 多条（如 Damage 的 legacy 副本），优先保留数值已调优项
        if key not in out:
            out[key] = rec
        else:
            prev = out[key]
            if rec.get("recoverSP", 0) > prev.get("recoverSP", 0) or (
                rec.get("physicalRatio") == 10000 and prev.get("physicalRatio") != 10000
            ):
                out[key] = rec
    return out


def build_skill_element_links(blob: bytes, vlist: list, sec_map: dict, cfg_dir: str, known_eids: set) -> dict:
    """合并 skillsub_ele_value.json 与 ConfigSkillControlConfig 中的 skillId -> [elementId]。"""
    links = collections.defaultdict(set)
    sev_path = os.path.join(cfg_dir, "skillsub_ele_value.json")
    if os.path.exists(sev_path):
        for r in json.load(open(sev_path, encoding="utf-8"))["rows"]:
            eid = int(r["elementId"])
            if eid in known_eids:
                links[int(r["skillId"])].add(eid)

    # 扫描 ConfigSkillControlConfig 对 ast_<eid>.asset 的直接 VString 引用
    if "ConfigSkillControlConfig" in sec_map:
        vid_to_eid = {}
        for i, s in enumerate(vlist):
            if "/Battle/Element/" in s and s.endswith(".asset"):
                m = _AST_ID_RE.search(s)
                if m:
                    eid = int(m.group(1))
                    if eid in known_eids:
                        vid_to_eid[i] = eid
        scc_soff = sec_map["ConfigSkillControlConfig"]["off"]
        scc_recs = sorted(iter_section_records(blob, vlist, scc_soff), key=lambda x: x[1])
        for idx, (path, ro) in enumerate(scc_recs):
            m = _SCC_ID_RE.search(path)
            if not m:
                continue
            sid = int(m.group(1))
            end = scc_recs[idx + 1][1] if idx + 1 < len(scc_recs) else scc_soff
            # 2 字节步进扫描 u32 VString 索引
            for pos in range(ro, end - 3, 2):
                v = struct.unpack_from("<I", blob, pos)[0]
                eid = vid_to_eid.get(v)
                if eid is not None:
                    links[sid].add(eid)

    return {str(k): sorted(v) for k, v in sorted(links.items())}


def build_sp_skill_summary(sp_elements: dict, skill_links: dict) -> dict:
    """为服务端 A1 预聚合技能/被动关联的 ConfigTSpElementParams（仅 recoverType == 0 的 SP 元素）。"""
    out = {}
    for sid, eids in skill_links.items():
        entries = []
        for eid in eids:
            rec = sp_elements.get(str(eid))
            if not rec or rec.get("recoverType", 0) != 0:
                continue
            fp = rec.get("formula", {})
            fid = fp.get("formulaId", 0)
            a = fp.get("A", 0)
            # 仅自动换算确定公式：fid=3 -> A/10000；fid=5 -> A；fid=266 -> A/10000 * MAXSP(100)
            if fid == 3:
                sp_val = round(a / 10000.0, 4)
            elif fid == 5:
                sp_val = float(a)
            elif fid == 266:
                sp_val = round(a / 100.0, 4)
            else:
                continue
            # 过滤测试/清零极大值（如序章强制补满 1000000000 或清空 -900000），保留常规正值回能
            if not (0.0 < sp_val <= 100.0):
                continue
            entries.append({
                "elementId": eid,
                "sp": sp_val,
                "formulaId": fid,
                "recoverTagType": rec.get("recoverTagType", 0),
                "isLasting": rec.get("isLasting", False),
                "name": rec.get("name", ""),
            })
        if entries:
            out[sid] = entries
    return out


def build_lock_hp_enemies(lock_hp: dict, cfg_dir: str) -> dict:
    """从 enemy_pack.json 的 bornElement 关联出自带锁血的 enemyId -> 锁血下限万分比。"""
    ep_path = os.path.join(cfg_dir, "enemy_pack.json")
    if not os.path.exists(ep_path):
        return {}
    out = {}
    for r in json.load(open(ep_path, encoding="utf-8"))["rows"]:
        be = str(r.get("bornElement") or "").strip()
        if not be:
            continue
        for tok in be.split("|"):
            tok = tok.strip()
            if tok in lock_hp:
                rec = lock_hp[tok]
                pct = int(rec.get("hpPercent", 0))
                if pct > 0:
                    eid = str(r["enemyId"])
                    # 同一 enemyId 多条 pack 时取较高锁血下限
                    cur = out.get(eid)
                    if cur is None or pct > cur["hpPercent"]:
                        out[eid] = {
                            "elementId": int(tok),
                            "hpPercent": pct,
                            "hpFull": int(rec.get("hpFull", 10000)),
                            "name": rec.get("name", ""),
                        }
    return dict(sorted(out.items()))


def build_buff_index(types_out: dict, cfg_dir: str) -> dict:
    """A8: 合并全部元素类定义与 buff_info.json，产出服务端 Buff 账本统一查找表。"""
    ui_names = {}
    bi_path = os.path.join(cfg_dir, "buff_info.json")
    if os.path.exists(bi_path):
        for r in json.load(open(bi_path, encoding="utf-8"))["rows"]:
            if r.get("name"):
                ui_names[str(r["id"])] = r["name"]

    buffs = {}
    kind_map = [
        ("ConfigTBuffElementParams", "buff"),
        ("ConfigTChangePropertyElementParams", "attr"),
        ("ConfigTStackElementParams", "stack"),
        ("ConfigTImmuneElementParams", "immune"),
        ("ConfigTControlElementParams", "control"),
        ("ConfigTDotDamageElementParams", "dot"),
        ("ConfigTShieldElementParams", "shield"),
        ("ConfigTLockHpElementParams", "lock_hp"),
        ("ConfigTSummonElementParams", "summon"),
        ("ConfigTSpElementParams", "sp"),
        ("ConfigTChangeBreakParams", "break"),
        ("ConfigTEffectElementParams", "effect"),
        ("ConfigTSpecialElementParams", "special"),
        ("ConfigTDisplacementElementParams", "displacement"),
        ("ConfigTFreezeFrameElementParams", "freeze"),
        ("ConfigTFxElementParams", "fx"),
        ("ConfigTTriggerElementParams", "trigger"),
        ("ConfigTDamageElementParams", "damage"),
        ("ConfigTShieldBarElementParams", "shield_bar"),
        ("ConfigTReviveElementParams", "revive"),
        ("ConfigTLayerControlElementParams", "layer_control"),
        ("ConfigTConsumePackElementParams", "consume_pack"),
        ("ConfigTSwitchSkillIndexElementParams", "switch_skill_index"),
        ("ConfigTAreaElementParams", "area"),
        ("ConfigStealthElementParamas", "stealth"),
        ("ConfigTTrackGroupSelectElementParams", "track_group_select"),
        ("ConfigTAccumulatedConsumeElementParams", "accumulated_consume"),
        ("ConfigTPartyStateElementParams", "party_state"),
        ("ConfigTLinkElementParams", "link"),
        ("ConfigTChangeKiBoVersusCostParams", "kibo_versus_cost"),
        ("ConfigTConditionalSelectionElementParams", "conditional_selection"),
        ("ConfigTWeatherControlElementParams", "weather_control"),
        ("ConfigTChangeLockTargetElementParams", "change_lock_target"),
        ("ConfigTClearBloodDecayCountElementParams", "clear_blood_decay"),
        ("ConfigTLocalStaggerElementParams", "local_stagger"),
        ("ConfigTAccumulatedBloodChangeElementParams", "accumulated_blood_change"),
        ("ConfigTAccumulatedHitElementParams", "accumulated_hit"),
        ("ConfigTGuideMoveElementParams", "guide_move"),
        ("ConfigTPauseSkillCDElementParams", "pause_skill_cd"),
        ("ConfigTArenaControlElementParams", "arena_control"),
        ("ConfigTBoardCastElementParams", "board_cast"),
        ("ConfigTChangeMaterialParamsElementParams", "change_material"),
        ("ConfigTPetHenshinElementParams", "pet_henshin"),
    ]
    flag_kinds = {
        "dot": "is_dot",
        "summon": "is_summon",
        "stack": "is_stack",
        "immune": "is_immune",
        "control": "is_control",
        "stealth": "is_stealth",
        "area": "is_area",
        "consume_pack": "is_consume_pack",
        "special": "is_special",
        "trigger": "is_trigger",
        "lock_hp": "is_lock_hp",
        "break": "is_change_break",
        "shield": "is_shield",
        "shield_bar": "is_shield_bar",
    }
    for tname, kind in kind_map:
        for eid, rec in types_out.get(tname, {}).items():
            nm = ui_names.get(eid) or rec.get("name", "")
            dur = rec.get("time", rec.get("duration", rec.get("Duration", -1)))
            if kind == "control":
                dur = rec.get("formula", {}).get("A", -1)
            elif kind == "shield":
                dur = rec.get("formula", {}).get("params", {}).get("B", -1)
            ms = rec.get("maxCount", 0) or rec.get("stackTextCount", 0)

            if eid not in buffs:
                ent = {"kind": kind}
                if nm:
                    ent["name"] = nm
                if dur and dur != -1:
                    ent["duration_ms"] = int(dur)
                if ms and ms > 0:
                    ent["max_stack"] = int(ms)
                if kind == "attr":
                    attr_id = rec.get("attributeID", 0) or rec.get("playerProperty", 0)
                    if attr_id > 0:
                        ent["attr_id"] = int(attr_id)
                        ent["calc_type"] = int(rec.get("calculateType", 1))
                        fp = rec.get("formula", {})
                        ent["formula_id"] = int(fp.get("formulaId", 0))
                        ent["val"] = int(fp.get("A", 0))
                buffs[eid] = ent
            else:
                # 跨类型同 ID（35 条，如 400064012=Buff+Immune, 49=Buff+Summon+Trigger）：
                # 保留主记录同时合并 element_types、语义标志位与缺失关键字段，避免后序类型被吞没。
                ent = buffs[eid]
                etypes = ent.get("element_types")
                if etypes is None:
                    etypes = [ent["kind"]]
                    ent["element_types"] = etypes
                    primary_flag = flag_kinds.get(ent["kind"])
                    if primary_flag:
                        ent[primary_flag] = True
                if kind not in etypes:
                    etypes.append(kind)
                fk = flag_kinds.get(kind)
                if fk:
                    ent[fk] = True
                if nm and not ent.get("name"):
                    ent["name"] = nm
                if dur and dur != -1 and "duration_ms" not in ent:
                    ent["duration_ms"] = int(dur)
                if ms and ms > 0 and int(ms) > int(ent.get("max_stack", 0)):
                    ent["max_stack"] = int(ms)
                if kind == "attr" and "attr_id" not in ent:
                    attr_id = rec.get("attributeID", 0) or rec.get("playerProperty", 0)
                    if attr_id > 0:
                        ent["attr_id"] = int(attr_id)
                        ent["calc_type"] = int(rec.get("calculateType", 1))
                        fp = rec.get("formula", {})
                        ent["formula_id"] = int(fp.get("formulaId", 0))
                        ent["val"] = int(fp.get("A", 0))
    return buffs


def verify_damage_regression(damage_elements: dict, cfg_dir: str, ref_path: str) -> tuple:
    """对照指定参考 JSON 做 Damage 元素逐字段零差异回归。"""
    if not os.path.exists(ref_path):
        return (False, f"reference file not found: {ref_path}")
    ref = json.load(open(ref_path, encoding="utf-8"))["skills"]

    el2skill = collections.defaultdict(set)
    for r in json.load(open(os.path.join(cfg_dir, "skillsub_ele_value.json"), encoding="utf-8"))["rows"]:
        el2skill[str(r["elementId"])].add(str(r["skillId"]))

    rebuilt = collections.defaultdict(dict)
    for eid, rec in damage_elements.items():
        for sid in el2skill.get(eid, ()):
            rebuilt[sid][eid] = rec

    diffs = []
    for sid, r_skill in ref.items():
        new_es = rebuilt.get(sid, {})
        for eid, r_vals in r_skill.get("elements", {}).items():
            n_rec = new_es.get(eid)
            if not n_rec:
                diffs.append(f"skill {sid} missing element {eid}")
                continue
            n_vals = [
                n_rec.get("recoverSP", 0),
                n_rec.get("petRecoverSP", 0),
                n_rec.get("weakBreakDamageRate", 0),
                n_rec.get("recoverInterval", 0),
            ]
            if n_vals != r_vals:
                diffs.append(f"skill {sid} el {eid}: ref={r_vals} new={n_vals}")
    extra_skills = set(rebuilt.keys()) - set(ref.keys())
    return (len(diffs) == 0, f"ref_skills={len(ref)} rebuilt_skills={len(rebuilt)} extra_skills={len(extra_skills)} diffs={len(diffs)}" + (f" sample={diffs[:5]}" if diffs else ""))


def main() -> None:
    t0 = time.time()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--platform", choices=["android", "ios"], default="ios")
    ap.add_argument("--version", default=None, help="热更版本号（默认本地最新清单）")
    ap.add_argument("--cfg-dir", default=None, help="配置表 JSON 目录（默认 extracted/config_tables/json）")
    ap.add_argument("--out", default="extracted/exported/battle_elements.json")
    ap.add_argument("--list-types", action="store_true", help="列出 AzurConfig.bytes 全量 120 种 MMap 类型并退出")
    ap.add_argument("--verify-damage-regression", action="store_true", help="校验 Damage 元素与 skill_damage_sp.json 零差异")
    ap.add_argument("--damage-ref", default="extracted/exported/skill_damage_sp.json")
    args = ap.parse_args()

    paths = resolve_hotupdate_paths(args.platform, args.version)
    az_path = locate_azurconfig(paths)
    cfg_dir = args.cfg_dir or "extracted/config_tables/json"
    blob = fast_decrypt_paginated_file(az_path)
    vlist = paths["vlist"]
    directory = parse_type_directory(blob, vlist)
    sec_map = {d["short"]: d for d in directory}

    if args.list_types:
        idx_path = "extracted/azurconfig_sodata_vstring_index.json"
        schemas = {}
        if os.path.exists(idx_path):
            schemas = json.load(open(idx_path, encoding="utf-8"))["azurconfig_bytes"]["zero_copy_struct_architecture"]["schemas"]
        print(f"AzurConfig.bytes v{paths['version']} ({args.platform}): {len(directory)} MMap types")
        for i, d in enumerate(directory, 1):
            sc = schemas.get(f"Azur.Core.MMap.{d['short']}", {})
            pc = sc.get("properties_count", "-")
            mark = "*" if d["short"] in TYPE_SPECS else " "
            print(f"{mark}{i:3d}. {d['short']:48s} off=0x{d['off']:08x} size={d['size']:9d} recs={d['records']:6d} props={str(pc):>3s} md5={d['md5'][:12]}")
        return

    print(f"[battle_elements] v{paths['version']} {args.platform}: AzurConfig={os.path.basename(az_path)} ({len(directory)} types)")
    types_out = {}
    known_eids = set()
    for tname, spec in TYPE_SPECS.items():
        if tname not in sec_map:
            print(f"  WARN: {tname} not found in AzurConfig")
            continue
        parsed = parse_element_type(blob, vlist, sec_map[tname]["off"], spec)
        types_out[tname] = parsed
        known_eids.update(int(k) for k in parsed.keys())
        print(f"  {tname:36s}: {len(parsed):5d} elements")

    skill_links = build_skill_element_links(blob, vlist, sec_map, cfg_dir, known_eids)
    sp_skills = build_sp_skill_summary(types_out.get("ConfigTSpElementParams", {}), skill_links)
    lock_hp_enemies = build_lock_hp_enemies(types_out.get("ConfigTLockHpElementParams", {}), cfg_dir)
    buffs_index = build_buff_index(types_out, cfg_dir)

    # 被动自然回能锚点（元素 1300：每 0.1s 触发，描述 0.055/0.1s = 0.55/s，A=139/10000）
    passive_sp_1300 = types_out.get("ConfigTSpElementParams", {}).get("1300", {})

    doc = {
        "_source": f"AzurConfig.bytes ({args.platform} v{paths['version']}), {len(types_out)} ConfigT*ElementParams via MMap HashMap",
        "version": paths["version"],
        "types": types_out,
        "buffs": buffs_index,
        "skills": skill_links,
        "sp_skills": sp_skills,
        "passive_sp_default": {
            "elementId": 1300,
            "formulaA": passive_sp_1300.get("formula", {}).get("A", 139),
            "desc": passive_sp_1300.get("desc", ""),
            "sp_per_sec_desc": 0.55,
            "sp_per_sec_formula_0_1s": round(passive_sp_1300.get("formula", {}).get("A", 139) / 1000.0, 4),
        },
        "lock_hp_enemies": lock_hp_enemies,
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, separators=(",", ":"))
    elapsed = time.time() - t0
    sz_kb = os.path.getsize(args.out) / 1024.0
    print(f"[battle_elements] skills={len(skill_links)} sp_skills={len(sp_skills)} lock_hp_enemies={len(lock_hp_enemies)} -> {args.out} ({sz_kb:.1f} KB, {elapsed:.2f}s)")

    if args.verify_damage_regression:
        ok, msg = verify_damage_regression(types_out["ConfigTDamageElementParams"], cfg_dir, args.damage_ref)
        print(f"[damage_regression] {'PASS' if ok else 'FAIL'}: {msg}")
        if not ok:
            sys.exit(1)


if __name__ == "__main__":
    main()
