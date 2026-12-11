# 从零解包与离线分析操作手册

这篇手册只依赖三样东西：**官方客户端安装包（iOS `.ipa`）+ `re/` 里的解密查表 + `tools/` 里的 Python 脚本**。按顺序跑下来，可以把全量 Protobuf 协议、Lua 源码、2,264 张数值表、5 个 C# 热更 DLL 元数据和玩法数据全部解出来，也能离线反汇编底层 ARM64 逻辑。

## 目录里有什么

```text
open-Azur-Promilia-server/
├── README.md                                 # 项目进度、避坑记录与 iOS 真机测试说明
├── MANUAL.md                                 # 本手册
├── re/                                       # 密钥与 Python 依赖（不含游戏原包和可重建文件）
│   ├── requirements.txt                      # 依赖清单
│   ├── table_cipher_key.json                 # 0x1010 分页数值表查表
│   ├── cdph_cipher_key.json                  # CDPH 5 个 C# 热更 DLL 查表
│   └── gmeta_cipher_key.json                 # CODEPHIL global-metadata.dat 查表
│                                             # （做离线反汇编时需自行从 Android APK 提取
│                                             #   libil2cpp.so 放到 re/il2cpp/libil2cpp.so）
└── tools/                                    # 17 个独立 Python 脚本
    ├── bootstrap_from_ipa.py                 # 从 .ipa 初始化兼容目录布局
    ├── unpack_hotupdate_all.py               # 解析 YooAsset 清单并拆出 Lua/Proto/行为树/TaskGraph
    ├── export_all_tables_and_dlls.py         # 导出 2,264 张数值表、357 张本地化表和 5 个 C# DLL
    ├── pb_to_proto.py                        # .pb 描述符 -> .proto
    ├── lua53_disasm.py                       # Lua 5.3 反汇编器（同时作为底层库被调用）
    ├── lua53_decompile.py                    # .luac -> .lua 源码
    ├── export_battle_elements.py             # AzurConfig.bytes 战斗元素（含伤害/回能/削韧）
    ├── export_skill_timelines.py             # 技能时间轴、子弹与弹反/闪避帧窗
    ├── export_enemy_ai.py                    # 敌人 AI 行为树与怪群映射
    ├── export_world_collision.py             # sodata.bytes 3D 碰撞盒与场景高度网
    ├── export_music_game.py                  # 音游常量与谱面索引
    ├── audit_http_endpoints.py               # 扫描客户端里的 HTTP 接口
    ├── lua_protocol_contract.py              # 提取 Lua 层读取的 S->C 字段约束
    ├── csharp_protocol_contract.py           # 提取 C# 层 S->C 必选字段与主键约束
    └── il2cpp/
        ├── decrypt_metadata.py               # 解密 global-metadata.dat
        ├── build_method_map.py               # 重建 175 程序集方法映射与 16KB 置换表
        └── il2dis.py                         # ARM64 离线反汇编、查符号、查 XREF
```

整体跑起来的依赖关系大概是这样：

```mermaid
flowchart LR
    IPA["官方 .ipa"] --> Boot["bootstrap_from_ipa.py"]
    Boot --> Res["hotupdate/.res"]
    Boot --> MetaRaw["global-metadata.dat"]

    Res --> Unpack["unpack_hotupdate_all.py"]
    Unpack --> PB[".pb"] --> Proto["pb_to_proto.py -> .proto"]
    Unpack --> Luac[".luac"] --> Lua["lua53_decompile.py -> .lua"]
    Unpack --> BT["行为树 / TaskGraph"]

    Res --> ExpAll["export_all_tables_and_dlls.py"]
    KeyT["table_cipher_key.json"] --> ExpAll
    KeyC["cdph_cipher_key.json"] --> ExpAll
    ExpAll --> Tables["2,264 张数值表"]
    ExpAll --> DLLs["5 个 C# DLL 元数据"]

    Tables --> Special["5 个玩法专项导出脚本"]
    Res --> Special

    MetaRaw --> DecMeta["decrypt_metadata.py"]
    KeyG["gmeta_cipher_key.json"] --> DecMeta
    DecMeta --> MetaDec["global-metadata.decrypted.dat"]
    MetaDec --> Map["build_method_map.py"]
    Lib["re/il2cpp/libil2cpp.so"] --> Map
    Map --> Dis["il2dis.py"]

    Proto --> Contract["HTTP / Lua / C# 契约提取"]
    Lua --> Contract
    MetaDec --> Contract
```

## 准备工作：建 Python 虚拟环境

推荐 Python 3.10 及以上，后面的所有命令都在项目根目录执行：

```bash
cd open-Azur-Promilia-server

python3 -m venv re/.venv
./re/.venv/bin/pip install --upgrade pip
./re/.venv/bin/pip install -r re/requirements.txt
```

## 先混个眼熟：客户端的 5 套封装

跑脚本前先有个印象，后面真遇到报错好排查：

| 文件 / 目标 | 怎么包起来的 | 用什么解 |
| :--- | :--- | :--- |
| `raw_nostreaming_package/*.r` 和首包清单 | 全文 `XOR 0x40`。`.luac` 异或完跳过前 128B RSA 头就是 `\x1bLua`；首包清单异或完是 `OOY\x00`，热更清单本身就是明文 `OOY\x00` | `bootstrap_from_ipa.py`、`unpack_hotupdate_all.py` |
| `vstring.bytes` / `table_data.bytes` / `AzurConfig.bytes` / `sodata.bytes` | `0x1010` 分页容器：前 `0x1018` 字节为头，后面按 4KB 页循环移位查表异或 | `re/table_cipher_key.json`、`export_all_tables_and_dlls.py` |
| 5 个 HybridCLR 热更 DLL（`Assembly-CSharp.dll` 等） | `CDPH` 256 列 3 阶段块变换（237 静态列 + 19 动态耦合列 + 27 循环置换） | `re/cdph_cipher_key.json`、`export_all_tables_and_dlls.py` |
| `global-metadata.dat` | `CODEPHIL` 64 列 3 阶段块变换（从 `0x148` 开始，还原后 `0x150` 是标准 IL2CPP v31 魔数 `0xFAB11BAF`） | `re/gmeta_cipher_key.json`、`tools/il2cpp/decrypt_metadata.py` |
| UnityFS 资源包 & `libil2cpp.so` | UnityFS 用了定制头 `#$manjuuunity*!@` + `Key="z4l23bh5#35h&321"`；`libil2cpp.so` 的 `.rodata`/`.text`/`il2cpp` 三节按 8×64KB 一组对 16KB 窗口做置换 `(+4,+2,+3,-2,+2,-5,+1,-5)` 并 `XOR 0x1e` | `export_music_game.py`、`tools/il2cpp/il2dis.py` |

---

## 第一部分：从 `.ipa` 解出协议、Lua、配置表和 C# 元数据

这一步**完全不用碰 C++ 反汇编**，几分钟就能把最核心的协议、Lua 源码和配置表全拿出来。

### 1. 初始化资源目录

如果手里只有一个官方 `.ipa`：

```bash
./re/.venv/bin/python tools/bootstrap_from_ipa.py --ipa /path/to/AzurPromilia.ipa
```

这个脚本会从 `.ipa` 里只挑出 `Data/Raw/.res/` 和 `global-metadata.dat` 解压，顺手把首包 `XOR 0x40` 的清单还原成明文 `OOY\x00` 放到 `hotupdate/.res/`，并用软链挂好 `.r` 包（不占双倍空间）。默认会跳过体积很大的 `default_package/*.r` 音画包，需要拆模型/音频/音游资源时加上 `--include-media`。

如果之前已经手动解压过 `.ipa`，直接指到 `.app` 目录就行：

```bash
./re/.venv/bin/python tools/bootstrap_from_ipa.py \
    --app-dir unpacked_ios_1.0.2/Payload/AzurPromilia.app
```

如果你另外从 CDN 拉了增量热更包，直接把热更放进 `hotupdate/.res/<pkg>/{ManifestFiles,BundleFiles}`，后面的脚本会自动按版本号挑最新的清单。

### 2. 解析 YooAsset 清单，拆出 Lua / Proto / 行为树 / TaskGraph

```bash
./re/.venv/bin/python tools/unpack_hotupdate_all.py --phases 1
```

- 默认 `--phases 1` 就够日常协议和玩法分析用了，会吐出 `extracted/proto_descriptors/*.pb`、`extracted/lua_bytecode/**/*.luac`、`extracted/behavior_trees/**/*.json` 和 `extracted/_hotupdate/`。
- 想顺便看 Lua 汇编清单可以加 `--with-disasm`。
- 真要拆 UnityFS 索引（2）、Wwise 音频（3）或 CRIWARE 视频（4），再传 `--phases 1,2,3,4`。

### 3. 导出 2,264 张数值表、本地化表和 5 个 C# DLL 元数据

```bash
./re/.venv/bin/python tools/export_all_tables_and_dlls.py --platform ios --skip-gmeta
```

- 建议带上 `--skip-gmeta`，跳过脚本里自带的纯 Python 慢速元数据解密，留给后面用 `numpy` 版的 `decrypt_metadata.py` 秒解。
- 只想重跑表或只重跑 DLL，可以分别传 `--tables-only` 或 `--dlls-only`；指定版本传 `--version <版本号>`。
- 结果在 `extracted/config_tables/{json,csv}/`（已自动关联简中文本）和 `extracted/csharp_metadata/`。

### 4. 反编译 `.proto` 和 Lua 5.3 源码

```bash
# .pb -> .proto
./re/.venv/bin/python tools/pb_to_proto.py

# .luac -> .lua（多进程）
./re/.venv/bin/python tools/lua53_decompile.py
```

单看某一个 `.luac` 的字节码指令可以用：

```bash
./re/.venv/bin/python tools/lua53_disasm.py extracted/lua_bytecode/<某个文件>.luac
```

解完最值得先翻的三个地方：`extracted/protos/*.proto`（全部消息体和字段 tag）、`extracted/lua_src/` 里的 `MsgGenCode.lua`（1,011 条消息号路由），以及各个业务 Store / Manager（客户端真实的发包时机和字段读取逻辑）。

### 5. 按需导出 5 份底层玩法数据（可选）

如果后面要自己写战斗、AI 或大世界碰撞逻辑，把这几个专项脚本也跑一下，默认输出都在 `extracted/exported/`：

```bash
# 战斗元素全集（AzurConfig.bytes，含伤害/回能/削韧；加 --list-types 可看全部 120 种类型）
./re/.venv/bin/python tools/export_battle_elements.py --platform ios

# 技能时间轴、子弹和弹反/闪避帧窗
./re/.venv/bin/python tools/export_skill_timelines.py --platform ios

# 敌人与大世界 AI 行为树映射
./re/.venv/bin/python tools/export_enemy_ai.py

# sodata.bytes 3D 碰撞盒与场景高度网
./re/.venv/bin/python tools/export_world_collision.py --platform ios

# 音游判定常量与曲目索引（可加 --self-test-unitycn 测试 UnityCN 解密）
./re/.venv/bin/python tools/export_music_game.py --platform ios
```

---

## 第二部分：离线 ARM64 反汇编（`global-metadata.dat` + `libil2cpp.so`）

要核实 TCP/KCP 帧头、加解密算法、伤害/捕捉公式或者 C# 独享协议时，才需要跑这一部分。

> **关于 `libil2cpp.so`**：仓库里没有内置官方二进制。只跑上面的第一部分完全不需要 `.so`；要做离线反汇编，请从同版本的官方 Android `.apk`（或 split APK）里把 `lib/arm64-v8a/libil2cpp.so` 提出来放到 `re/il2cpp/`：
> ```bash
> mkdir -p re/il2cpp
> unzip -j /path/to/AzurPromilia.apk lib/arm64-v8a/libil2cpp.so -d re/il2cpp/
> ```
> iOS 和 Android 的 C# 业务逻辑、协议帧和数值公式是同源的，拿 Android 的 `libil2cpp.so` 看逻辑就够了。

### 1. 解密 `global-metadata.dat`

```bash
./re/.venv/bin/python tools/il2cpp/decrypt_metadata.py \
    --in unpacked_ios_1.0.2/Payload/AzurPromilia.app/Data/Managed/Metadata/global-metadata.dat \
    --out re/il2cpp/global-metadata.decrypted.dat
```

跑完会自动校验 `0x148` 处的 `CODEPHIL` 和 `0x150` 处的 `0xFAB11BAF`。

### 2. 重建方法映射和 16KB 窗口置换表

```bash
./re/.venv/bin/python tools/il2cpp/build_method_map.py
```

这一步会生成 `re/il2cpp/il2cpp_methods.json`（406,360 个方法 VA 索引）和 `re/il2cpp/il2cpp_window_partner.json`（16KB 置换表）。因为都是秒级可重算的文件，仓库里没有预放，第一次用 `il2dis.py` 前跑一次就行。

### 3. 用 `il2dis.py` 查符号和看汇编

`il2dis.py` 会自动把置换窗口和 `XOR 0x1e` 还原好，顺便在汇编旁边标出 `bl` 目标名、`.got` 符号和 `.rodata` 字符串：

```bash
# 按关键词搜类或方法
./re/.venv/bin/python tools/il2cpp/il2dis.py find Translator
./re/.venv/bin/python tools/il2cpp/il2dis.py find KcpSocket
./re/.venv/bin/python tools/il2cpp/il2dis.py find ClientProtocal
./re/.venv/bin/python tools/il2cpp/il2dis.py find LoginManager

# 反汇编网络帧和 KCP 关键函数
./re/.venv/bin/python tools/il2cpp/il2dis.py dis Azur.Gameplay.Core.Net.Translator.lowInput --max-insns 120
./re/.venv/bin/python tools/il2cpp/il2dis.py dis Azur.Gameplay.Core.Net.Translator.UnPackHeader --max-insns 120
./re/.venv/bin/python tools/il2cpp/il2dis.py dis Azur.Gameplay.Core.Net.Translator.Obfuscate --max-insns 120
./re/.venv/bin/python tools/il2cpp/il2dis.py dis Lens.Framework.Managers.KcpSocket.RawKcpOutput --max-insns 120

# 查调用方（XREF）
./re/.venv/bin/python tools/il2cpp/il2dis.py xref Azur.Gameplay.Core.Net.Translator.SetEncryptKey --limit 30

# 读指定 VA 的数据（hex / u32 / f32 / f64 / str）
./re/.venv/bin/python tools/il2cpp/il2dis.py read 0x1b9c7ec8 --len 32 --fmt hex
```

如果自己写脚本去读 `libil2cpp.so`，注意 `.rela.dyn` 有 290 万项且按 `r_offset` 升序，一定要二分查找。

---

## 第三部分：自动扫出 HTTP 接口和协议约束（可选）

前两部分跑出 `.proto`、`.lua` 和 `global-metadata.decrypted.dat` 之后，可以用这 3 个脚本自动整理一份清单放到 `extracted/audit/`，写后端前省得人工翻代码：

```bash
# 扫客户端里的 HTTP 接口（如果后面自己写了后端路由，可加 --gw <路由文件> 做对照）
./re/.venv/bin/python tools/audit_http_endpoints.py \
    --lua-dir extracted/lua_src/src \
    --meta re/il2cpp/global-metadata.decrypted.dat \
    --out extracted/audit/http_endpoints_audit.json

# 扫 Lua 层对每条 S->C 回包的必选字段和数组访问
./re/.venv/bin/python tools/lua_protocol_contract.py \
    --lua-dir extracted/lua_src/src \
    --proto-dir extracted/protos \
    --out extracted/audit/lua_rsp_contract.json

# 扫 C# 层 proto2 required 字段和核心实体主键
./re/.venv/bin/python tools/csharp_protocol_contract.py \
    --proto-dir extracted/protos \
    --lua-contract extracted/audit/lua_rsp_contract.json \
    --out extracted/audit/csharp_rsp_contract.json
```

---

## 附录：自己起一个最小登录原型需要的线缆协议速查

如果打算直接动手写最小后端把真机拉进大世界，核心抓手就下面这三块（更完整的避坑见 [README.md](README.md)）：

### 1. HTTP 引导签名
登录前拦版本检查、热更、公告、SDK 登录和区服列表接口。请求体签名算法是：
`sha256(body + "abc123456").upper()`

### 2. 25 字节大端帧头（`Translator`）+ UDP KCP

| 偏移 | 长度 | 类型 (BE) | 字段 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `0x00..0x03` | `4 B` | `int32` | `TotalPacketLength` | `25 + len(Payload)` |
| `0x04` | `1 B` | `uint8` | `Flags` | `0x01` LZ4 压缩；`0x02` 单包 RC4；`0x04` GCM |
| `0x05..0x06` | `2 B` | `uint16` | `MsgId` | 消息号（`1001`、`5001` 等） |
| `0x07..0x08` | `2 B` | `uint16` | `Crc16` / `ErrorCode` | C→S 线上恒 `0x0000`；S→C 为错误码（`0` 成功）；**从偏移 7 起加密** |
| `0x09..0x0C` | `4 B` | `int32` | `SeqNo` | 递增请求序号（服务端主推包填 `0`） |
| `0x0D..0x10` | `4 B` | `int32` | `PushSeq` / `NtfSeq` | 服务端主推包递增序号 |
| `0x11..0x18` | `8 B` | `int64` | `Signature` / `PlayerId` | 会话签名或玩家 ID |
| `0x19..N-1` | 变长 | `bytes` | `ProtobufPayload` | 超过 1024B 时 LZ4 压缩并置 `Flags \|= 1` |

- **弱掩码（`(Flags & 0x06) == 0`，`1001` / `5001` 与发密钥前固定走这套）**：
  127 字节密钥 `m_weakPwd64`：
  ```text
  RTEWgdst%^&23fb87*#W3rdfd67W$#&^*&*@#!$DFedfty$^%TW##E#@%$dsTH^*&*&fasdfa<><?>>LfdfdfF$T$ggadsf4^&k%@#$*)#!FGFDGs$#%%&%DGFeawef
  ```
  令 $L = \text{TotalPacketLength}$，对 $i \in [7, L - 1]$：
  $$\text{buf}[i] \gets \text{buf}[i] \oplus \text{m\_weakPwd64}\big[(\lfloor L / 3 \rfloor + (i - 7)) \bmod 127\big]$$
- **单包 RC4（`(Flags & 0x02) != 0`）**：下发密钥后按标准 RC4 KSA 生成初始 256B S-Box，每个包独立拷一份对偏移 `7..L-1` 做 PRGA 异或。
- **UDP KCP**：上行是 `[8B 大端 m_Sign] + [24B 小端 ikcp 头] + [25B 帧 + Protobuf]`；下行**没有 8B 前缀**，直接从 `24B ikcp 头` 开始。客户端初始用 `conv = 1, m_Sign = 0` 发 `1001`，拿到 `1001` 响应后把 `conv` 换成 `pid`、`m_Sign` 换成 `sign` 再发 `5001`。

### 3. 最小进图握手顺序

```text
1. C -> S : 1001 CSProtoLogin          (KCP conv=1, m_Sign=0, 弱掩码)
2. S -> C : 1001 SCLogin               (下发 pid、sign)
            ── 客户端将 KCP conv 切到 pid、m_Sign 切到 sign ──
3. C -> S : 5001 CSProtoEnterGame      (KCP conv=pid, 弱掩码)
4. S -> C : 5011 / 5013(RC4密钥) / 5008(PlayerData) / 9104 / 10006 / 9142 / 5001 SCEnterGame
5. C -> S : 9100 CSProtoEnterWorldMap
6. S -> C : 9103 WorldMapNotify + 9104 + 9100 ProtoNullRsp -> 进大世界
```

---

## 常见问题

- **报错 `No raw_base_package manifest found in hotupdate/.res/...`**：还没跑 `bootstrap_from_ipa.py`，先执行第一步把首包清单挂载过去。
- **提示缺 `capstone` / `numpy` / `lz4`**：确认是用 `./re/.venv/bin/python` 跑的，并且已经装完 `re/requirements.txt`。
- **`unpack_hotupdate_all.py` 找不到 `default_package` 里的大文件**：`bootstrap_from_ipa.py` 默认跳过了音画包，补跑一次带 `--include-media` 的命令即可。
- **输出文件都在哪**：所有脚本默认都输出到 `extracted/` 下（`config_tables/`、`protos/`、`lua_src/`、`exported/`、`audit/`），也可以用 `--out` 或 `--out-dir` 改路径。
