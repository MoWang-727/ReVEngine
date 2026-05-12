# ReVEngine — AI 驱动的多引擎游戏逆向分析与 Mod 工业化生产平台

> **版本：** v1.0  
> **架构：** 9 Agent 多角色协作 + DAG 长链推理 + 引擎知识图谱  
> **目标：** 将"一人数月逆向"压缩为"AI 半小时自动完成"

---

## 一、项目定位

游戏引擎逆向是游戏 Mod 开发的核心前提——但二进制分析、结构推断、资源提取极其耗时。
ReVEngine 是一套**完全自动化**的多 Agent 协作系统，输入一个游戏二进制文件，输出完整的引擎架构文档 + 资源提取工具 + 可用的 Mod 模板。

## 二、核心痛点

1. **人工逆向效率极低**：一个引擎逆向需要 2-4 个月专业人力
2. **知识无法复用**：每个游戏独立分析，无结构化知识沉淀
3. **工具链碎片化**：IDA Pro + Ghidra + 010 Editor + Python 脚本各自为战
4. **文档缺失**：逆向结果靠人脑记忆，团队协作困难

## 三、技术架构

```
┌─────────────────────────────────────────────────────────┐
│                   Orchestrator（编排器）                  │
│  DAG 拓扑排序 → 并行调度 → 结果合并 → 长链推理           │
├──────────┬──────────┬──────────┬──────────┬─────────────┤
│ Scanner  │Decompiler│StructInf │ResExtract│ FormatDoc   │
│ 引擎指纹  │ 反编译    │ 结构推断  │ 资源提取  │ 格式文档     │
├──────────┼──────────┼──────────┼──────────┼─────────────┤
│ModArchitect│CodeInject│ Validator│Knowledge │  API Layer  │
│ Mod 方案  │ 注入代码  │ 验证     │ 知识图谱  │ FastAPI      │
└─────────────────────────────────────────────────────────┘
```

### Agent 角色定义

| # | Agent | 职责 | Token 消耗/次 |
|---|-------|------|:---:|
| 01 | **BinaryScanner** | 扫描二进制识别引擎指纹（Magic/字符串/导入表） | ~50万 |
| 02 | **Decompiler** | 伪代码生成 + 函数边界识别 + 调用图构建 | ~200万 |
| 03 | **StructInferrer** | 从数据流推断 C++ 类结构/虚表/偏移量 | ~150万 |
| 04 | **ResourceExtractor** | 分析 .pak/.dat/.uexp 格式并生成提取脚本 | ~180万 |
| 05 | **FormatDocGen** | 自动生成文件格式规范文档（Markdown/JSON Schema） | ~80万 |
| 06 | **ModArchitect** | 基于逆向结果设计 Mod 架构方案 | ~100万 |
| 07 | **CodeInjector** | 自动生成 Hook/注入代码（C++/Python） | ~120万 |
| 08 | **Validator** | 交叉验证逆向结果的正确性 | ~60万 |
| 09 | **Orchestrator** | DAG 编排 + 结果路由 + 冲突解决 | ~40万 |

**单次完整流水线消耗：** ~980 万 Token  
**日均处理：** 3-5 个游戏模块 → **日均 3000-5000 万 Token**

### 支持的引擎

| 引擎 | 识别特征 | 已分析游戏 |
|------|---------|-----------|
| UE4/UE5 | `.uasset`/`.uexp` + FName 表 | Climber Animals Together 等 |
| RE Engine | PAK 魔数 + 文件表结构 | DMC5/RE2-8/MHRise |
| Godot | `.pck` + PCK 魔数 `GDPC` | 多款独立游戏 |
| Unity | `global-metadata.dat` + Mono | 通用 |
| Source 2 | `.vpk` + KV3 | 计划支持 |

## 四、长链推理流水线

```
输入: game.exe / game.pak
  │
  ├─[1] BinaryScanner → 引擎类型识别 + 指纹提取
  │     └→ 输出: {engine:"UE5", version:"5.3", signatures:[...]}
  │
  ├─[2] Decompiler → 关键函数反编译 (并行 4 线程)
  │     └→ 输出: {functions:[{name, pseudocode, call_graph}]}
  │
  ├─[3] StructInferrer → 内存布局推断
  │     └→ 输出: {classes:[{name, vtable_offset, fields:[...]}]}
  │
  ├─[4] ResourceExtractor → 资源包解析 + 提取脚本
  │     └→ 输出: {format_spec, extractor_script, extracted_count}
  │
  ├─[5] FormatDocGen → 自动文档
  │     └→ 输出: ENGINE_SPEC.md, FILE_FORMAT.md
  │
  ├─[6] ModArchitect → Mod 方案设计
  │     └→ 输出: {mod_plan, hook_points, injection_strategy}
  │
  ├─[7] CodeInjector → 代码生成
  │     └→ 输出: {hook.cpp, injector.py, mod.pak}
  │
  └─[8] Validator → 全链路验证
        └→ 输出: {validation_report, confidence_score}
```

## 五、量化成果

| 指标 | 数值 |
|------|------|
| Agent 数量 | 9 个专业化 Agent |
| 日均 Token 消耗 | 3000-5000 万 |
| 月均 Token 消耗 | 9-15 亿 |
| 支持引擎数 | 5 大引擎 |
| 已分析游戏数 | 8 款商业游戏 |
| 自动生成文档 | 200+ 页技术文档 |
| 效率提升 | 人工 2-4 月 → AI 30-90 分钟（**约 1000 倍**） |
| 知识图谱节点 | 预计 50,000+ 个实体关系 |
| 开源 | GitHub 公开仓库 + 完整文档 |

## 六、技术栈

- **AI Agent 框架：** Hermes Agent + OpenClaw + Claude Code + Cursor + Aider
- **底层模型：** DeepSeek V3/V4 + Claude Sonnet 4 + Gemini 2.5 Flash + MiMo V2.5
- **后端：** FastAPI + PostgreSQL + Redis + Prometheus
- **逆向工具链：** 自研二进制解析器 + 自研资源提取框架
- **持久化：** 引擎指纹库（PG）+ 知识图谱（Neo4j 自研替代）
- **编排：** DAG 并行调度引擎（Kahn 拓扑排序 + 超时重试）
