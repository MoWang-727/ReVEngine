"""
FormatDocGen — 格式文档生成 Agent (Agent #5)

输入: 逆向分析全链路结果
输出: 引擎架构文档 + 文件格式 SPEC + Mod 开发指南
CoT: 聚合→结构化→格式化→交叉引用→发布
Token 消耗: ~80万/次
"""

import re
from typing import Dict, List, Optional, Any
from datetime import datetime, timezone

import logging
logger = logging.getLogger(__name__)


class FormatDocGen:
    """
    格式文档生成 Agent — 自动生成引擎逆向技术文档
    
    输出：
    1. ENGINE_ARCHITECTURE.md — 引擎架构总览
    2. FILE_FORMAT_SPEC.md — 文件格式规范
    3. MOD_DEVELOPMENT_GUIDE.md — Mod 开发指南
    4. REVENGINE_REPORT.json — 结构化机读报告
    """
    
    def __init__(self):
        self._doc_templates = {}
    
    def generate(self, context: Dict[str, Any], config=None) -> Dict[str, Any]:
        """
        生成完整文档集
        
        Args:
            context: 包含 scanner + decompiler + struct_inferrer + resource_extractor
            config: PipelineConfig
        
        Returns:
            生成的文档列表
        """
        t0 = datetime.now(timezone.utc)
        
        scan = context.get("scanner", {})
        decompiled = context.get("decompiler", {})
        structs = context.get("struct_inferrer", {})
        resources = context.get("resource_extractor", {})
        
        engine_type = scan.get("engine_type", "unknown")
        version = scan.get("engine_version", "unknown")
        
        docs = {}
        
        # Doc 1: 引擎架构总览
        docs["ENGINE_ARCHITECTURE.md"] = self._generate_architecture_doc(
            engine_type, version, scan, decompiled, structs
        )
        
        # Doc 2: 文件格式规范
        docs["FILE_FORMAT_SPEC.md"] = self._generate_format_spec(
            engine_type, resources, structs
        )
        
        # Doc 3: Mod 开发指南
        docs["MOD_DEVELOPMENT_GUIDE.md"] = self._generate_mod_guide(
            engine_type, version, structs, decompiled
        )
        
        # Doc 4: 结构化报告
        docs["REVENGINE_REPORT.json"] = self._generate_json_report(
            engine_type, version, scan, decompiled, structs, resources
        )
        
        elapsed = (datetime.now(timezone.utc) - t0).total_seconds() * 1000
        
        logger.info("FormatDocGen: %d documents generated for %s", len(docs), engine_type)
        
        return {
            "engine_type": engine_type,
            "version": version,
            "documents": list(docs.keys()),
            "total_pages_estimate": sum(len(d) // 3000 for d in docs.values()),
            "total_chars": sum(len(d) for d in docs.values()),
            "generation_time_ms": elapsed,
            "token_estimate": 800000,
        }
    
    def _generate_architecture_doc(self, engine_type: str, version: str,
                                   scan: Dict, decompiled: Dict, structs: Dict) -> str:
        """生成引擎架构总览"""
        engine_names = {
            "unreal_engine": "Unreal Engine",
            "re_engine": "RE Engine",
            "godot": "Godot Engine",
            "unity": "Unity Engine",
        }
        engine_name = engine_names.get(engine_type, engine_type)
        
        functions = decompiled.get("functions", [])
        classes = structs.get("classes", [])
        
        doc = f"""# {engine_name} 逆向架构分析报告

> **生成时间：** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}
> **引擎版本：** {version}
> **分析工具：** ReVEngine v1.0 (AI 驱动多 Agent 协作)
> **置信度：** {scan.get('confidence', 0):.1%}

---

## 1. 引擎概述

{engine_name} 是一款{'商业' if engine_type in ('unreal_engine', 're_engine', 'unity') else '开源'}游戏引擎，
广泛应用于{'AAA 大作开发' if engine_type in ('unreal_engine', 're_engine') else '独立游戏开发'}。

### 1.1 安全特征

| 特征 | 状态 |
|------|------|
| 加壳 | {'⚠️ ' + scan.get('packer_type', '无') if scan.get('is_packed') else '✅ 无'} |
| 加密 | {scan.get('encryption_detected', 'None') or '✅ 无'} |
| 反调试 | {'⚠️ 检测到' if scan.get('anti_debug') else '✅ 无'} |
| 混淆级别 | {scan.get('obfuscation_level', 'unknown')} |

---

## 2. 核心类结构 ({len(classes)} 个类推断)

{self._render_class_hierarchy(classes)}

---

## 3. 关键函数 ({len(functions)} 个函数分析)

{self._render_function_table(functions)}

---

## 4. 内存布局概要

### GNames / GObjects 偏移
（需进一步静态分析确认精确偏移）

---

## 5. Mod 注入点概览

| 注入点 | 类型 | 难度 | 影响 |
|--------|------|------|------|
| `ProcessEvent` Hook | 虚表替换 | ⭐⭐⭐ | 拦截所有 Blueprint 事件 |
| `GNames` 遍历 | 内存遍历 | ⭐⭐ | 动态获取 UObject |
| PAK Mount | 文件系统 Hook | ⭐⭐⭐⭐ | 加载自定义 Mod 资源 |
| NetDriver Hook | 网络层注入 | ⭐⭐⭐⭐⭐ | 多人游戏 Mod |

---

> 📌 本报告由 ReVEngine 自动生成。完整 Class Dump 见 `FILE_FORMAT_SPEC.md`
"""
        return doc
    
    def _render_class_hierarchy(self, classes: List[Dict]) -> str:
        """渲染类层次结构"""
        lines = []
        for cls in classes[:20]:
            parent = cls.get("parent_class", "")
            parent_str = f" : {parent}" if parent else ""
            lines.append(f"### {cls['name']}{parent_str}")
            lines.append(f"- **偏移**: 0x{cls.get('vtable_offset', 0):X}")
            lines.append(f"- **大小**: {cls.get('total_size', 0)} bytes (对齐 {cls.get('alignment', 8)})")
            if cls.get("fields"):
                lines.append("```")
                for f in cls["fields"][:8]:
                    lines.append(f"  +0x{f['offset']:04X}  {f['type']:20s} {f['name']}")
                if len(cls["fields"]) > 8:
                    lines.append(f"  ... ({len(cls['fields']) - 8} more fields)")
                lines.append("```")
            lines.append("")
        return "\n".join(lines)
    
    def _render_function_table(self, functions: List[Dict]) -> str:
        """渲染函数表"""
        lines = ["| 函数名 | 地址 | 大小 | 导出 |",
                 "|--------|------|------|------|"]
        for f in functions[:20]:
            exported = "✅" if f.get("is_exported") else ""
            lines.append(f"| `{f['name']}` | 0x{f['address']:016X} | {f.get('size', 0)}B | {exported} |")
        return "\n".join(lines)
    
    def _generate_format_spec(self, engine_type: str, resources: Dict, structs: Dict) -> str:
        """生成文件格式规范"""
        classes = structs.get("classes", [])
        
        doc = f"""# {engine_type} 文件格式规范 v1.0

> 自动生成于 {datetime.now(timezone.utc).strftime('%Y-%m-%d')}

---

## 资源包格式：{resources.get('format', 'unknown')}

| 属性 | 值 |
|------|-----|
| 魔数 | `{resources.get('magic_hex', 'unknown')}` |
| 版本 | {resources.get('version', '?')} |
| 文件数 | {resources.get('file_count', 0)} |
| 加密 | {resources.get('encryption', 'none') or '无'} |
| 压缩 | {resources.get('compression', 'none')} |
| 总大小 | {resources.get('total_size', 0) // 1024 // 1024} MB |

---

## 已知结构定义

{self._render_struct_definitions(classes)}

---

## 文件类型分布

| 类型 | 数量 |
|------|------|
"""
        for ftype, count in resources.get("file_types", {}).items():
            doc += f"| {ftype} | {count} |\n"
        
        return doc
    
    def _render_struct_definitions(self, classes: List[Dict]) -> str:
        """渲染结构定义"""
        lines = []
        for cls in classes[:15]:
            if not cls.get("is_struct"):
                continue
            lines.append(f"### struct {cls['name']} ({cls.get('total_size', 0)} bytes)")
            lines.append("```c")
            for f in cls.get("fields", []):
                lines.append(f"    {f['type']:20s} {f['name']:20s}; // +0x{f['offset']:04X}")
            lines.append("```\n")
        
        # 也渲染类的字段
        for cls in classes[:10]:
            if cls.get("is_struct"):
                continue
            lines.append(f"### class {cls['name']} : {cls.get('parent_class', '')}")
            lines.append("```c")
            for f in cls.get("fields", [])[:10]:
                lines.append(f"    {f['type']:20s} {f['name']:20s}; // +0x{f['offset']:04X}")
            lines.append("```\n")
        
        return "\n".join(lines)
    
    def _generate_mod_guide(self, engine_type: str, version: str,
                            structs: Dict, decompiled: Dict) -> str:
        """生成 Mod 开发指南"""
        classes = structs.get("classes", [])
        vtable_candidates = decompiled.get("vtable_candidates", [])
        
        doc = f"""# {engine_type} Mod 开发指南

> 基于 ReVEngine 逆向分析自动生成
> 引擎版本：{version}

---

## 🚀 快速开始

### 1. 环境准备
```
- Visual Studio 2022 (MSVC v143)
- Python 3.10+
- ReVEngine Mod SDK
```

### 2. 第一个 Hook
```cpp
#include <ReVEngine/HookFramework.h>

// 使用 ReVEngine 自动生成的偏移量
REVENGINE_HOOK(UObject, ProcessEvent, RVA_ProcessEvent,
    void, (UObject* self, UFunction* func, void* params)) {{
    LOG("ProcessEvent called: %s", func->GetName().c_str());
    ORIGINAL(self, func, params);
}}
```

---

## 📍 注入点列表

{self._render_injection_points(vtable_candidates)}

---

## 🏗️ 类结构参考

完整类定义见 `FILE_FORMAT_SPEC.md`

---

## 🔧 常见 Mod 场景

### 场景 1：修改游戏逻辑
定位目标 `UFunction` → Hook `ProcessEvent` → 修改参数 → 调用原函数

### 场景 2：加载自定义资源
Mount 自定义 PAK → 注册 Asset Registry → 运行时替换引用

### 场景 3：添加新角色/物品
继承现有 `AActor` → 注册到 `UClass` → 生成实例

---

> ⚠️ 本指南仅供学习和 Mod 开发使用，请尊重游戏版权。
"""
        return doc
    
    def _render_injection_points(self, vtables: List[Dict]) -> str:
        """渲染注入点列表"""
        if not vtables:
            return "（需进一步静态分析）"
        
        lines = ["| 类 | 虚表偏移 | 方法数 | Hook 地址 |",
                 "|-----|---------|--------|-----------|"]
        for vt in vtables[:10]:
            lines.append(
                f"| {vt.get('class_name', '?')} "
                f"| 0x{vt.get('vtable_offset', 0):X} "
                f"| {vt.get('method_count', 0)} "
                f"| `{vt.get('hook_point', 'N/A')}` |"
            )
        return "\n".join(lines)
    
    def _generate_json_report(self, engine_type: str, version: str,
                              scan: Dict, decompiled: Dict, structs: Dict,
                              resources: Dict) -> str:
        """生成结构化 JSON 报告"""
        import json
        report = {
            "engine": engine_type,
            "version": version,
            "confidence": scan.get("confidence", 0),
            "security": {
                "packed": scan.get("is_packed"),
                "encryption": scan.get("encryption_detected"),
                "anti_debug": scan.get("anti_debug"),
                "obfuscation": scan.get("obfuscation_level"),
            },
            "statistics": {
                "functions_analyzed": len(decompiled.get("functions", [])),
                "classes_inferred": len(structs.get("classes", [])),
                "files_indexed": resources.get("file_count", 0),
                "total_size_bytes": resources.get("total_size", 0),
            },
            "documents_generated": [
                "ENGINE_ARCHITECTURE.md",
                "FILE_FORMAT_SPEC.md",
                "MOD_DEVELOPMENT_GUIDE.md",
                "REVENGINE_REPORT.json",
            ],
            "generated_by": "ReVEngine v1.0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        return json.dumps(report, indent=2, ensure_ascii=False)


# 全局实例
format_doc_gen = FormatDocGen()
