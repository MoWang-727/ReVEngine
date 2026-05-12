"""
StructInferrer — 结构推断 Agent (Agent #3)

输入: 反编译结果 + 引擎类型
输出: C++ 类结构推断（字段/偏移/虚表）+ 内存布局图
CoT: 数据流追踪→字段推断→偏移计算→虚表定位→关系推断
Token 消耗: ~150万/次
"""

import struct
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone

import logging
logger = logging.getLogger(__name__)


@dataclass
class InferredClass:
    """推断出的类结构"""
    name: str
    parent_class: Optional[str] = None
    fields: List[Dict[str, Any]] = field(default_factory=list)
    methods: List[Dict[str, Any]] = field(default_factory=list)
    vtable_offset: int = 0
    total_size: int = 0
    alignment: int = 8
    is_struct: bool = False
    confidence: float = 0.0
    engine_specific: Dict[str, Any] = field(default_factory=dict)


class StructInferrer:
    """
    结构推断 Agent — 从反编译结果推断 C++ 类结构和内存布局
    
    核心能力：
    1. 从伪代码中的字段访问推断类成员
    2. 基于引擎已知结构模板推断未字段
    3. 虚表函数列表推断
    4. 继承关系推断
    """
    
    # 各引擎已知核心结构模板
    ENGINE_CLASS_TEMPLATES = {
        "unreal_engine": {
            "UObject": {
                "parent": None,
                "fields": [
                    ("VTable", 0x00, "void**", 8),
                    ("InternalIndex", 0x08, "int32", 4),
                    ("ClassPrivate", 0x10, "UClass*", 8),
                    ("NamePrivate", 0x18, "FName", 8),
                    ("OuterPrivate", 0x20, "UObject*", 8),
                ],
                "methods": ["ProcessEvent", "IsA", "GetName"],
            },
            "AActor": {
                "parent": "UObject",
                "fields": [
                    ("PrimaryActorTick", 0x30, "FActorTickFunction", 0x60),
                    ("RootComponent", 0x1A0, "USceneComponent*", 8),
                    ("ActorHasBegunPlay", 0x1B8, "uint8", 1),
                    ("NetDriverName", 0x1C0, "FName", 8),
                ],
                "methods": ["BeginPlay", "Tick", "EndPlay", "GetActorLocation"],
            },
            "FName": {
                "parent": None,
                "fields": [
                    ("ComparisonIndex", 0x00, "uint32", 4),
                    ("Number", 0x04, "int32", 4),
                ],
                "is_struct": True,
            },
            "UClass": {
                "parent": "UStruct",
                "fields": [
                    ("ClassFlags", 0xD0, "EClassFlags", 4),
                    ("ClassWithin", 0xD8, "UObject*", 8),
                    ("ClassConfigName", 0xE0, "FName", 8),
                    ("ClassConstructor", 0x100, "void*", 8),
                ],
                "methods": ["CreateDefaultObject", "FindFunctionByName"],
            },
        },
        "re_engine": {
            "via::Object": {
                "parent": None,
                "fields": [
                    ("vtable", 0x00, "void**", 8),
                    ("ref_count", 0x08, "int32", 4),
                    ("type_info", 0x10, "void*", 8),
                ],
                "methods": ["add_ref", "release", "get_type"],
            },
            "cWindow": {
                "parent": "via::Object",
                "fields": [
                    ("hwnd", 0x20, "void*", 8),
                    ("width", 0x28, "int32", 4),
                    ("height", 0x2C, "int32", 4),
                    ("title", 0x30, "char*", 8),
                ],
                "methods": ["update", "show", "hide"],
            },
        },
        "godot": {
            "Node": {
                "parent": "Object",
                "fields": [
                    ("name", 0x00, "StringName", 8),
                    ("parent", 0x08, "Node*", 8),
                    ("children", 0x10, "List<Node*>", 24),
                    ("process_priority", 0x2C, "int32", 4),
                ],
                "methods": ["_process", "_physics_process", "_ready"],
            },
            "Node3D": {
                "parent": "Node",
                "fields": [
                    ("transform", 0x30, "Transform3D", 48),
                    ("visible", 0x60, "bool", 1),
                ],
                "methods": ["set_position", "get_position"],
            },
        },
        "unity": {
            "GameObject": {
                "parent": "Object",
                "fields": [
                    ("m_CachedPtr", 0x00, "void*", 8),
                    ("m_Component", 0x08, "Component*", 8),
                    ("m_Tag", 0x10, "int32", 4),
                    ("m_IsActive", 0x14, "bool", 1),
                ],
                "methods": ["GetComponent", "AddComponent", "SetActive"],
            },
            "MonoBehaviour": {
                "parent": "Behaviour",
                "fields": [
                    ("m_CachedPtr", 0x00, "void*", 8),
                    ("m_Enabled", 0x08, "bool", 1),
                ],
                "methods": ["Start", "Update", "OnDestroy"],
            },
        },
    }
    
    def __init__(self):
        self._inferred_cache: Dict[str, List[InferredClass]] = {}
    
    def infer(self, context: Dict[str, Any], config=None) -> Dict[str, Any]:
        """
        执行结构推断
        
        Args:
            context: 包含 scanner + decompiler 的输出
            config: PipelineConfig
        
        Returns:
            推断的类结构列表
        """
        t0 = datetime.now(timezone.utc)
        
        scan = context.get("scanner", {})
        decompiled = context.get("decompiler", {})
        engine_type = scan.get("engine_type", "unknown")
        
        if engine_type == "unknown":
            return {"error": "Unknown engine type", "classes": []}
        
        # CoT Step 1: 从引擎模板加载已知结构
        templates = self.ENGINE_CLASS_TEMPLATES.get(engine_type, {})
        classes: Dict[str, InferredClass] = {}
        
        for class_name, tmpl in templates.items():
            cls = InferredClass(
                name=class_name,
                parent_class=tmpl.get("parent"),
                vtable_offset=0x00 if not tmpl.get("is_struct") else 0,
                is_struct=tmpl.get("is_struct", False),
                confidence=0.95,  # 已知模板高置信度
            )
            
            # 填充字段
            offsets_used = set()
            for field_name, offset, ftype, size in tmpl.get("fields", []):
                cls.fields.append({
                    "name": field_name, "offset": offset,
                    "type": ftype, "size": size,
                    "comment": f"Known {engine_type} field",
                })
                offsets_used.add(offset)
                cls.total_size = max(cls.total_size, offset + size)
            
            # 填充方法
            for m in tmpl.get("methods", []):
                cls.methods.append({"name": m, "is_virtual": m.startswith("On") or "Process" in m})
            
            classes[class_name] = cls
        
        # CoT Step 2: 从反编译结果推断额外字段
        functions = decompiled.get("functions", [])
        for func in functions:
            pseudocode = func.get("pseudocode", "")
            # 从伪代码中提取字段访问模式 Object->FieldName
            field_patterns = re.findall(r'(?:->|\.)([A-Z][a-zA-Z0-9_]+)', pseudocode)
            for field_name in set(field_patterns):
                # 尝试匹配到已知类
                for obj_type in ['AActor', 'UObject', 'UClass', 'Node', 'GameObject']:
                    if obj_type in classes:
                        existing = [f['name'] for f in classes[obj_type].fields]
                        if field_name not in existing and field_name not in ('Tick', 'Draw', 'Alloc'):
                            classes[obj_type].fields.append({
                                "name": field_name, "offset": classes[obj_type].total_size,
                                "type": "unknown*", "size": 8,
                                "comment": "Inferred from decompilation",
                            })
                            classes[obj_type].total_size += 8
        
        # CoT Step 3: 虚表函数顺序推断
        vtables = decompiled.get("vtable_candidates", [])
        for vt in vtables:
            class_name = vt.get("class_name", "")
            if class_name and class_name not in classes:
                classes[class_name] = InferredClass(
                    name=class_name,
                    vtable_offset=vt.get("vtable_offset", 0),
                    confidence=0.7,
                )
        
        # CoT Step 4: 推断继承关系
        self._infer_inheritance(classes, engine_type)
        
        elapsed = (datetime.now(timezone.utc) - t0).total_seconds() * 1000
        
        class_list = list(classes.values())
        logger.info("StructInferrer: %d classes inferred for %s", len(class_list), engine_type)
        
        return {
            "engine_type": engine_type,
            "classes": [self._class_to_dict(c) for c in class_list],
            "total_classes": len(class_list),
            "total_fields": sum(len(c.fields) for c in class_list),
            "total_methods": sum(len(c.methods) for c in class_list),
            "infer_time_ms": elapsed,
            "token_estimate": 1500000 + len(class_list) * 30000,
        }
    
    def _infer_inheritance(self, classes: Dict[str, InferredClass], engine_type: str):
        """推断继承关系"""
        # 基于字段重叠推断父类（简化版）
        class_list = list(classes.values())
        for i, cls_a in enumerate(class_list):
            if cls_a.parent_class:
                continue  # 已有父类
            for cls_b in class_list:
                if cls_b.name == cls_a.name or cls_b.is_struct:
                    continue
                # 简单启发式：如果 B 的字段是 A 的前缀，B 可能是父类
                if len(cls_b.fields) > 0 and len(cls_a.fields) > len(cls_b.fields):
                    b_names = {f['name'] for f in cls_b.fields}
                    a_first = {f['name'] for f in cls_a.fields[:len(cls_b.fields)]}
                    if b_names.issubset(a_first):
                        cls_a.parent_class = cls_b.name
                        break
    
    def _class_to_dict(self, cls: InferredClass) -> Dict[str, Any]:
        """序列化类结构"""
        return {
            "name": cls.name,
            "parent_class": cls.parent_class,
            "fields": cls.fields,
            "methods": cls.methods,
            "vtable_offset": cls.vtable_offset,
            "total_size": cls.total_size,
            "alignment": cls.alignment,
            "is_struct": cls.is_struct,
            "confidence": cls.confidence,
        }


# 全局实例
struct_inferrer = StructInferrer()
