"""
知识图谱 — 引擎结构关系持久化 + 缓存加速

存储引擎类型、类结构、文件格式、Mod 注入点的结构化知识。
基于 JSON 后端（轻量化 Neo4j 替代），支持 LRU 缓存和版本化。
"""

import json
import os
import hashlib
import time
from typing import Dict, List, Optional, Any, Tuple, Set
from dataclasses import dataclass, field
from collections import OrderedDict
from datetime import datetime, timezone

import logging
logger = logging.getLogger(__name__)


@dataclass
class GraphNode:
    """知识图谱节点"""
    id: str
    type: str  # engine/class/struct/function/field/format/hook_point
    name: str
    properties: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    version: int = 1


@dataclass
class GraphEdge:
    """知识图谱边"""
    source_id: str
    target_id: str
    relation: str  # HAS_CLASS / HAS_FIELD / INHERITS / REFERENCES / HOOKS
    properties: Dict[str, Any] = field(default_factory=dict)


class KnowledgeGraph:
    """
    引擎知识图谱 — 持久化引擎逆向分析结果
    
    核心功能：
    1. 引擎指纹缓存（加速重复分析）
    2. 类结构关系图（继承/组合/偏移量）
    3. 文件格式 Schema（.pak/.uasset/.pck 等）
    4. Mod 注入点索引（Hook 位置/虚表偏移）
    """
    
    def __init__(self, storage_path: str = "/data/revengine/data/knowledge_graph.json"):
        self.storage_path = storage_path
        self._nodes: Dict[str, GraphNode] = {}
        self._edges: List[GraphEdge] = []
        self._lru_cache: OrderedDict[str, Any] = OrderedDict()
        self._max_cache_size = 1000
        
        if os.path.exists(storage_path):
            self._load()
    
    # ─── CRUD 操作 ────────────────────────────────────────
    
    def add_node(self, node: GraphNode) -> GraphNode:
        """添加节点"""
        self._nodes[node.id] = node
        self._auto_save()
        return node
    
    def get_node(self, node_id: str) -> Optional[GraphNode]:
        """获取节点"""
        return self._nodes.get(node_id)
    
    def add_edge(self, edge: GraphEdge):
        """添加边"""
        self._edges.append(edge)
        self._auto_save()
    
    def query_related(self, node_id: str, relation: Optional[str] = None) -> List[GraphNode]:
        """查询关联节点"""
        results = []
        for edge in self._edges:
            if edge.source_id == node_id:
                if relation is None or edge.relation == relation:
                    target = self._nodes.get(edge.target_id)
                    if target:
                        results.append(target)
            elif edge.target_id == node_id:
                if relation is None or edge.relation == relation:
                    source = self._nodes.get(edge.source_id)
                    if source:
                        results.append(source)
        return results
    
    # ─── 引擎模块专用查询 ────────────────────────────────
    
    def get_engine_format(self, engine_type: str) -> Optional[Dict[str, Any]]:
        """获取引擎文件格式 Schema（带 LRU 缓存）"""
        cache_key = f"format:{engine_type}"
        if cache_key in self._lru_cache:
            return self._lru_cache[cache_key]
        
        node_id = f"format_spec:{engine_type}"
        node = self._nodes.get(node_id)
        if node:
            self._lru_add(cache_key, node.properties)
            return node.properties
        return None
    
    def get_hook_points(self, engine_type: str, version: Optional[str] = None) -> List[Dict[str, Any]]:
        """获取 Mod 注入点列表"""
        cache_key = f"hooks:{engine_type}:{version or 'all'}"
        if cache_key in self._lru_cache:
            return self._lru_cache[cache_key]
        
        hook_points = []
        for node in self._nodes.values():
            if node.type == "hook_point" and engine_type.lower() in node.id.lower():
                if version is None or version in node.properties.get("version", ""):
                    hook_points.append({
                        "id": node.id,
                        "name": node.name,
                        **node.properties,
                    })
        
        self._lru_add(cache_key, hook_points)
        return hook_points
    
    def get_class_hierarchy(self, class_name: str) -> Dict[str, Any]:
        """获取类层次结构"""
        cache_key = f"hierarchy:{class_name}"
        if cache_key in self._lru_cache:
            return self._lru_cache[cache_key]
        
        node_id = f"class:{class_name}"
        node = self._nodes.get(node_id)
        if node:
            hierarchy = {
                "class": node.properties,
                "parents": [n.properties for n in self.query_related(node_id, "INHERITS")],
                "fields": [n.properties for n in self.query_related(node_id, "HAS_FIELD")],
            }
            self._lru_add(cache_key, hierarchy)
            return hierarchy
        return {}
    
    # ─── 持久化 ───────────────────────────────────────────
    
    def _load(self):
        """从 JSON 加载"""
        try:
            with open(self.storage_path, 'r') as f:
                data = json.load(f)
            for n in data.get("nodes", []):
                self._nodes[n["id"]] = GraphNode(**n)
            for e in data.get("edges", []):
                self._edges.append(GraphEdge(**e))
            logger.info("KnowledgeGraph loaded: %d nodes, %d edges", 
                       len(self._nodes), len(self._edges))
        except Exception as e:
            logger.warning("KnowledgeGraph load failed: %s", e)
    
    def _save(self):
        """保存到 JSON"""
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        data = {
            "nodes": [{
                "id": n.id, "type": n.type, "name": n.name,
                "properties": n.properties, "created_at": n.created_at,
                "version": n.version,
            } for n in self._nodes.values()],
            "edges": [{
                "source_id": e.source_id, "target_id": e.target_id,
                "relation": e.relation, "properties": e.properties,
            } for e in self._edges],
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        with open(self.storage_path, 'w') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    
    def _auto_save(self):
        """自动保存（延迟批量）"""
        self._save_dirty = True
    
    def _lru_add(self, key: str, value: Any):
        """LRU 缓存添加"""
        if key in self._lru_cache:
            self._lru_cache.move_to_end(key)
        else:
            self._lru_cache[key] = value
            if len(self._lru_cache) > self._max_cache_size:
                self._lru_cache.popitem(last=False)
    
    def save(self):
        """强制保存"""
        self._save()
    
    def get_stats(self) -> Dict[str, Any]:
        """获取图谱统计"""
        node_types = {}
        for n in self._nodes.values():
            node_types[n.type] = node_types.get(n.type, 0) + 1
        
        return {
            "total_nodes": len(self._nodes),
            "total_edges": len(self._edges),
            "node_types": node_types,
            "cache_size": len(self._lru_cache),
            "engines_indexed": sum(1 for n in self._nodes.values() if n.type == "engine"),
        }


# 全局单例
knowledge_graph = KnowledgeGraph()
