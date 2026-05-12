"""
Orchestrator — DAG 编排器 + 长链推理引擎

9 个 Agent 通过有向无环图（DAG）编排，Kahn 拓扑排序决定执行顺序，
并行节点同时执行，结果通过 ContextBus 路由到下游 Agent。
"""

import asyncio
import time
import json
from typing import Dict, List, Optional, Any, Callable, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)


class PipelineState(Enum):
    """流水线状态枚举 — 10 状态机"""
    IDLE = "idle"
    SCANNING = "scanning"          # BinaryScanner 执行中
    DECOMPILING = "decompiling"    # Decompiler 执行中
    INFERRING = "inferring"        # StructInferrer 执行中
    EXTRACTING = "extracting"      # ResourceExtractor 执行中
    DOCUMENTING = "documenting"    # FormatDocGen 执行中
    ARCHITECTING = "architecting"  # ModArchitect 执行中
    INJECTING = "injecting"        # CodeInjector 执行中
    VALIDATING = "validating"      # Validator 执行中
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass
class AgentTask:
    """单个 Agent 任务定义"""
    agent_id: str
    agent_name: str
    depends_on: List[str] = field(default_factory=list)  # 上游 Agent ID 列表
    parallel_group: Optional[int] = None  # 同一 group 内可并行
    timeout_seconds: int = 600
    retry_count: int = 2


@dataclass
class TaskResult:
    """Agent 任务执行结果"""
    agent_id: str
    success: bool
    output: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    duration_ms: float = 0.0
    token_estimate: int = 0
    retries_used: int = 0


@dataclass
class PipelineConfig:
    """流水线配置"""
    engine_type: str = "unknown"       # UE4/UE5/RE/Godot/Unity
    target_path: str = ""              # 目标文件路径
    max_parallel: int = 4              # 最大并行 Agent 数
    enable_knowledge_cache: bool = True # 启用知识图谱缓存
    output_dir: str = "/data/revengine/output"


class ContextBus:
    """Agent 间上下文传递总线 — 基于事件的发布/订阅模型"""
    
    # 事件类型
    EventType = Enum("EventType", [
        "SCAN_COMPLETE", "DECOMPILE_COMPLETE", "INFER_COMPLETE",
        "EXTRACT_COMPLETE", "DOC_GEN_COMPLETE", "ARCHITECT_COMPLETE",
        "INJECT_COMPLETE", "VALIDATE_COMPLETE", "ERROR", "HEARTBEAT"
    ])
    
    def __init__(self):
        self._subscribers: Dict[str, List[Callable]] = defaultdict(list)
        self._results: Dict[str, Any] = {}  # DAG 结果存储
        self._history: List[Dict] = []      # 事件历史
        
    def subscribe(self, event_type: str, callback: Callable):
        """订阅事件"""
        self._subscribers[event_type].append(callback)
        
    async def publish(self, event_type: str, data: Dict[str, Any]):
        """发布事件"""
        self._history.append({
            "event": event_type,
            "data": data,
            "timestamp": time.time()
        })
        for callback in self._subscribers.get(event_type, []):
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(data)
                else:
                    callback(data)
            except Exception as e:
                logger.error("Event handler error: %s", e)
                
    def store_result(self, agent_id: str, result: Any):
        """存储 Agent 的结果供下游引用"""
        self._results[agent_id] = result
        
    def resolve_reference(self, ref: str) -> Any:
        """解析 DAG 引用 ${agent_id} → 实际数据"""
        if ref.startswith("${") and ref.endswith("}"):
            agent_id = ref[2:-1]
            return self._results.get(agent_id, {})
        return ref


class DAGTopology:
    """DAG 拓扑排序引擎 — Kahn 算法"""
    
    def __init__(self, tasks: List[AgentTask]):
        self.tasks = tasks
        self._validate_no_cycles()
        
    def _validate_no_cycles(self):
        """检测循环依赖"""
        adj = {t.agent_id: [] for t in self.tasks}
        in_degree = {t.agent_id: 0 for t in self.tasks}
        for t in self.tasks:
            for dep in t.depends_on:
                adj[dep].append(t.agent_id)
                in_degree[t.agent_id] += 1
        # BFS 检测
        queue = [aid for aid, deg in in_degree.items() if deg == 0]
        visited = 0
        while queue:
            node = queue.pop(0)
            visited += 1
            for neighbor in adj[node]:
                in_degree[neighbor] -= 1
                if in_degree[neighbor] == 0:
                    queue.append(neighbor)
        if visited != len(self.tasks):
            raise ValueError("DAG 包含循环依赖！")
    
    def get_execution_plan(self) -> List[List[AgentTask]]:
        """返回按层级排列的执行计划，同层可并行"""
        adj = {t.agent_id: [] for t in self.tasks}
        in_degree = {t.agent_id: 0 for t in self.tasks}
        task_map = {t.agent_id: t for t in self.tasks}
        for t in self.tasks:
            if not t.depends_on:
                in_degree[t.agent_id] = 0
            for dep in t.depends_on:
                adj[dep].append(t.agent_id)
                in_degree[t.agent_id] += 1
        
        plan = []
        queue = [aid for aid, deg in in_degree.items() if deg == 0]
        while queue:
            layer = [task_map[aid] for aid in queue]
            plan.append(layer)
            next_queue = []
            for node in queue:
                for neighbor in adj[node]:
                    in_degree[neighbor] -= 1
                    if in_degree[neighbor] == 0:
                        next_queue.append(neighbor)
            queue = next_queue
        return plan


class Orchestrator:
    """编排器 — 管理整个逆向流水线"""
    
    # 标准流水线 DAG 定义
    DEFAULT_PIPELINE = [
        AgentTask("scanner", "BinaryScanner", depends_on=[]),
        AgentTask("decompiler", "Decompiler", depends_on=["scanner"]),
        AgentTask("struct_inferrer", "StructInferrer", depends_on=["scanner"]),
        AgentTask("resource_extractor", "ResourceExtractor", depends_on=["scanner"]),
        AgentTask("doc_gen", "FormatDocGen", depends_on=["decompiler", "struct_inferrer", "resource_extractor"]),
        AgentTask("mod_architect", "ModArchitect", depends_on=["doc_gen"]),
        AgentTask("code_injector", "CodeInjector", depends_on=["mod_architect"]),
        AgentTask("validator", "Validator", depends_on=["code_injector"]),
    ]
    
    def __init__(self, config: PipelineConfig = None):
        self.config = config or PipelineConfig()
        self.state = PipelineState.IDLE
        self.bus = ContextBus()
        self._dag = DAGTopology(self.DEFAULT_PIPELINE)
        self._agent_registry: Dict[str, Callable] = {}
        self._completed_tasks: Dict[str, TaskResult] = {}
        self._pipeline_results: List[Dict] = []
        
    def register_agent(self, agent_id: str, handler: Callable):
        """注册 Agent 处理器"""
        self._agent_registry[agent_id] = handler
        
    async def execute_pipeline(self, target_path: str) -> List[TaskResult]:
        """执行完整流水线"""
        self.config.target_path = target_path
        execution_plan = self._dag.get_execution_plan()
        results: Dict[str, TaskResult] = {}
        
        logger.info("Pipeline started: %d layers, %d agents", 
                    len(execution_plan), len(self.DEFAULT_PIPELINE))
        
        for layer_idx, layer in enumerate(execution_plan):
            # 区分状态
            state_map = {
                0: PipelineState.SCANNING, 1: PipelineState.DECOMPILING,
                2: PipelineState.INFERRING, 3: PipelineState.EXTRACTING,
                4: PipelineState.DOCUMENTING, 5: PipelineState.ARCHITECTING,
                6: PipelineState.INJECTING, 7: PipelineState.VALIDATING,
            }
            self.state = state_map.get(layer_idx, PipelineState.IDLE)
            
            # 同层并行执行
            tasks = []
            for task in layer:
                if task.agent_id in self._agent_registry:
                    tasks.append(self._dispatch_agent(task, results))
                else:
                    logger.warning("Agent not registered: %s", task.agent_id)
            
            if tasks:
                layer_results = await asyncio.gather(*tasks, return_exceptions=True)
                for i, r in enumerate(layer_results):
                    if isinstance(r, Exception):
                        logger.error("Agent %s failed: %s", layer[i].agent_id, r)
                        results[layer[i].agent_id] = TaskResult(
                            agent_id=layer[i].agent_id,
                            success=False,
                            error=str(r)
                        )
                    else:
                        results[r.agent_id] = r
                        self.bus.store_result(r.agent_id, r.output)
            
            await self.bus.publish("HEARTBEAT", {"layer": layer_idx, "state": self.state.value})
        
        self.state = PipelineState.COMPLETED
        return list(results.values())
    
    async def _dispatch_agent(self, task: AgentTask, prev_results: Dict[str, TaskResult]) -> TaskResult:
        """调度单个 Agent 执行，从 ContextBus 解析上游数据"""
        t0 = time.time()
        retries = 0
        
        # 构建输入：解析 DAG 引用
        resolved_input = {}
        for dep_id in task.depends_on:
            dep_result = prev_results.get(dep_id)
            if dep_result and dep_result.success:
                resolved_input[dep_id] = dep_result.output
        
        handler = self._agent_registry[task.agent_id]
        last_error = None
        
        for attempt in range(task.retry_count + 1):
            try:
                if asyncio.iscoroutinefunction(handler):
                    output = await asyncio.wait_for(
                        handler(resolved_input, self.config),
                        timeout=task.timeout_seconds
                    )
                else:
                    output = handler(resolved_input, self.config)
                
                duration = (time.time() - t0) * 1000
                result = TaskResult(
                    agent_id=task.agent_id,
                    success=True,
                    output=output or {},
                    duration_ms=duration,
                    retries_used=retries
                )
                logger.info("Agent %s completed in %.0fms", task.agent_id, duration)
                return result
                
            except asyncio.TimeoutError:
                last_error = f"Timeout after {task.timeout_seconds}s"
                retries += 1
            except Exception as e:
                last_error = str(e)
                retries += 1
                logger.error("Agent %s attempt %d failed: %s", task.agent_id, attempt, e)
                await asyncio.sleep(2)  # 冷却
        
        return TaskResult(
            agent_id=task.agent_id,
            success=False,
            error=last_error,
            retries_used=retries,
            duration_ms=(time.time() - t0) * 1000
        )


# 全局单例
orchestrator = Orchestrator()
