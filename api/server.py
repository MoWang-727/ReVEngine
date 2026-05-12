"""
ReVEngine API Server — FastAPI

端点：
- POST /api/v1/analyze  → 启动完整逆向流水线
- GET  /api/v1/status    → 查看流水线状态
- GET  /api/v1/engines   → 查看支持的引擎列表
- GET  /api/v1/knowledge → 查询知识图谱
- GET  /health           → 健康检查
- GET  /docs             → Swagger 文档
"""

import os
import sys
import time
import asyncio
from typing import Dict, Any, Optional
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, BackgroundTasks, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse
from pydantic import BaseModel, Field

# 加项目根到 path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.orchestrator import Orchestrator, PipelineConfig, PipelineState
from core.engine_fingerprint import EngineFingerprinter
from core.knowledge_graph import KnowledgeGraph
from agents import scanner, decompiler, struct_inferrer, resource_extractor
from agents import format_doc_gen, mod_architect, code_injector, validator


# ─── 初始化 ──────────────────────────────────────────────

app = FastAPI(
    title="ReVEngine API",
    description="AI 驱动的多引擎游戏逆向分析与 Mod 工业化生产平台",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

orchestrator = Orchestrator()
fingerprinter = EngineFingerprinter()
knowledge_graph = KnowledgeGraph()

# 注册所有 Agent
orchestrator.register_agent("scanner", scanner.scan)
orchestrator.register_agent("decompiler", decompiler.decompile)
orchestrator.register_agent("struct_inferrer", struct_inferrer.infer)
orchestrator.register_agent("resource_extractor", resource_extractor.extract)
orchestrator.register_agent("doc_gen", format_doc_gen.generate)
orchestrator.register_agent("mod_architect", mod_architect.design)
orchestrator.register_agent("code_injector", code_injector.inject)
orchestrator.register_agent("validator", validator.validate)

# 流水线状态存储
_pipeline_status: Dict[str, Any] = {
    "state": "idle",
    "current_engine": None,
    "started_at": None,
    "completed_at": None,
    "results_summary": {},
}


# ─── 请求模型 ────────────────────────────────────────────

class AnalyzeRequest(BaseModel):
    target_path: str = Field(..., description="目标文件路径（游戏二进制/资源包）")
    engine_type_hint: Optional[str] = Field(None, description="引擎类型提示（可选，不填则自动识别）")
    enable_cache: bool = Field(True, description="是否启用知识图谱缓存")

class AnalyzeResponse(BaseModel):
    pipeline_id: str
    status: str
    engine_type: str
    message: str


# ─── API 端点 ────────────────────────────────────────────

@app.get("/")
async def root():
    return {"name": "ReVEngine", "version": "1.0.0", "docs": "/docs"}

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "pipeline_state": _pipeline_status["state"],
        "uptime_seconds": time.time(),
    }

@app.post("/api/v1/analyze", response_model=AnalyzeResponse)
async def analyze(request: AnalyzeRequest, background_tasks: BackgroundTasks):
    """启动完整逆向分析流水线"""
    if not os.path.exists(request.target_path):
        raise HTTPException(status_code=404, detail=f"File not found: {request.target_path}")
    
    if _pipeline_status["state"] not in ("idle", "completed", "failed"):
        raise HTTPException(status_code=409, detail="Pipeline already running")
    
    pipeline_id = f"REV-{int(time.time())}"
    
    _pipeline_status.update({
        "state": "running",
        "pipeline_id": pipeline_id,
        "target_path": request.target_path,
        "started_at": datetime.now(timezone.utc).isoformat(),
    })
    
    # 后台执行
    background_tasks.add_task(_run_pipeline, pipeline_id, request)
    
    return AnalyzeResponse(
        pipeline_id=pipeline_id,
        status="accepted",
        engine_type="auto-detect",
        message=f"Pipeline {pipeline_id} started",
    )

@app.get("/api/v1/status")
async def status():
    """获取流水线状态"""
    return {
        **_pipeline_status,
        "duration_seconds": (
            (datetime.now(timezone.utc) - datetime.fromisoformat(_pipeline_status["started_at"])).total_seconds()
            if _pipeline_status["started_at"] else 0
        ),
    }

@app.get("/api/v1/engines")
async def list_engines():
    """列出支持的引擎"""
    return {
        "engines": [
            {"id": "unreal_engine", "name": "Unreal Engine 4/5", "games": 3},
            {"id": "re_engine", "name": "RE Engine (Capcom)", "games": 4},
            {"id": "godot", "name": "Godot Engine", "games": 2},
            {"id": "unity", "name": "Unity Engine", "games": 2},
            {"id": "source_2", "name": "Source 2 (Valve)", "games": 0},
        ],
        "total_supported": 5,
    }

@app.get("/api/v1/knowledge")
async def query_knowledge(
    engine: Optional[str] = Query(None),
    node_type: Optional[str] = Query(None),
):
    """查询知识图谱"""
    if engine:
        fmt = knowledge_graph.get_engine_format(engine)
        hooks = knowledge_graph.get_hook_points(engine)
        return {
            "engine": engine,
            "format": fmt,
            "hook_points": hooks,
            "stats": knowledge_graph.get_stats(),
        }
    return {"stats": knowledge_graph.get_stats()}

@app.get("/api/v1/results/{pipeline_id}")
async def get_results(pipeline_id: str):
    """获取流水线结果"""
    if pipeline_id != _pipeline_status.get("pipeline_id"):
        raise HTTPException(404, "Pipeline not found")
    return _pipeline_status.get("results_summary", {})


# ─── 流水线执行 ──────────────────────────────────────────

async def _run_pipeline(pipeline_id: str, request: AnalyzeRequest):
    """后台执行逆向流水线"""
    try:
        config = PipelineConfig(
            target_path=request.target_path,
            enable_knowledge_cache=request.enable_cache,
        )
        
        orch = Orchestrator(config)
        # 重新注册 Agent
        orch.register_agent("scanner", scanner.scan)
        orch.register_agent("decompiler", decompiler.decompile)
        orch.register_agent("struct_inferrer", struct_inferrer.infer)
        orch.register_agent("resource_extractor", resource_extractor.extract)
        orch.register_agent("doc_gen", format_doc_gen.generate)
        orch.register_agent("mod_architect", mod_architect.design)
        orch.register_agent("code_injector", code_injector.inject)
        orch.register_agent("validator", validator.validate)
        
        results = await orch.execute_pipeline(request.target_path)
        
        # 汇总结果
        summary = {
            "pipeline_id": pipeline_id,
            "state": orch.state.value,
            "target_path": request.target_path,
            "results": [
                {
                    "agent_id": r.agent_id,
                    "success": r.success,
                    "duration_ms": r.duration_ms,
                    "error": r.error,
                }
                for r in results
            ],
            "total_duration_ms": sum(r.duration_ms for r in results),
            "total_tokens": sum(r.token_estimate for r in results if r.success),
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }
        
        _pipeline_status.update({
            "state": "completed",
            "completed_at": summary["completed_at"],
            "results_summary": summary,
        })
        
        # 保存到知识图谱
        scan_result = orch.bus._results.get("scanner", {})
        if scan_result.get("engine_type") != "unknown":
            from core.knowledge_graph import GraphNode, GraphEdge
            kg = KnowledgeGraph()
            kg.add_node(GraphNode(
                id=f"engine:{scan_result['engine_type']}",
                type="engine",
                name=scan_result.get("engine_type"),
                properties={"version": scan_result.get("engine_version")},
            ))
            kg.save()
        
    except Exception as e:
        _pipeline_status.update({"state": "failed", "error": str(e)})


# ─── 启动入口 ────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001, log_level="info")
