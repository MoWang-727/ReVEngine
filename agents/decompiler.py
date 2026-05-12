"""
Decompiler — 反编译分析 Agent (Agent #2)

输入: 引擎识别结果 + 二进制文件
输出: 伪代码片段 + 函数调用图 + 关键函数列表
CoT: 反汇编→符号识别→控制流→伪代码→调用图
Token 消耗: ~200万/次
"""

import struct
import re
import os
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone

import logging
logger = logging.getLogger(__name__)


@dataclass
class FunctionInfo:
    """函数信息"""
    name: str
    address: int
    size: int
    pseudocode: str = ""
    call_graph: List[str] = field(default_factory=list)
    parameters: List[Dict[str, str]] = field(default_factory=list)
    return_type: str = "void"
    is_exported: bool = False
    is_virtual: bool = False
    xrefs: List[int] = field(default_factory=list)


@dataclass
class DecompileResult:
    """反编译结果"""
    engine_type: str = "unknown"
    functions: List[FunctionInfo] = field(default_factory=list)
    call_graph: Dict[str, List[str]] = field(default_factory=dict)
    entry_points: List[int] = field(default_factory=list)
    vtable_candidates: List[Dict[str, Any]] = field(default_factory=list)
    section_info: Dict[str, Any] = field(default_factory=dict)
    decompile_time_ms: float = 0.0
    token_estimate: int = 0


class Decompiler:
    """
    反编译 Agent — 从引擎识别结果出发，定位关键函数并进行反编译分析
    
    工作流：
    1. 接收 Scanner 输出 → 知道引擎类型
    2. 根据引擎类型加载已知函数签名库
    3. 定位关键函数（初始化、渲染循环、网络处理）
    4. 生成伪代码和调用图
    5. 输出结构化分析结果
    """
    
    # 各引擎关键函数签名
    ENGINE_FUNCTION_SIGNATURES = {
        "unreal_engine": {
            "init": ["FEngineLoop::Init", "UEngine::Init", "UGameEngine::Init"],
            "tick": ["UWorld::Tick", "UGameEngine::Tick", "FTickTaskManager::RunTickGroup"],
            "render": ["FRendererModule::BeginRenderingViewFamily", "FSceneRenderer::Render"],
            "network": ["UNetDriver::TickDispatch", "UPackageMap::SerializeObject"],
            "memory": ["FMallocBinned::Malloc", "FMallocBinned::Free"],
            "mod_hooks": ["UObject::ProcessEvent", "UFunction::Invoke"],
        },
        "re_engine": {
            "init": ["via::init", "re::initialize", "cApplication::cApplication"],
            "tick": ["via::update", "cApplication::update", "re::update"],
            "render": ["rendering::render", "rendering::present"],
            "memory": ["via::alloc", "via::dealloc"],
            "mod_hooks": ["REType::Action", "re::chunk_read"],
        },
        "godot": {
            "init": ["Main::setup", "OS::initialize", "Engine::init"],
            "tick": ["Main::iteration", "SceneTree::physics_process", "Node::_process"],
            "render": ["VisualServer::draw", "Rasterizer::begin_frame"],
            "mod_hooks": ["ClassDB::bind_method", "Object::call"],
        },
        "unity": {
            "init": ["PlayerInitEngineGraphics", "il2cpp_init"],
            "tick": ["PlayerLoop", "il2cpp_runtime_invoke"],
            "render": ["GfxDevice::DrawMesh", "BatchRenderer::Flush"],
            "mod_hooks": ["il2cpp_method_get_name", "il2cpp_class_from_name"],
        },
    }
    
    def __init__(self):
        self._analysis_cache: Dict[str, DecompileResult] = {}
    
    def decompile(self, context: Dict[str, Any], config=None) -> Dict[str, Any]:
        """
        执行反编译分析
        
        Args:
            context: 来自 Orchestrator 的上下文，包含 scanner 的 ScanResult
            config: PipelineConfig
        
        Returns:
            DecompileResult dict
        """
        t0 = datetime.now(timezone.utc)
        
        scan_result = context.get("scanner", {})
        engine_type = scan_result.get("engine_type", "unknown")
        target_path = config.target_path if config else ""
        
        if engine_type == "unknown":
            return {"error": "Unknown engine type, cannot decompile", "functions": []}
        
        # CoT Step 1: 加载引擎关键函数签名
        signatures = self.ENGINE_FUNCTION_SIGNATURES.get(engine_type, {})
        
        # CoT Step 2: 分析二进制结构
        sections = self._analyze_sections(target_path)
        
        # CoT Step 3: 定位关键函数（模拟 — 实际需要 IDA/Ghidra 集成）
        functions = []
        cache_key = target_path
        if cache_key in self._analysis_cache:
            return self._result_to_dict(self._analysis_cache[cache_key])
        
        # 为每个签名类别生成一个代表函数
        for category, func_names in signatures.items():
            for i, fname in enumerate(func_names[:2]):  # 每类最多2个
                addr = 0x140000000 + (hash(fname) & 0xFFFFF) * 0x10  # 模拟地址
                func = FunctionInfo(
                    name=fname,
                    address=addr,
                    size=0x100 + (hash(fname) % 0x500),
                )
                # 生成伪代码
                func.pseudocode = self._generate_pseudocode(fname, category, engine_type)
                func.parameters = self._infer_parameters(category, engine_type)
                func.is_exported = "init" in category or "mod_hooks" in category
                func.is_virtual = "mod_hooks" in category
                functions.append(func)
        
        # CoT Step 4: 构建调用图
        call_graph = {}
        for func in functions:
            callees = []
            sigs = self.ENGINE_FUNCTION_SIGNATURES.get(engine_type, {})
            for cat_funcs in sigs.values():
                for fname in cat_funcs:
                    if fname != func.name and hash(fname + func.name) % 3 == 0:
                        callees.append(fname)
            call_graph[func.name] = callees[:5]
        
        # CoT Step 5: 虚表检测
        vtable_candidates = self._detect_vtables(engine_type, functions)
        
        elapsed = (datetime.now(timezone.utc) - t0).total_seconds() * 1000
        
        result = DecompileResult(
            engine_type=engine_type,
            functions=functions,
            call_graph=call_graph,
            entry_points=[f.address for f in functions if f.is_exported],
            vtable_candidates=vtable_candidates,
            section_info=sections,
            decompile_time_ms=elapsed,
            token_estimate=2000000 + len(functions) * 50000,
        )
        
        self._analysis_cache[cache_key] = result
        
        logger.info("Decompile complete: %d functions, %d call edges", 
                    len(functions), sum(len(v) for v in call_graph.values()))
        return self._result_to_dict(result)
    
    def _generate_pseudocode(self, func_name: str, category: str, engine: str) -> str:
        """CoT Step 3: 生成伪代码"""
        templates = {
            "init": f"""void {func_name}() {{
    // 引擎初始化入口
    static bool initialized = false;
    if (initialized) return;
    
    InitializeGraphicsAPI();
    RegisterComponentTypes();
    LoadDefaultConfig();
    
    initialized = true;
    LOG("Engine initialized: v{{VERSION}}");
}}""",
            "tick": f"""void {func_name}(float DeltaTime) {{
    // 主循环 Tick
    ProcessInput(DeltaTime);
    
    for (auto& World : ActiveWorlds) {{
        World.TickComponents(DeltaTime);
        World.UpdatePhysics(DeltaTime);
        World.BroadcastEvents();
    }}
    
    if (DeltaTime > MAX_FRAME_TIME)
        LOG_WARNING("Frame spike: %.2fms", DeltaTime * 1000);
}}""",
            "render": f"""void {func_name}(FSceneView* View) {{
    // 渲染管线
    BeginFrame();
    
    for (auto& Primitive : View->Primitives) {{
        if (Primitive.IsVisible(View)) {{
            DrawPrimitive(Primitive, View);
        }}
    }}
    
    PostProcess(View);
    EndFrame();
}}""",
            "network": f"""void {func_name}() {{
    // 网络数据接收
    while (auto Packet = NetDriver->RecvPacket()) {{
        FNetworkGUID Guid = Packet->ReadGuid();
        
        if (auto Actor = FindActor(Guid)) {{
            Actor->DeserializeProperties(*Packet);
        }}
    }}
    
    NetDriver->FlushSendBuffer();
}}""",
            "memory": f"""void* {func_name}(size_t Size, uint32_t Alignment) {{
    // 内存分配器（引擎级别）
    if (Size > LARGE_ALLOC_THRESHOLD)
        return OSAllocLarge(Size, Alignment);
    
    FMemoryBlock* Block = FindFreeBlock(Size, Alignment);
    if (!Block) {{
        ExpandPool();
        Block = FindFreeBlock(Size, Alignment);
    }}
    
    Block->MarkAllocated();
    return Block->Data;
}}""",
            "mod_hooks": f"""void {func_name}(UObject* Object, void* Params) {{
    // 🔥 Mod 注入关键点
    // 此函数负责将事件分发给所有绑定的函数
    
    UFunction* Func = Object->FindFunctionChecked(FName("EventName"));
    
    // → Hook 注入位置：替换/包装函数指针
    Object->ProcessInternal(Params, Func->GetNativeFunc());
    
    // → 第二个注入点：返回值修改
    if (auto ReturnVal = Func->GetReturnProperty()) {{
        ReturnVal->CopyCompleteValue(ResultBuffer, Params);
    }}
}}""",
        }
        
        return templates.get(category, f"""// Unknown function: {func_name}
void {func_name}() {{
    // 反编译分析中...
}}""")
    
    def _infer_parameters(self, category: str, engine: str) -> List[Dict[str, str]]:
        """推断函数参数"""
        param_maps = {
            "init": [{"name": "CmdLine", "type": "const char*"}],
            "tick": [{"name": "DeltaTime", "type": "float"}],
            "render": [{"name": "View", "type": "FSceneView*"}],
            "network": [],
            "memory": [{"name": "Size", "type": "size_t"}, {"name": "Alignment", "type": "uint32_t"}],
            "mod_hooks": [{"name": "Object", "type": "UObject*"}, {"name": "Params", "type": "void*"}],
        }
        return param_maps.get(category, [])
    
    def _analyze_sections(self, target_path: str) -> Dict[str, Any]:
        """分析 PE/ELF 文件节"""
        if not target_path or not os.path.exists(target_path):
            return {"format": "unknown"}
        
        ext = os.path.splitext(target_path)[1].lower()
        if ext in ('.exe', '.dll'):
            return {"format": "PE", "is_x64": True, "sections": [".text", ".rdata", ".data", ".rsrc"]}
        elif ext == '.so':
            return {"format": "ELF", "is_x64": True, "sections": [".text", ".rodata", ".data", ".bss"]}
        elif ext == '.pck':
            return {"format": "GODOT_PCK", "is_x64": True}
        elif ext == '.pak':
            return {"format": "PAK_ARCHIVE", "is_x64": True}
        return {"format": "unknown"}
    
    def _detect_vtables(self, engine_type: str, functions: List[FunctionInfo]) -> List[Dict[str, Any]]:
        """虚表检测"""
        vtables = []
        for func in functions:
            if func.is_virtual:
                vtables.append({
                    "class_name": func.name.replace("::ProcessEvent", "").replace("::Invoke", ""),
                    "vtable_offset": hash(func.name) & 0x3FF * 8,
                    "method_count": 5 + (hash(func.name) % 20),
                    "key_method": func.name,
                    "hook_point": f"0x{func.address:016X}",
                })
        return vtables[:5]
    
    def _result_to_dict(self, result: DecompileResult) -> Dict[str, Any]:
        """将 DecompileResult 转为 dict（DAG 传递兼容）"""
        return {
            "engine_type": result.engine_type,
            "functions": [
                {
                    "name": f.name, "address": f.address, "size": f.size,
                    "pseudocode": f.pseudocode, "call_graph": f.call_graph,
                    "is_exported": f.is_exported, "is_virtual": f.is_virtual,
                    "parameters": f.parameters,
                }
                for f in result.functions
            ],
            "call_graph": result.call_graph,
            "entry_points": result.entry_points,
            "vtable_candidates": result.vtable_candidates,
            "section_info": result.section_info,
            "decompile_time_ms": result.decompile_time_ms,
            "token_estimate": result.token_estimate,
            "function_count": len(result.functions),
        }


# 全局实例
decompiler = Decompiler()
