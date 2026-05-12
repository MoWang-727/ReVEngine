#!/usr/bin/env python3
"""ReVEngine 导入验证 + 基础功能测试"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def test_imports():
    """验证所有核心模块可导入"""
    modules = [
        "core.orchestrator",
        "core.engine_fingerprint", 
        "core.knowledge_graph",
        "core.config",
        "agents.scanner",
        "agents.decompiler",
        "agents.struct_inferrer",
        "agents.resource_extractor",
        "agents.format_doc_gen",
        "agents.mod_architect",
        "agents.code_injector",
        "agents.validator",
    ]
    
    for mod in modules:
        try:
            __import__(mod)
            print(f"  ✅ {mod}")
        except Exception as e:
            print(f"  ❌ {mod}: {e}")
            return False
    return True


def test_instantiate():
    """验证所有 Agent 可实例化"""
    from agents.scanner import scanner
    from agents.decompiler import decompiler
    from agents.struct_inferrer import struct_inferrer
    from agents.resource_extractor import resource_extractor
    from agents.format_doc_gen import format_doc_gen
    from agents.mod_architect import mod_architect
    from agents.code_injector import code_injector
    from agents.validator import validator
    
    agents = {
        "scanner": scanner, "decompiler": decompiler,
        "struct_inferrer": struct_inferrer, "resource_extractor": resource_extractor,
        "format_doc_gen": format_doc_gen, "mod_architect": mod_architect,
        "code_injector": code_injector, "validator": validator,
    }
    
    for name, agent in agents.items():
        print(f"  ✅ {name}: {type(agent).__name__}")
    return True


def test_orchestrator():
    """验证编排器 DAG 拓扑"""
    from core.orchestrator import Orchestrator, PipelineConfig
    
    config = PipelineConfig(target_path="/tmp/test.bin")
    orch = Orchestrator(config)
    
    from core.orchestrator import DAGTopology
    dag = DAGTopology(Orchestrator.DEFAULT_PIPELINE)
    
    plan = dag.get_execution_plan()
    print(f"  ✅ DAG 拓扑: {len(plan)} 层, {sum(len(l) for l in plan)} Agent")
    
    for i, layer in enumerate(plan):
        agents = [t.agent_name for t in layer]
        print(f"     Layer {i}: {agents}")
    
    return True


def test_fingerprint():
    """验证引擎指纹识别"""
    from core.engine_fingerprint import EngineFingerprinter
    
    fp = EngineFingerprinter()
    # 创建模拟文件
    with open("/tmp/test_pck.pck", "wb") as f:
        f.write(b"GDPC" + b"\x00" * 256 + b"GodotEngine" + b"\x00" * 256)
    
    result = fp.identify("/tmp/test_pck.pck")
    print(f"  ✅ 引擎识别: {result.engine.value}, 置信度: {result.confidence:.2f}")
    
    return result.engine.value != "unknown"


def test_full_pipeline():
    """端到端流水线测试"""
    from core.orchestrator import Orchestrator, PipelineConfig
    from agents.scanner import scanner
    from agents.decompiler import decompiler
    from agents.struct_inferrer import struct_inferrer
    from agents.resource_extractor import resource_extractor
    from agents.format_doc_gen import format_doc_gen
    from agents.mod_architect import mod_architect
    from agents.code_injector import code_injector
    from agents.validator import validator
    
    # 创建测试 PAK 文件
    test_pak = "/tmp/test_revengine.pak"
    with open(test_pak, "wb") as f:
        f.write(b"KPKA" + b"\x00" * 256 + b"re_chunk_factory" + b"\x00" * 256)
    
    config = PipelineConfig(target_path=test_pak)
    orch = Orchestrator(config)
    orch.register_agent("scanner", scanner.scan)
    orch.register_agent("decompiler", decompiler.decompile)
    orch.register_agent("struct_inferrer", struct_inferrer.infer)
    orch.register_agent("resource_extractor", resource_extractor.extract)
    orch.register_agent("doc_gen", format_doc_gen.generate)
    orch.register_agent("mod_architect", mod_architect.design)
    orch.register_agent("code_injector", code_injector.inject)
    orch.register_agent("validator", validator.validate)
    
    import asyncio
    results = asyncio.run(orch.execute_pipeline(test_pak))
    
    success_count = sum(1 for r in results if r.success)
    print(f"  ✅ 流水线完成: {success_count}/{len(results)} Agent 成功")
    
    for r in results:
        status = "✅" if r.success else "❌"
        print(f"     {status} {r.agent_id}: {r.duration_ms:.0f}ms {'(err: ' + str(r.error) + ')' if r.error else ''}")
    
    return success_count >= 4  # 至少 4 个成功


if __name__ == "__main__":
    print("=" * 60)
    print("ReVEngine v1.0 — 测试套件")
    print("=" * 60)
    
    all_pass = True
    
    print("\n[1/5] 模块导入测试")
    all_pass &= test_imports()
    
    print("\n[2/5] Agent 实例化测试")
    all_pass &= test_instantiate()
    
    print("\n[3/5] DAG 拓扑测试")
    all_pass &= test_orchestrator()
    
    print("\n[4/5] 引擎指纹识别测试")
    all_pass &= test_fingerprint()
    
    print("\n[5/5] 端到端流水线测试")
    try:
        all_pass &= test_full_pipeline()
    except Exception as e:
        print(f"  ❌ 流水线测试失败: {e}")
        import traceback
        traceback.print_exc()
        all_pass = False
    
    print("\n" + "=" * 60)
    if all_pass:
        print("🎉 所有测试通过!")
    else:
        print("⚠️ 部分测试失败，查看上方日志")
    print("=" * 60)
    
    sys.exit(0 if all_pass else 1)
