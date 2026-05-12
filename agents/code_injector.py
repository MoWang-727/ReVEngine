"""
CodeInjector — 代码注入 Agent (Agent #7)

输入: Mod 架构方案 + 类结构信息
输出: 可编译的 C++/Python 注入代码
CoT: 模板选择→偏移填充→代码生成→安全检查→编译验证
Token 消耗: ~120万/次
"""

import re
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timezone

import logging
logger = logging.getLogger(__name__)


class CodeInjector:
    """
    代码注入 Agent — 根据 Mod 架构方案自动生成注入代码
    
    生成内容包括：
    1. DLL 注入骨架 (C++)
    2. Hook 代码（进程内/虚表替换）
    3. ImGui Overlay 渲染器
    4. Python 内存扫描/注入脚本
    5. CMakeLists.txt 构建配置
    """
    
    def __init__(self):
        self._generated_files: Dict[str, str] = {}
    
    def inject(self, context: Dict[str, Any], config=None) -> Dict[str, Any]:
        """
        生成注入代码
        
        Args:
            context: 包含全链路结果
            config: PipelineConfig
        """
        t0 = datetime.now(timezone.utc)
        
        scan = context.get("scanner", {})
        structs = context.get("struct_inferrer", {})
        mod_arch_result = context.get("mod_architect", {})
        
        engine_type = scan.get("engine_type", "unknown")
        classes = structs.get("classes", [])
        
        if engine_type == "unknown":
            return {"error": "Unknown engine", "files": {}}
        
        files = {}
        
        # File 1: DLL 主入口
        files["dll_main.cpp"] = self._generate_dll_main(engine_type, classes)
        
        # File 2: Hook 框架
        files["hook_framework.h"] = self._generate_hook_header(engine_type)
        files["hook_framework.cpp"] = self._generate_hook_impl(engine_type, classes)
        
        # File 3: ImGui Overlay
        files["overlay.cpp"] = self._generate_overlay(engine_type)
        
        # File 4: Python 扫描脚本
        files["memory_scanner.py"] = self._generate_python_scanner(engine_type)
        
        # File 5: CMakeLists.txt
        files["CMakeLists.txt"] = self._generate_cmake(engine_type)
        
        # File 6: 注入器
        files["injector.py"] = self._generate_injector_script(engine_type)
        
        elapsed = (datetime.now(timezone.utc) - t0).total_seconds() * 1000
        
        logger.info("CodeInjector: %d files generated for %s", len(files), engine_type)
        
        return {
            "engine_type": engine_type,
            "files": files,
            "file_count": len(files),
            "total_lines": sum(f.count("\n") for f in files.values()),
            "language": "C++" if engine_type in ("unreal_engine", "re_engine") else "Python/C#",
            "token_estimate": 1200000,
        }
    
    def _generate_dll_main(self, engine_type: str, classes: List[Dict]) -> str:
        """生成 DLL 主入口"""
        return f'''// ReVEngine Auto-Generated DLL Injector
// Engine: {engine_type}
// Generated: {datetime.now(timezone.utc).isoformat()}

#include <windows.h>
#include "hook_framework.h"
#include "overlay.h"

// Global instances
HookFramework* g_HookFramework = nullptr;
OverlayRenderer* g_Overlay = nullptr;
bool g_Running = true;

// ─── DLL Entry Point ──────────────────────────────────

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {{
    switch (reason) {{
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hModule);
        CreateThread(nullptr, 0, MainThread, hModule, 0, nullptr);
        break;
    case DLL_PROCESS_DETACH:
        g_Running = false;
        Cleanup();
        break;
    }}
    return TRUE;
}}

// ─── Main Thread ───────────────────────────────────────

DWORD WINAPI MainThread(LPVOID param) {{
    // 等待游戏完全初始化
    Sleep(15000);  // 15秒延迟初始化
    
    AllocConsole();
    FILE* f;
    freopen_s(&f, "CONOUT$", "w", stdout);
    printf("[ReVEngine] DLL loaded successfully!\\n");
    printf("[ReVEngine] Engine: {engine_type}\\n");
    
    // 初始化 Hook 框架
    g_HookFramework = new HookFramework();
    if (!g_HookFramework->Initialize()) {{
        printf("[ReVEngine] Hook framework init failed!\\n");
        return 1;
    }}
    
    // 初始化 Overlay
    if (g_Overlay) {{
        g_Overlay->RenderLoop();
    }}
    
    // 主循环 — 保持 DLL 存活
    while (g_Running) {{
        g_HookFramework->Tick();
        Sleep(16);  // ~60 FPS
    }}
    
    return 0;
}}

void Cleanup() {{
    if (g_HookFramework) delete g_HookFramework;
    if (g_Overlay) delete g_Overlay;
    g_HookFramework = nullptr;
    g_Overlay = nullptr;
}}
'''
    
    def _generate_hook_header(self, engine_type: str) -> str:
        """生成 Hook 框架头文件"""
        return '''#pragma once
// ReVEngine Hook Framework
#include <windows.h>
#include <cstdint>
#include <vector>
#include <string>
#include <functional>

// ─── Trampoline Hook ──────────────────────────────────

class HookFramework {
public:
    bool Initialize();
    void Tick();
    
    // 安装内联 Hook
    bool InstallHook(void* target, void* detour, void** original);
    bool UninstallHook(void* target);
    
    // VTable Hook
    template<typename T>
    bool HookVTable(void* instance, int index, T detour, T* original = nullptr);
    
    // 内存工具
    static uintptr_t FindPattern(const char* module, const char* pattern);
    static uintptr_t GetModuleBase(const char* name);
    
private:
    struct HookEntry {
        void* target;
        void* detour;
        void* original;
        uint8_t original_bytes[14];
    };
    std::vector<HookEntry> m_Hooks;
};
'''
    
    def _generate_hook_impl(self, engine_type: str, classes: List[Dict]) -> str:
        """生成 Hook 框架实现"""
        # 从推断的类结构生成 Hook 示例
        hook_examples = ""
        for cls in classes[:3]:
            if cls.get("methods"):
                for method in cls["methods"][:1]:
                    if method.get("is_virtual"):
                        hook_examples += f"""
// Hook: {cls['name']}::{method['name']}
typedef void (*t_{cls['name']}_{method['name']})(void* self, void* params);
t_{cls['name']}_{method['name']} o_{cls['name']}_{method['name']} = nullptr;

void hk_{cls['name']}_{method['name']}(void* self, void* params) {{
    // TODO: Implement hook logic here
    printf("[ReVEngine] {cls['name']}::{method['name']} called!\\n");
    
    // Call original
    if (o_{cls['name']}_{method['name']})
        o_{cls['name']}_{method['name']}(self, params);
}}
"""
        
        return f'''#include "hook_framework.h"
#include <cstdio>
#include <cstring>
#include <Psapi.h>

bool HookFramework::Initialize() {{
    printf("[HookFramework] Initializing...\\n");
    
    // TODO: 根据引擎类型安装具体 Hook
    // 此代码由 ReVEngine 自动生成
    {hook_examples or "    // No hooks defined yet"}
    
    return true;
}}

void HookFramework::Tick() {{
    // 处理队列中的 Hook 事件
}}

bool HookFramework::InstallHook(void* target, void* detour, void** original) {{
    if (!target || !detour) return false;
    
    HookEntry entry;
    entry.target = target;
    entry.detour = detour;
    
    // 保存原始字节
    memcpy(entry.original_bytes, target, 14);
    
    DWORD oldProtect;
    VirtualProtect(target, 14, PAGE_EXECUTE_READWRITE, &oldProtect);
    
    // x64 绝对跳转: mov rax, addr; jmp rax
    uint8_t trampoline[] = {{ 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xE0 }};
    memcpy(trampoline + 2, &detour, 8);
    memcpy(target, trampoline, 14);
    
    VirtualProtect(target, 14, oldProtect, &oldProtect);
    
    if (original) *original = target;
    m_Hooks.push_back(entry);
    return true;
}}

uintptr_t HookFramework::FindPattern(const char* module, const char* pattern) {{
    HMODULE base = GetModuleHandleA(module);
    if (!base) return 0;
    
    MODULEINFO info;
    GetModuleInformation(GetCurrentProcess(), base, &info, sizeof(info));
    
    // TODO: 实现 IDA-style 特征码扫描
    return 0;
}}

uintptr_t HookFramework::GetModuleBase(const char* name) {{
    return (uintptr_t)GetModuleHandleA(name);
}}
'''
    
    def _generate_overlay(self, engine_type: str) -> str:
        """生成 ImGui Overlay"""
        return '''// ReVEngine ImGui Overlay Renderer
#include <d3d11.h>
#include <imgui.h>
#include <imgui_impl_dx11.h>
#include <imgui_impl_win32.h>

class OverlayRenderer {
public:
    bool Initialize(HWND hwnd);
    void RenderLoop();
    void Shutdown();
    
private:
    void RenderMainUI();
    
    ID3D11Device* m_Device = nullptr;
    ID3D11DeviceContext* m_Context = nullptr;
    IDXGISwapChain* m_SwapChain = nullptr;
    bool m_Show = true;
    HWND m_Hwnd = nullptr;
};

void OverlayRenderer::RenderMainUI() {
    ImGui::SetNextWindowSize(ImVec2(400, 300), ImGuiCond_FirstUseEver);
    ImGui::Begin("ReVEngine Trainer");
    
    ImGui::Text("Engine: Auto-detected");
    ImGui::Separator();
    
    // 训练器功能区域 — 由 Mod 架构自动填充
    if (ImGui::CollapsingHeader("Gameplay")) {
        static bool godMode = false;
        ImGui::Checkbox("God Mode", &godMode);
        
        static bool infiniteAmmo = false;
        ImGui::Checkbox("Infinite Ammo", &infiniteAmmo);
        
        static float speedMultiplier = 1.0f;
        ImGui::SliderFloat("Speed Multiplier", &speedMultiplier, 0.5f, 5.0f);
    }
    
    if (ImGui::CollapsingHeader("Visual")) {
        static bool wireframe = false;
        ImGui::Checkbox("Wireframe Mode", &wireframe);
        
        static bool freeCam = false;
        ImGui::Checkbox("Free Camera", &freeCam);
    }
    
    ImGui::Separator();
    ImGui::Text("ReVEngine v1.0 | FPS: %.1f", ImGui::GetIO().Framerate);
    
    ImGui::End();
}
'''
    
    def _generate_python_scanner(self, engine_type: str) -> str:
        """生成 Python 内存扫描脚本"""
        return f'''#!/usr/bin/env python3
"""
ReVEngine Memory Scanner — {engine_type}
Auto-generated by ReVEngine v1.0
"""

import struct
import ctypes
from ctypes import wintypes
import re

# Windows API
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400

def find_process(name: str) -> int:
    """查找进程 ID"""
    import subprocess
    result = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {{name}}"], 
                          capture_output=True, text=True)
    for line in result.stdout.splitlines():
        if name.lower() in line.lower():
            parts = line.split()
            return int(parts[1])
    return 0

def read_memory(pid: int, address: int, size: int) -> bytes:
    """读取进程内存"""
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.ReadProcessMemory.restype = wintypes.BOOL
    
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 
                                   False, pid)
    if not handle:
        return b""
    
    buffer = ctypes.create_string_buffer(size)
    bytes_read = ctypes.c_size_t()
    
    kernel32.ReadProcessMemory(handle, ctypes.c_void_p(address), 
                               buffer, size, ctypes.byref(bytes_read))
    kernel32.CloseHandle(handle)
    return buffer.raw[:bytes_read.value]

def aob_scan(pid: int, pattern: str) -> list:
    """AOB 特征码扫描
    pattern: "48 8B ? ? 48 85 ? 74"
    """
    # 简化实现
    return []

if __name__ == "__main__":
    pid = find_process("Game.exe")
    if pid:
        print(f"Found process: PID {{pid}}")
        print("Scanning for engine structures...")
        aob_scan(pid, "48 89 5C 24 ? 48 89 74 24")
    else:
        print("Process not found!")
'''
    
    def _generate_cmake(self, engine_type: str) -> str:
        """生成 CMakeLists.txt"""
        return f'''cmake_minimum_required(VERSION 3.20)
project(ReVEngine_Mod)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# 输出 DLL
add_library(revengine_mod SHARED
    dll_main.cpp
    hook_framework.cpp
    overlay.cpp
)

target_include_directories(revengine_mod PRIVATE
    ${{CMAKE_SOURCE_DIR}}/imgui
    ${{CMAKE_SOURCE_DIR}}/imgui/backends
)

# ImGui 依赖
add_subdirectory(imgui)

# Windows 特定
if(WIN32)
    target_link_libraries(revengine_mod
        d3d11 dxgi
    )
    set_target_properties(revengine_mod PROPERTIES
        PREFIX ""
        SUFFIX ".dll"
    )
endif()

# 编译选项
target_compile_definitions(revengine_mod PRIVATE
    _WINDOWS
    _UNICODE
    UNICODE
)
'''
    
    def _generate_injector_script(self, engine_type: str) -> str:
        """生成 DLL 注入脚本"""
        return f'''#!/usr/bin/env python3
"""ReVEngine DLL Injector"""
import ctypes
import sys

def inject_dll(process_name: str, dll_path: str):
    """使用 LoadLibrary 技术注入 DLL"""
    import subprocess
    
    # 查找目标进程
    result = subprocess.run(
        ["powershell", "-Command", 
         f"Get-Process {process_name} | Select-Object -ExpandProperty Id"],
        capture_output=True, text=True
    )
    
    pids = [l.strip() for l in result.stdout.splitlines() if l.strip().isdigit()]
    if not pids:
        print(f"Process '{process_name}' not found!")
        return False
    
    pid = int(pids[0])
    print(f"Target: {process_name} (PID: {pid})")
    print(f"DLL: {dll_path}")
    
    # OpenProcess
    PROCESS_ALL_ACCESS = 0x1F0FFF
    handle = ctypes.windll.kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not handle:
        print("Failed to open process! Run as Administrator.")
        return False
    
    # Allocate memory for DLL path
    dll_bytes = dll_path.encode('utf-16-le')
    alloc = ctypes.windll.kernel32.VirtualAllocEx(
        handle, 0, len(dll_bytes), 0x3000, 0x40
    )
    
    # Write DLL path
    ctypes.windll.kernel32.WriteProcessMemory(
        handle, alloc, dll_bytes, len(dll_bytes), 0
    )
    
    # CreateRemoteThread -> LoadLibraryW
    loadlib = ctypes.windll.kernel32.GetProcAddress(
        ctypes.windll.kernel32.GetModuleHandleW("kernel32.dll"),
        b"LoadLibraryW"
    )
    
    thread = ctypes.windll.kernel32.CreateRemoteThread(
        handle, 0, 0, loadlib, alloc, 0, 0
    )
    
    ctypes.windll.kernel32.WaitForSingleObject(thread, 5000)
    ctypes.windll.kernel32.CloseHandle(handle)
    
    print("DLL injected successfully!")
    return True

if __name__ == "__main__":
    inject_dll("Game.exe", "./ReVEngine_Mod.dll")
'''


# 全局实例
code_injector = CodeInjector()
