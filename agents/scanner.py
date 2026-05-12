"""
BinaryScanner — 二进制扫描 Agent (Agent #1)

输入: 游戏二进制文件路径
输出: 引擎类型识别结果 + 安全特征（加密/混淆/Packer）
CoT: 扫描→分类→特征提取→加密检测→版本推断
Token 消耗: ~50万/次
"""

import struct
import re
import hashlib
import os
import json
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone

import logging
logger = logging.getLogger(__name__)


@dataclass
class ScanResult:
    """扫描结果"""
    engine_type: str = "unknown"
    engine_version: Optional[str] = None
    confidence: float = 0.0
    
    # 安全特征
    is_packed: bool = False
    packer_type: Optional[str] = None
    encryption_detected: Optional[str] = None
    anti_debug: bool = False
    obfuscation_level: str = "none"  # none/low/medium/high
    
    # 统计信息
    file_size: int = 0
    section_count: int = 0
    import_count: int = 0
    string_count: int = 0
    
    # 识别依据
    matched_patterns: List[str] = field(default_factory=list)
    import_dlls: List[str] = field(default_factory=list)
    detected_strings: List[str] = field(default_factory=list)
    
    # 元数据
    sha256: str = ""
    scan_time_ms: float = 0.0
    raw_data: Dict[str, Any] = field(default_factory=dict)


class BinaryScanner:
    """二进制扫描 Agent"""
    
    # 引擎特征库
    ENGINE_SIGNATURES = {
        "unreal_engine": {
            "magic": [b'\xc1\x83\x2a\x9e', b'MZ\x90\x00'],  # MZ 通用但用于 EXE
            "strings": [
                'UObjectBase', 'FName', 'FString', 'TArray',
                'UClass', 'UProperty', 'UActorChannel',
                'FObjectInitializer', 'StaticClass',
                'PackageMap', 'NetConnection', 'UWorld',
                'UGameEngine', 'UGameInstance', 'ULevel',
            ],
            "imports": ['KERNEL32.dll', 'USER32.dll', 'OpenGL32.dll'],
            "file_exts": ['.uasset', '.uexp', '.umap', '.pak'],
        },
        "re_engine": {
            "magic": [b'KPKA', b'MZ\x90\x00'],
            "strings": [
                're_chunk_factory', 'via::', 'cWindow',
                'REType', 're::', '.mesh', '.mdf2',
                'motion_list', 'chain_API', 'Ropeway',
            ],
            "imports": ['d3d11.dll', 'dxgi.dll', 'XINPUT1_4.dll'],
            "file_exts": ['.pak', '.pfb'],
        },
        "godot": {
            "magic": [b'GDPC', b'GDRI', b'RSRC'],
            "strings": [
                'GodotEngine', 'Node3D', 'GDNative',
                'res://', 'user://', '.tscn', '.tres',
                'Control', 'Sprite', 'AnimationPlayer',
            ],
            "imports": ['libgodot-cpp', 'libgdnative'],
            "file_exts": ['.pck', '.tscn', '.tres'],
        },
        "unity": {
            "magic": [b'UnityFS', b'UnityRaw'],
            "strings": [
                'UnityEngine', 'MonoBehaviour', 'il2cpp',
                'GameObject', 'Transform', 'global-metadata',
                'Assembly-CSharp', 'PlayerSettings',
            ],
            "imports": ['UnityPlayer.dll', 'MonoBleedingEdge'],
            "file_exts": ['.assets', '.resource'],
        },
    }
    
    # 加密/Packer 特征
    ENCRYPTION_SIGNATURES = {
        "aes_ecb": {
            "strings": ['AES', 'rijndael', 'sbox'],
            "patterns": [],  # 启发式检测 16-byte aligned
        },
        "xor": {
            "strings": ['xor_encrypt', 'decrypt_buffer'],
            "patterns": [],
        },
        "upx": {
            "strings": ['UPX0', 'UPX1', 'UPX!'],
            "section_name": 'UPX',
        },
        "vmprotect": {
            "strings": ['.vmp0', '.vmp1', 'VMProtect'],
            "section_name": '.vmp',
        },
        "themida": {
            "strings": ['Themida', 'WinLicense'],
            "section_name": '.themida',
        },
    }
    
    def scan(self, context: Dict[str, Any] = None, config=None) -> Dict[str, Any]:
        """
        执行完整扫描
        
        Args:
            context: 上游 Agent 传入的上下文（预留）
            config: PipelineConfig (含 target_path)
        
        Returns:
            ScanResult dict
        """
        target_path = getattr(config, 'target_path', '') if config else ''
        t0 = datetime.now(timezone.utc)
        
        if not target_path or not os.path.exists(target_path):
            return {"error": f"File not found: {target_path}", "engine_type": "unknown"}
        
        file_size = os.path.getsize(target_path)
        sha256 = hashlib.sha256(open(target_path, 'rb').read()).hexdigest() if file_size < 100*1024*1024 else ""
        
        # CoT Step 1: 读取文件头
        with open(target_path, 'rb') as f:
            header = f.read(131072)  # 前128KB
        header_str = header.decode('latin-1', errors='ignore')
        
        # CoT Step 2: 引擎类型分类
        engine_type, confidence, matched = self._classify_engine(header, header_str)
        
        # CoT Step 3: 版本推断
        version = self._infer_version(engine_type, header_str)
        
        # CoT Step 4: 安全特征检测
        security = self._detect_security(header, header_str, target_path)
        
        # CoT Step 5: 提取关键字符串
        key_strings = self._extract_key_strings(header_str, max_strings=50)
        
        # CoT Step 6: 导入表分析
        import_dlls = self._extract_imports(header_str)
        
        # CoT Step 7: 统计
        section_count = self._count_sections(header_str)
        string_count = self._count_all_strings(header_str)
        
        elapsed = (datetime.now(timezone.utc) - t0).total_seconds() * 1000
        
        # 输出结构化结果
        result = {
            "engine_type": engine_type,
            "engine_version": version,
            "confidence": confidence,
            "file_size": file_size,
            "sha256": sha256,
            "section_count": section_count,
            "string_count": string_count,
            "import_count": len(import_dlls),
            "matched_patterns": matched,
            "import_dlls": import_dlls[:20],
            "detected_strings": key_strings[:30],
            "is_packed": security["is_packed"],
            "packer_type": security["packer_type"],
            "encryption_detected": security["encryption"],
            "anti_debug": security["anti_debug"],
            "obfuscation_level": security["obfuscation"],
            "scan_time_ms": elapsed,
            "token_estimate": self._estimate_tokens(file_size, len(matched)),
        }
        
        logger.info("Scan complete: %s → %s (%.1f%%)", 
                    os.path.basename(target_path), engine_type, confidence * 100)
        return result
    
    def _classify_engine(self, header: bytes, header_str: str) -> Tuple[str, float, List[str]]:
        """CoT Step 2: 引擎分类"""
        scores = {}
        
        for engine, sig in self.ENGINE_SIGNATURES.items():
            score = 0.0
            reasons = []
            
            # Magic bytes (35% 权重)
            for mb in sig["magic"]:
                if header[:len(mb)] == mb:
                    score += 0.35
                    reasons.append(f"magic:{mb.hex()}")
                    break
            
            # 字符串特征 (40% 权重)
            string_hits = 0
            for s in sig["strings"]:
                if s.encode('utf-8') in header or s.encode('latin-1') in header:
                    string_hits += 1
                    reasons.append(f"str:{s}")
            score += min(string_hits * 0.05, 0.40)
            
            # 导入表 (15% 权重)
            import_hits = sum(1 for imp in sig["imports"] if imp.lower() in header_str.lower())
            score += min(import_hits * 0.05, 0.15)
            
            # 文件扩展名 (10% 权重)
            file_hits = sum(1 for ext in sig["file_exts"] if ext in header_str.lower())
            score += min(file_hits * 0.03, 0.10)
            
            scores[engine] = (score, reasons)
        
        best = max(scores, key=lambda e: scores[e][0])
        confidence, reasons = scores[best]
        
        if confidence < 0.25:
            return "unknown", confidence, reasons
        
        return best, confidence, reasons
    
    def _infer_version(self, engine_type: str, header_str: str) -> Optional[str]:
        """CoT Step 3: 版本推断"""
        if engine_type == "unreal_engine":
            match = re.search(r'(?:UE|Unreal\s*)+\s*(\d+\.\d+(?:\.\d+)?)', header_str)
            if match:
                return match.group(1)
        elif engine_type == "godot":
            match = re.search(r'Godot\s*v?(\d+\.\d+(?:\.\d+)?)', header_str, re.IGNORECASE)
            if match:
                return match.group(1)
        elif engine_type == "unity":
            match = re.search(r'(\d{4}\.\d+\.\d+[abf]\d+)', header_str)
            if match:
                return match.group(1)
        return None
    
    def _detect_security(self, header: bytes, header_str: str, file_path: str) -> Dict[str, Any]:
        """CoT Step 4: 安全特征检测"""
        result = {
            "is_packed": False,
            "packer_type": None,
            "encryption": None,
            "anti_debug": False,
            "obfuscation": "none",
        }
        
        # Packer 检测
        for packer, sig in {
            "upx": ['UPX0', 'UPX1', 'UPX!'],
            "vmprotect": ['.vmp0', '.vmp1', 'VMProtect'],
            "themida": ['Themida', 'WinLicense', '.themida'],
            "aspack": ['.aspack', 'ASPack'],
        }.items():
            for s in sig:
                if s in header_str:
                    result["is_packed"] = True
                    result["packer_type"] = packer
                    result["obfuscation"] = "high"
                    break
        
        # 加密检测
        if b'KPKA' in header[:100] and not any(header[i] == 0 for i in range(32)):
            result["encryption"] = "aes_ecb"
        
        # 反调试检测
        anti_debug_patterns = [
            'IsDebuggerPresent', 'CheckRemoteDebuggerPresent',
            'NtQueryInformationProcess', 'OutputDebugString',
            'TLS_CALLBACK', 'BeingDebugged',
        ]
        for pattern in anti_debug_patterns:
            if pattern in header_str:
                result["anti_debug"] = True
                break
        
        # 混淆级别
        if not result["obfuscation"]:
            if len(re.findall(r'__imp_', header_str)) > 50:
                result["obfuscation"] = "medium"
            elif len(header_str) > 100000 and len(set(header_str[:1000])) > 500:
                result["obfuscation"] = "low"
        
        return result
    
    def _extract_key_strings(self, data: str, max_strings: int = 50) -> List[str]:
        """CoT Step 5: 提取关键字符串"""
        # 提取 4+ 字节的可打印 ASCII 字符串
        strings = re.findall(r'[A-Za-z_][A-Za-z0-9_]{2,40}', data)
        # 去重并保留有意义的
        seen = set()
        result = []
        for s in strings:
            if s not in seen and not s.isdigit() and len(s) > 3:
                seen.add(s)
                result.append(s)
                if len(result) >= max_strings:
                    break
        return result
    
    def _extract_imports(self, data: str) -> List[str]:
        """CoT Step 6: 提取导入 DLL"""
        imports = re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*\.dll)', data, re.IGNORECASE)
        return list(set(imports))
    
    def _count_sections(self, data: str) -> int:
        """统计 PE 节数量"""
        return len(re.findall(r'\.(text|data|rdata|bss|rsrc|reloc|idata|edata)', data))
    
    def _count_all_strings(self, data: str) -> int:
        """统计所有可打印字符串"""
        return len(re.findall(r'[A-Za-z_][A-Za-z0-9_]{2,}', data))
    
    def _estimate_tokens(self, file_size: int, match_count: int) -> int:
        """估算 Token 消耗"""
        base = 50000  # 基础扫描 token
        analysis = min(file_size // 1024 * 10, 300000)  # 每 KB 10 token，上限 30万
        return base + analysis + match_count * 5000


# 全局实例
scanner = BinaryScanner()
