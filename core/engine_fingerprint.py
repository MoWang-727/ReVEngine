"""
引擎指纹库 — 二进制特征识别 + 版本推断 + 知识图谱持久化

支持识别 5 大引擎：UE4/UE5、RE Engine、Godot、Unity、Source 2
通过 Magic Bytes、导入表、字符串特征、文件结构四维特征匹配引擎类型。
"""

import json
import hashlib
import struct
import re
import os
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timezone

import logging
logger = logging.getLogger(__name__)


class EngineType(Enum):
    UNKNOWN = "unknown"
    UE4 = "unreal_engine_4"
    UE5 = "unreal_engine_5"
    RE_ENGINE = "re_engine"
    GODOT = "godot"
    UNITY = "unity"
    SOURCE2 = "source_2"


@dataclass
class EngineSignature:
    """引擎特征签名"""
    engine: EngineType
    magic_bytes: List[bytes] = field(default_factory=list)       # 文件头魔数
    import_patterns: List[str] = field(default_factory=list)     # 导入表特征
    string_signatures: List[str] = field(default_factory=list)   # 字符串特征
    file_patterns: List[str] = field(default_factory=list)       # 文件结构特征
    registry_keys: List[str] = field(default_factory=list)       # 注册表键
    known_offsets: Dict[str, int] = field(default_factory=dict)  # 已知偏移
    confidence_threshold: float = 0.7


@dataclass
class EngineFingerprint:
    """引擎指纹匹配结果"""
    engine: EngineType
    version: Optional[str] = None
    confidence: float = 0.0
    matched_signatures: List[str] = field(default_factory=list)
    detected_encryption: Optional[str] = None  # AES/ECB/XOR 等
    file_count: int = 0
    total_size_mb: float = 0.0
    analysis_time_ms: float = 0.0
    raw_scan_output: Dict[str, Any] = field(default_factory=dict)


# ─── 引擎指纹数据库 ───────────────────────────────────────

ENGINE_SIGNATURES: Dict[EngineType, EngineSignature] = {
    EngineType.UE4: EngineSignature(
        engine=EngineType.UE4,
        magic_bytes=[
            b'\xc1\x83\x2a\x9e',  # .uasset
            b'\x00\x00\x00\x00\x00\x00\x00\x00',  # 零填充文件头
        ],
        import_patterns=[
            r'UE4Editor-', r'UnrealEngine', r'UObjectBase',
            r'FObjectInitializer', r'FName::',
        ],
        string_signatures=[
            'None', 'ByteProperty', 'IntProperty', 'FloatProperty',
            'BoolProperty', 'ObjectProperty', 'NameProperty',
            'StructProperty', 'ArrayProperty', 'MapProperty',
            '/Script/', '/Game/', 'BlueprintGeneratedClass',
        ],
        file_patterns=[
            r'\.uasset$', r'\.uexp$', r'\.ubulk$', r'\.pak$',
            r'\.umap$', r'\.uplugin$',
        ],
        known_offsets={
            'GNames': 0x0,   # 各版本不同
            'GObjects': 0x0,
            'GWorld': 0x0,
        },
    ),
    EngineType.UE5: EngineSignature(
        engine=EngineType.UE5,
        magic_bytes=[
            b'\xc1\x83\x2a\x9e',  # UE5 与 UE4 共用 .uasset 魔数
        ],
        import_patterns=[
            r'UE5Editor-', r'UnrealEngine5', r'FNiagara',
            r'Nanite', r'Lumen', r'FMassEntity',
            r'EnhancedInput', r'GameplayAbilitySystem',
        ],
        string_signatures=[
            'Nanite', 'Lumen', 'EnhancedInput',
            'GameFeatureData', 'ModularGameplay',
            'WorldPartition', 'DataLayer',
        ],
        file_patterns=[
            r'\.uasset$', r'\.uexp$', r'\.ubulk$',
            r'\.umap$', r'\.ofpa$',  # OFPA = One File Per Actor
        ],
    ),
    EngineType.RE_ENGINE: EngineSignature(
        engine=EngineType.RE_ENGINE,
        magic_bytes=[
            b'KPKA',     # RE Engine PAK 文件头
            b'\x00\x00\x00\x00\x00\x01',  # 版本标记
        ],
        import_patterns=[
            r're_chunk_factory', r'REEngine', r'MTFramework',
            r'cWindow', r're::', r'via::',
        ],
        string_signatures=[
            '.mesh', '.mdf2', '.tex', '.pfb',
            're_chunk_', 'REType', 'REObject',
            'motion_list', 'chain_API',
        ],
        file_patterns=[
            r'\.pak$', r'\.pfb\.\d+$', r'\.mdf2\.\d+$',
        ],
        known_offsets={
            'pak_header': 0x0,
            'file_table': 0x18,  # 取决于加密类型
        },
    ),
    EngineType.GODOT: EngineSignature(
        engine=EngineType.GODOT,
        magic_bytes=[
            b'GDPC',      # Godot PCK 文件头
            b'GDRI',      # Godot Resource
            b'RSRC',      # Godot 3.x Resource
        ],
        import_patterns=[
            r'godot-cpp', r'GDNative', r'GDExtension',
            r'godot::', r'ObjectDB',
        ],
        string_signatures=[
            'res://', 'user://', '.tscn', '.tres',
            '.gd', 'Node', 'Node2D', 'Node3D',
            'Control', 'Sprite', 'AnimatedSprite',
        ],
        file_patterns=[
            r'\.pck$', r'\.tscn$', r'\.tres$',
            r'\.gd$', r'\.import$',
        ],
    ),
    EngineType.UNITY: EngineSignature(
        engine=EngineType.UNITY,
        magic_bytes=[
            b'UnityFS',   # Unity Asset Bundle
            b'UnityRaw',
            b'\x00\x00\x00\x00\x00\x00\x00\x00',  # global-metadata
        ],
        import_patterns=[
            r'UnityEngine', r'MonoBehaviour', r'GameObject',
            r'il2cpp', r'Assembly-CSharp',
        ],
        string_signatures=[
            'global-metadata.dat', 'level0', 'level1',
            'sharedassets', 'resources.assets',
            'MonoManager', 'PlayerSettings',
        ],
        file_patterns=[
            r'global-metadata\.dat$', r'\.assets$',
            r'\.resource$', r'_Data/', r'Managed/',
        ],
    ),
    EngineType.SOURCE2: EngineSignature(
        engine=EngineType.SOURCE2,
        magic_bytes=[
            b'VBKV',      # Valve Binary KeyValues
            b'LZMA',      # LZMA 压缩
        ],
        import_patterns=[
            r'source2', r'v8::', r'CSource2',
            r'CGameRules', r'CCitadel',
        ],
        string_signatures=[
            '.vpk', '.vmdl', '.vmat', '.vmap',
            '.vpcf', '.vsnd', '.vtex',
        ],
        file_patterns=[
            r'\.vpk$', r'_dir\.vpk$',
        ],
    ),
}


class EngineFingerprinter:
    """引擎指纹识别器 — 四维特征匹配"""
    
    def __init__(self):
        self._signatures = ENGINE_SIGNATURES
        self._analysis_cache: Dict[str, EngineFingerprint] = {}
        
    def identify(self, file_path: str) -> EngineFingerprint:
        """识别文件的引擎类型"""
        cache_key = hashlib.md5(file_path.encode()).hexdigest()
        if cache_key in self._analysis_cache:
            return self._analysis_cache[cache_key]
        
        t0 = datetime.now(timezone.utc)
        
        # 读取文件头 64KB 足够
        try:
            with open(file_path, 'rb') as f:
                header = f.read(65536)
            file_size = os.path.getsize(file_path)
        except (IOError, OSError) as e:
            return EngineFingerprint(
                engine=EngineType.UNKNOWN,
                raw_scan_output={"error": str(e)}
            )
        
        # 特征匹配
        scores: Dict[EngineType, Tuple[float, List[str]]] = {}
        
        for engine, sig in self._signatures.items():
            matched_reasons = []
            
            # 1. Magic Bytes 匹配 (权重 0.35)
            magic_score = 0.0
            for mb in sig.magic_bytes:
                if header[:len(mb)] == mb:
                    magic_score = max(magic_score, 0.35)
                    matched_reasons.append(f"magic:{mb.hex()}")
            
            # 2. 导入表字符串匹配 (权重 0.25)
            import_score = 0.0
            header_str = header.decode('latin-1', errors='ignore')
            for pattern in sig.import_patterns:
                if re.search(pattern, header_str, re.IGNORECASE):
                    import_score += 0.05
                    matched_reasons.append(f"import:{pattern[:30]}")
            import_score = min(import_score, 0.25)
            
            # 3. 字符串特征匹配 (权重 0.25)
            string_score = 0.0
            for sig_str in sig.string_signatures:
                if sig_str.encode('utf-8') in header or sig_str.encode('latin-1') in header:
                    string_score += 0.03
                    matched_reasons.append(f"string:{sig_str}")
            string_score = min(string_score, 0.25)
            
            # 4. 文件结构匹配 (权重 0.15)
            pattern_score = 0.0
            file_name = os.path.basename(file_path)
            for pattern in sig.file_patterns:
                if re.search(pattern, file_name, re.IGNORECASE):
                    pattern_score += 0.05
                    matched_reasons.append(f"file:{pattern}")
            pattern_score = min(pattern_score, 0.15)
            
            total = magic_score + import_score + string_score + pattern_score
            scores[engine] = (total, matched_reasons)
        
        # 找最高分
        best_engine = max(scores, key=lambda e: scores[e][0])
        best_score, matched = scores[best_engine]
        
        # 检测加密
        encryption = self._detect_encryption(header)
        
        # 推断版本
        version = self._infer_version(best_engine, header)
        
        elapsed = (datetime.now(timezone.utc) - t0).total_seconds() * 1000
        
        fingerprint = EngineFingerprint(
            engine=best_engine if best_score >= self._signatures[best_engine].confidence_threshold else EngineType.UNKNOWN,
            version=version,
            confidence=best_score,
            matched_signatures=matched,
            detected_encryption=encryption,
            total_size_mb=file_size / (1024 * 1024),
            analysis_time_ms=elapsed,
            raw_scan_output={
                "all_scores": {e.value: scores[e][0] for e in scores},
                "file_size": file_size,
            }
        )
        
        self._analysis_cache[cache_key] = fingerprint
        return fingerprint
    
    def _detect_encryption(self, header: bytes) -> Optional[str]:
        """检测加密类型"""
        # AES-ECB: 16-byte aligned blocks, 常见于 RE Engine
        if len(header) >= 64 and all(header[i*16:(i+1)*16].count(0) < 8 for i in range(4)):
            # 简单启发式：非零分布均匀可能是 ECB
            pass
        
        # XOR: 检查简单的单字节 XOR 模式
        for xor_key in range(1, 256):
            decrypted = bytes(b ^ xor_key for b in header[:32])
            if decrypted.startswith(b'KPKA') or decrypted.startswith(b'GDPC'):
                return f"XOR({xor_key:#04x})"
        
        # PKCS7 padding 检测
        if header[-16] == header[-1] and 1 <= header[-1] <= 16:
            return "AES-CBC-PKCS7"
        
        # 无加密特征
        if header[:4] in (b'KPKA', b'GDPC', b'GDRI', b'Unity', b'\xc1\x83\x2a\x9e'):
            return None
        
        return "unknown"
    
    def _infer_version(self, engine: EngineType, header: bytes) -> Optional[str]:
        """推断引擎版本"""
        header_str = header.decode('latin-1', errors='ignore')
        
        if engine in (EngineType.UE4, EngineType.UE5):
            # 搜索 UE 版本模式: 4.27, 5.0, 5.3
            match = re.search(r'(4\.\d+|5\.\d+)(?!\.\d)', header_str)
            if match:
                return match.group(1)
        elif engine == EngineType.GODOT:
            match = re.search(r'Godot\s*v?(\d+\.\d+\.\d+)', header_str, re.IGNORECASE)
            if match:
                return match.group(1)
        elif engine == EngineType.UNITY:
            match = re.search(r'(\d{4}\.\d+\.\d+[abf]\d+)', header_str)
            if match:
                return match.group(1)
        
        return None
    
    def scan_directory(self, directory: str) -> List[EngineFingerprint]:
        """递归扫描目录，识别所有文件"""
        results = []
        for root, dirs, files in os.walk(directory):
            for f in files:
                fp = self.identify(os.path.join(root, f))
                if fp.confidence > 0.5:
                    results.append(fp)
        return results
    
    def export_knowledge(self) -> Dict[str, Any]:
        """导出知识图谱数据"""
        return {
            "signatures": {
                e.value: {
                    "magic_bytes": [mb.hex() for mb in sig.magic_bytes],
                    "import_patterns": sig.import_patterns,
                    "string_signatures": sig.string_signatures,
                    "file_patterns": sig.file_patterns,
                }
                for e, sig in self._signatures.items()
            },
            "cache_hits": len(self._analysis_cache),
            "engines_supported": len(self._signatures),
        }
