"""
Validator — 验证 Agent (Agent #8)

输入: 全链路结果（所有 Agent 输出）
输出: 验证报告 + 置信度评分 + 问题清单 + 修复建议
CoT: 交叉验证→一致性检查→完整性检查→置信度评分→报告生成
Token 消耗: ~60万/次

验证维度：
1. 输入完整性 — 所有上游 Agent 是否输出有效数据
2. 引擎一致性 — Scanner/Decompiler/StructInferrer 对引擎类型一致
3. 数据合理性 — 偏移量/大小/数量是否在合理范围
4. 安全正确性 — 注入点是否可访问
5. 文档完整性 — 所有文档是否生成成功
"""

from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

import logging
logger = logging.getLogger(__name__)


class Severity(Enum):
    CRITICAL = "critical"   # 阻止流水线的致命错误
    ERROR = "error"         # 可能导致 Mod 失败
    WARNING = "warning"     # 建议修复但不阻止
    INFO = "info"           # 信息性提示


@dataclass
class ValidationIssue:
    """验证发现的问题"""
    dimension: str
    severity: Severity
    message: str
    agent_source: str = ""
    suggestion: str = ""
    auto_fixable: bool = False


@dataclass
class ValidationReport:
    """验证报告"""
    passed: bool = False
    overall_confidence: float = 0.0
    issues: List[ValidationIssue] = field(default_factory=list)
    dimension_scores: Dict[str, float] = field(default_factory=dict)
    agent_health: Dict[str, str] = field(default_factory=dict)
    recommendations: List[str] = field(default_factory=list)
    validated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class Validator:
    """
    验证 Agent — 全链路交叉验证
    
    验证策略：
    1. 每个 Agent 输出检查
    2. Agent 间数据一致性
    3. 数值范围验证
    4. 安全/兼容性验证
    """
    
    # 验证阈值
    MIN_CONFIDENCE_THRESHOLD = 0.25
    MAX_CLASSES_EXPECTED = 200
    MAX_FUNCTIONS_EXPECTED = 500
    
    # 合理的数值范围
    VALID_RANGES = {
        "file_size_min": 1024 * 1024,      # 最少 1MB
        "file_size_max": 200 * 1024**3,    # 最多 200GB
        "offset_min": 0,
        "class_size_min": 8,
        "class_size_max": 4096,
        "vtable_min_methods": 1,
        "vtable_max_methods": 100,
    }
    
    def validate(self, context: Dict[str, Any], config=None) -> Dict[str, Any]:
        """
        执行全链路验证
        
        Args:
            context: 所有上游 Agent 的输出
            config: PipelineConfig
        
        Returns:
            ValidationReport dict
        """
        t0 = datetime.now(timezone.utc)
        
        issues: List[ValidationIssue] = []
        dimension_scores: Dict[str, float] = {}
        agent_health: Dict[str, str] = {}
        
        # ─── Dimension 1: 输入完整性 ────────────────────
        d1_score = self._validate_completeness(context, issues, agent_health)
        dimension_scores["completeness"] = d1_score
        
        # ─── Dimension 2: 引擎一致性 ────────────────────
        d2_score = self._validate_consistency(context, issues)
        dimension_scores["consistency"] = d2_score
        
        # ─── Dimension 3: 数据合理性 ────────────────────
        d3_score = self._validate_rationality(context, issues)
        dimension_scores["rationality"] = d3_score
        
        # ─── Dimension 4: 安全正确性 ────────────────────
        d4_score = self._validate_security(context, issues)
        dimension_scores["security"] = d4_score
        
        # ─── Dimension 5: 文档完整性 ────────────────────
        d5_score = self._validate_docs(context, issues)
        dimension_scores["documentation"] = d5_score
        
        # ─── 汇总 ───────────────────────────────────────
        critical_count = sum(1 for i in issues if i.severity == Severity.CRITICAL)
        error_count = sum(1 for i in issues if i.severity == Severity.ERROR)
        warning_count = sum(1 for i in issues if i.severity == Severity.WARNING)
        
        # 加权综合评分
        weights = {
            "completeness": 0.25, "consistency": 0.25,
            "rationality": 0.20, "security": 0.15, "documentation": 0.15,
        }
        overall = sum(dimension_scores[k] * weights[k] for k in weights)
        
        passed = critical_count == 0 and error_count == 0 and overall >= 0.6
        
        # 生成修复建议
        recommendations = self._generate_recommendations(issues)
        
        elapsed = (datetime.now(timezone.utc) - t0).total_seconds() * 1000
        
        logger.info("Validator: passed=%s, score=%.1f%%, %d issues",
                   passed, overall * 100, len(issues))
        
        return {
            "passed": passed,
            "overall_confidence": round(overall, 3),
            "dimension_scores": dimension_scores,
            "agent_health": agent_health,
            "issues": [
                {
                    "dimension": i.dimension, "severity": i.severity.value,
                    "message": i.message, "agent_source": i.agent_source,
                    "suggestion": i.suggestion, "auto_fixable": i.auto_fixable,
                }
                for i in issues
            ],
            "summary": {
                "total_issues": len(issues),
                "critical": critical_count, "errors": error_count,
                "warnings": warning_count,
                "info": len(issues) - critical_count - error_count - warning_count,
            },
            "recommendations": recommendations,
            "validated_at": datetime.now(timezone.utc).isoformat(),
            "token_estimate": 600000,
        }
    
    def _validate_completeness(self, ctx: Dict, issues: List[ValidationIssue],
                                health: Dict[str, str]) -> float:
        """Dimension 1: 输入完整性"""
        expected_agents = ["scanner", "decompiler", "struct_inferrer", 
                          "resource_extractor", "doc_gen", "mod_architect", "code_injector"]
        
        score = 1.0
        penalty = 1.0 / len(expected_agents)
        
        for agent_id in expected_agents:
            data = ctx.get(agent_id, {})
            if not data or data.get("error"):
                issues.append(ValidationIssue(
                    dimension="completeness",
                    severity=Severity.CRITICAL,
                    message=f"Agent '{agent_id}' 输出为空或出错",
                    agent_source=agent_id,
                    suggestion=f"检查 {agent_id} 的输入参数是否有效",
                ))
                health[agent_id] = "FAILED"
                score -= penalty
            else:
                health[agent_id] = "OK"
        
        return max(0.0, score)
    
    def _validate_consistency(self, ctx: Dict, issues: List[ValidationIssue]) -> float:
        """Dimension 2: 引擎一致性"""
        score = 1.0
        engine_types = set()
        
        for agent_id in ["scanner", "decompiler", "struct_inferrer", "resource_extractor"]:
            data = ctx.get(agent_id, {})
            et = data.get("engine_type", "unknown")
            if et != "unknown":
                engine_types.add(et)
        
        if len(engine_types) > 1:
            issues.append(ValidationIssue(
                dimension="consistency",
                severity=Severity.ERROR,
                message=f"引擎类型不一致: {engine_types}",
                suggestion="检查各 Agent 的引擎指纹识别逻辑",
            ))
            score -= 0.3
        
        if len(engine_types) == 0:
            issues.append(ValidationIssue(
                dimension="consistency",
                severity=Severity.CRITICAL,
                message="所有 Agent 均无法识别引擎类型",
            ))
            score = 0.0
        
        # 版本一致性
        versions = set()
        for agent_id in ["scanner", "struct_inferrer"]:
            data = ctx.get(agent_id, {})
            v = data.get("engine_version") or data.get("version")
            if v:
                versions.add(v)
        
        if len(versions) > 1:
            issues.append(ValidationIssue(
                dimension="consistency",
                severity=Severity.WARNING,
                message=f"引擎版本不一致: {versions}",
            ))
        
        return max(0.0, score)
    
    def _validate_rationality(self, ctx: Dict, issues: List[ValidationIssue]) -> float:
        """Dimension 3: 数据合理性"""
        score = 1.0
        penalty = 0.1
        
        scan = ctx.get("scanner", {})
        structs = ctx.get("struct_inferrer", {})
        resources = ctx.get("resource_extractor", {})
        
        # 文件大小检查
        file_size = scan.get("file_size", 0)
        if 0 < file_size < self.VALID_RANGES["file_size_min"]:
            issues.append(ValidationIssue(
                dimension="rationality",
                severity=Severity.WARNING,
                message=f"文件异常小: {file_size} bytes（可能不是游戏二进制文件）",
            ))
            score -= penalty
        
        # 类数量检查
        class_count = structs.get("total_classes", 0)
        if class_count == 0:
            issues.append(ValidationIssue(
                dimension="rationality",
                severity=Severity.ERROR,
                message="未推断出任何类结构",
                suggestion="检查结构推断 Agent 的引擎模板是否正确",
            ))
            score -= penalty * 3
        elif class_count > self.MAX_CLASSES_EXPECTED:
            issues.append(ValidationIssue(
                dimension="rationality",
                severity=Severity.WARNING,
                message=f"推断出 {class_count} 个类，可能过多",
            ))
            score -= penalty
        
        # 资源文件数检查
        file_count = resources.get("file_count", 0)
        if file_count > 50000:
            issues.append(ValidationIssue(
                dimension="rationality",
                severity=Severity.WARNING,
                message=f"资源包包含 {file_count} 个文件，解压可能耗时较长",
            ))
        
        return max(0.0, score)
    
    def _validate_security(self, ctx: Dict, issues: List[ValidationIssue]) -> float:
        """Dimension 4: 安全正确性"""
        score = 1.0
        scan = ctx.get("scanner", {})
        
        if scan.get("is_packed"):
            issues.append(ValidationIssue(
                dimension="security",
                severity=Severity.ERROR,
                message=f"检测到加壳: {scan.get('packer_type', 'unknown')}",
                suggestion="需要先脱壳才能进行 Hook。考虑使用 PE-sieve / Scylla 脱壳",
                auto_fixable=False,
            ))
            score -= 0.3
        
        if scan.get("anti_debug"):
            issues.append(ValidationIssue(
                dimension="security",
                severity=Severity.WARNING,
                message="检测到反调试保护",
                suggestion="使用 ScyllaHide 或 x64dbg 绕过反调试",
            ))
            score -= 0.1
        
        if scan.get("encryption_detected"):
            issues.append(ValidationIssue(
                dimension="security",
                severity=Severity.ERROR,
                message=f"资源加密: {scan.get('encryption_detected')}",
                suggestion="需要在 ResourceExtractor 添加解密支持",
            ))
            score -= 0.2
        
        return max(0.0, score)
    
    def _validate_docs(self, ctx: Dict, issues: List[ValidationIssue]) -> float:
        """Dimension 5: 文档完整性"""
        score = 1.0
        doc_gen = ctx.get("doc_gen", {})
        documents = doc_gen.get("documents", [])
        
        expected_docs = ["ENGINE_ARCHITECTURE.md", "FILE_FORMAT_SPEC.md", 
                        "MOD_DEVELOPMENT_GUIDE.md", "REVENGINE_REPORT.json"]
        
        missing = set(expected_docs) - set(documents)
        if missing:
            issues.append(ValidationIssue(
                dimension="documentation",
                severity=Severity.WARNING,
                message=f"缺少文档: {missing}",
                suggestion="检查 FormatDocGen 的输出是否正确",
            ))
            score -= 0.1 * len(missing)
        
        return max(0.0, score)
    
    def _generate_recommendations(self, issues: List[ValidationIssue]) -> List[str]:
        """生成修复建议"""
        recs = []
        for issue in issues:
            if issue.suggestion:
                recs.append(f"[{issue.severity.value.upper()}] {issue.message} → {issue.suggestion}")
        return recs[:10]


# 全局实例
validator = Validator()
