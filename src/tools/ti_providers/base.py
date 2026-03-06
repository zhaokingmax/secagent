"""
威胁情报提供者基类

定义统一的接口，供不同TIP平台实现
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class Verdict(str, Enum):
    """威胁判定结果"""
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    UNKNOWN = "unknown"


@dataclass
class TIResult:
    """
    威胁情报查询结果 — 统一数据模型

    聚合多源情报后的标准化输出
    """
    # 查询信息
    indicator: str                      # 查询的IOC
    indicator_type: str                 # ip / domain / hash / url

    # 判定结果
    verdict: Verdict = Verdict.UNKNOWN
    confidence: float = 0.0             # 0.0 - 1.0

    # 威胁详情
    threat_types: List[str] = field(default_factory=list)  # malware, c2, phishing, etc.
    malware_families: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    # 情报来源
    sources: List[str] = field(default_factory=list)
    first_seen: Optional[str] = None    # ISO日期
    last_seen: Optional[str] = None

    # 关联信息
    related_iocs: List[Dict[str, str]] = field(default_factory=list)
    references: List[str] = field(default_factory=list)

    # 原始响应 (供调试)
    raw_data: Dict[str, Any] = field(default_factory=dict)

    # 元数据
    query_time: str = ""
    provider_name: str = ""

    def to_summary(self) -> str:
        """生成简要摘要供LLM理解"""
        verdict_emoji = {
            Verdict.MALICIOUS: "🔴",
            Verdict.SUSPICIOUS: "🟡",
            Verdict.CLEAN: "🟢",
            Verdict.UNKNOWN: "⚪",
        }

        lines = [
            f"{verdict_emoji.get(self.verdict, '⚪')} **{self.verdict.value.upper()}** (置信度: {self.confidence:.0%})",
            f"- 指标: {self.indicator} ({self.indicator_type})",
            f"- 来源: {', '.join(self.sources) or 'N/A'}",
        ]

        if self.threat_types:
            lines.append(f"- 威胁类型: {', '.join(self.threat_types)}")
        if self.malware_families:
            lines.append(f"- 恶意软件家族: {', '.join(self.malware_families)}")
        if self.tags:
            lines.append(f"- 标签: {', '.join(self.tags[:5])}")
        if self.references:
            lines.append(f"- 参考链接: {self.references[0]}")

        return "\n".join(lines)


class TIProvider(ABC):
    """
    威胁情报提供者基类

    所有TIP平台需要实现此接口
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """提供者名称"""
        pass

    @property
    def supported_types(self) -> List[str]:
        """支持的指标类型: ip, domain, hash, url"""
        return ["ip", "domain", "hash", "url"]

    @abstractmethod
    def query_ip(self, ip: str) -> TIResult:
        """查询IP地址"""
        pass

    @abstractmethod
    def query_domain(self, domain: str) -> TIResult:
        """查询域名"""
        pass

    @abstractmethod
    def query_hash(self, file_hash: str) -> TIResult:
        """查询文件哈希 (MD5/SHA1/SHA256)"""
        pass

    def query(self, indicator: str, indicator_type: str = None) -> TIResult:
        """
        通用查询入口

        Args:
            indicator: 要查询的指标
            indicator_type: 指标类型，不提供则自动检测

        Returns:
            TIResult
        """
        # 自动检测类型
        if indicator_type is None:
            indicator_type = self._detect_type(indicator)

        if indicator_type == "ip":
            return self.query_ip(indicator)
        elif indicator_type == "domain":
            return self.query_domain(indicator)
        elif indicator_type == "hash":
            return self.query_hash(indicator)
        else:
            return TIResult(
                indicator=indicator,
                indicator_type=indicator_type or "unknown",
                verdict=Verdict.UNKNOWN,
                provider_name=self.name,
                query_time=datetime.utcnow().isoformat(),
            )

    def _detect_type(self, indicator: str) -> str:
        """自动检测指标类型"""
        import re

        # IP地址 (IPv4)
        ip_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
        if re.match(ip_pattern, indicator):
            return "ip"

        # 文件哈希
        if re.match(r"^[a-fA-F0-9]{32}$", indicator):
            return "hash"  # MD5
        if re.match(r"^[a-fA-F0-9]{40}$", indicator):
            return "hash"  # SHA1
        if re.match(r"^[a-fA-F0-9]{64}$", indicator):
            return "hash"  # SHA256

        # URL
        if indicator.startswith("http://") or indicator.startswith("https://"):
            return "url"

        # 默认认为是域名
        return "domain"