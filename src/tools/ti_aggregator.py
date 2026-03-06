"""
威胁情报聚合工具 — 供CrewAI Agent调用的统一查询接口

特点:
1. 聚合多源情报 (AlienVault OTX + AbuseIPDB)
2. Agent运行时动态调用，而非预处理注入
3. 返回结构化结果供LLM理解
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from crewai.tools import tool

from src.core.logger import get_logger
from src.tools.ti_providers.base import TIResult, Verdict
from src.tools.ti_providers.alienvault import AlienVaultProvider
from src.tools.ti_providers.abuseipdb import AbuseIPDBProvider

logger = get_logger("threat_agent.tools.ti_aggregator")

# 全局提供商实例 (延迟初始化)
_providers: List = []
_initialized = False


def _init_providers():
    """初始化TI提供商"""
    global _providers, _initialized

    if _initialized:
        return

    # AlienVault OTX (无需API Key也可以使用)
    otx_key = os.environ.get("OTX_API_KEY", "")
    _providers.append(AlienVaultProvider(otx_key))

    # AbuseIPDB (需要API Key)
    abuseipdb_key = os.environ.get("ABUSEIPDB_API_KEY", "")
    if abuseipdb_key:
        _providers.append(AbuseIPDBProvider(abuseipdb_key))

    _initialized = True
    logger.info(f"TI providers initialized: {[p.name for p in _providers]}")


def _aggregate_results(indicator: str, results: List[TIResult]) -> Dict[str, Any]:
    """
    聚合多源情报结果

    策略:
    - 任一源判定为恶意 → 恶意
    - 多源判定为可疑 → 恶意
    - 置信度加权平均
    """
    if not results:
        return {
            "indicator": indicator,
            "verdict": "unknown",
            "confidence": 0.0,
            "sources_queried": [],
            "summary": "No threat intelligence available",
        }

    # 收集判定
    verdicts = [r.verdict for r in results]
    has_malicious = Verdict.MALICIOUS in verdicts
    suspicious_count = verdicts.count(Verdict.SUSPICIOUS)
    has_clean = Verdict.CLEAN in verdicts

    # 综合判定
    if has_malicious:
        final_verdict = "malicious"
        final_confidence = max(r.confidence for r in results if r.verdict == Verdict.MALICIOUS)
    elif suspicious_count >= 2:
        final_verdict = "malicious"
        final_confidence = sum(r.confidence for r in results) / len(results) * 1.2
    elif suspicious_count == 1:
        final_verdict = "suspicious"
        final_confidence = sum(r.confidence for r in results) / len(results)
    elif has_clean:
        final_verdict = "clean"
        final_confidence = 0.7
    else:
        final_verdict = "unknown"
        final_confidence = sum(r.confidence for r in results) / len(results)

    final_confidence = min(1.0, final_confidence)

    # 合并标签和威胁类型
    all_tags = set()
    all_threat_types = set()
    all_malware_families = set()
    all_references = []
    raw_details = []

    for r in results:
        all_tags.update(r.tags)
        all_threat_types.update(r.threat_types)
        all_malware_families.update(r.malware_families)
        all_references.extend(r.references[:2])
        raw_details.append({
            "source": r.provider_name,
            "verdict": r.verdict.value,
            "confidence": r.confidence,
            "tags": r.tags[:3],
        })

    # 生成摘要
    verdict_emoji = {"malicious": "🔴", "suspicious": "🟡", "clean": "🟢", "unknown": "⚪"}
    summary_lines = [
        f"{verdict_emoji.get(final_verdict, '⚪')} **{final_verdict.upper()}** (置信度: {final_confidence:.0%})",
        f"- 查询指标: {indicator}",
        f"- 数据源: {', '.join(r.provider_name for r in results)}",
    ]

    if all_threat_types:
        summary_lines.append(f"- 威胁类型: {', '.join(list(all_threat_types)[:5])}")
    if all_tags:
        summary_lines.append(f"- 相关标签: {', '.join(list(all_tags)[:5])}")
    if all_malware_families:
        summary_lines.append(f"- 恶意软件家族: {', '.join(list(all_malware_families)[:3])}")

    return {
        "indicator": indicator,
        "verdict": final_verdict,
        "confidence": round(final_confidence, 2),
        "sources_queried": [r.provider_name for r in results],
        "threat_types": list(all_threat_types),
        "tags": list(all_tags)[:10],
        "malware_families": list(all_malware_families),
        "references": all_references[:3],
        "raw_details": raw_details,
        "summary": "\n".join(summary_lines),
        "query_time": datetime.now(timezone.utc).isoformat(),
    }


@tool("威胁情报查询")
def ti_lookup(indicator: str) -> str:
    """
    查询IOC(IP/域名/Hash)的威胁情报。

    此工具会:
    1. 自动识别指标类型 (IP/域名/哈希)
    2. 聚合多源威胁情报 (AlienVault OTX, AbuseIPDB)
    3. 返回综合判定结果

    **重要**: 对于每个可疑IP、域名或文件哈希，都应该调用此工具获取情报。

    Args:
        indicator: 需要查询的IOC指标(IP地址、域名或文件Hash)

    Returns:
        JSON格式的情报查询结果，包含verdict、confidence、threat_types等
    """
    logger.info(f"[TI Tool] Agent querying: {indicator}")

    _init_providers()

    results: List[TIResult] = []
    indicator_type = None

    for provider in _providers:
        try:
            result = provider.query(indicator, indicator_type)
            if result.verdict != Verdict.UNKNOWN or result.threat_types or result.tags:
                results.append(result)
                logger.info(
                    f"[TI Tool] {provider.name}: {result.verdict.value}, "
                    f"confidence={result.confidence:.2f}"
                )
        except Exception as e:
            logger.warning(f"[TI Tool] {provider.name} failed: {e}")

    aggregated = _aggregate_results(indicator, results)

    logger.info(
        f"[TI Tool] Final result for {indicator}: {aggregated['verdict']}, "
        f"confidence={aggregated['confidence']}"
    )

    return json.dumps(aggregated, ensure_ascii=False, indent=2)


@tool("威胁情报批量查询")
def ti_batch_lookup(indicators: str) -> str:
    """
    批量查询多个IOC的威胁情报。

    Args:
        indicators: 逗号分隔的IOC列表 (如 "1.2.3.4, evil.com, abc123hash")

    Returns:
        JSON格式的批量查询结果
    """
    logger.info(f"[TI Tool] Batch query: {indicators[:50]}...")

    ioc_list = [i.strip() for i in indicators.split(",") if i.strip()]

    if not ioc_list:
        return json.dumps({"error": "No valid indicators provided"})

    results = []
    for ioc in ioc_list[:5]:  # 限制5个避免超时
        result_json = ti_lookup(ioc)
        result = json.loads(result_json)
        results.append(result)

    return json.dumps({
        "total_queried": len(results),
        "results": results,
        "query_time": datetime.now(timezone.utc).isoformat(),
    }, ensure_ascii=False, indent=2)


# 导出工具供Agent使用
__all__ = ["ti_lookup", "ti_batch_lookup"]