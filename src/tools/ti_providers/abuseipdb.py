"""
AbuseIPDB 威胁情报提供者

免费API: 1000次/天

API文档: https://docs.abuseipdb.com/
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any, Dict, Optional

import httpx

from src.core.logger import get_logger
from src.tools.ti_providers.base import TIProvider, TIResult, Verdict

logger = get_logger("threat_agent.ti.abuseipdb")


class AbuseIPDBProvider(TIProvider):
    """
    AbuseIPDB 威胁情报提供者

    特点:
    - 专注IP信誉查询
    - 免费额度: 1000次/天
    - 提供Abuse Confidence Score (0-100)
    - 社区报告的恶意IP数据库
    """

    BASE_URL = "https://api.abuseipdb.com/api/v2"

    def __init__(self, api_key: Optional[str] = None):
        """
        初始化

        Args:
            api_key: AbuseIPDB API Key (必需)
        """
        self.api_key = api_key or os.environ.get("ABUSEIPDB_API_KEY", "")
        self.headers = {
            "Key": self.api_key,
            "Accept": "application/json",
        } if self.api_key else {}

    @property
    def name(self) -> str:
        return "AbuseIPDB"

    @property
    def supported_types(self) -> list:
        return ["ip"]  # AbuseIPDB仅支持IP查询

    def query_ip(self, ip: str) -> TIResult:
        """查询IP信誉"""
        if not self.api_key:
            logger.warning("AbuseIPDB API key not configured")
            return TIResult(
                indicator=ip,
                indicator_type="ip",
                verdict=Verdict.UNKNOWN,
                provider_name=self.name,
                query_time=datetime.utcnow().isoformat(),
            )

        url = f"{self.BASE_URL}/check"
        params = {
            "ipAddress": ip,
            "maxAgeInDays": 30,
            "verbose": True,
        }

        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.get(url, params=params, headers=self.headers)
                resp.raise_for_status()
                data = resp.json()

            return self._parse_result(ip, data)

        except httpx.HTTPError as e:
            logger.warning(f"AbuseIPDB query failed for IP {ip}: {e}")
            return TIResult(
                indicator=ip,
                indicator_type="ip",
                verdict=Verdict.UNKNOWN,
                provider_name=self.name,
                query_time=datetime.utcnow().isoformat(),
            )

    def query_domain(self, domain: str) -> TIResult:
        """AbuseIPDB不支持域名查询"""
        return TIResult(
            indicator=domain,
            indicator_type="domain",
            verdict=Verdict.UNKNOWN,
            provider_name=self.name,
            query_time=datetime.utcnow().isoformat(),
        )

    def query_hash(self, file_hash: str) -> TIResult:
        """AbuseIPDB不支持哈希查询"""
        return TIResult(
            indicator=file_hash,
            indicator_type="hash",
            verdict=Verdict.UNKNOWN,
            provider_name=self.name,
            query_time=datetime.utcnow().isoformat(),
        )

    def _parse_result(self, ip: str, data: Dict[str, Any]) -> TIResult:
        """解析AbuseIPDB结果"""
        info = data.get("data", {})

        # Abuse Confidence Score (0-100)
        abuse_score = info.get("abuseConfidenceScore", 0)

        # 判定逻辑
        if abuse_score >= 75:
            verdict = Verdict.MALICIOUS
            confidence = abuse_score / 100
        elif abuse_score >= 25:
            verdict = Verdict.SUSPICIOUS
            confidence = 0.4 + (abuse_score - 25) / 100
        elif abuse_score > 0:
            verdict = Verdict.SUSPICIOUS
            confidence = 0.3
        else:
            verdict = Verdict.CLEAN
            confidence = 0.7  # 0分表示干净

        # 威胁类型
        threat_types = []
        if info.get("isTor"):
            threat_types.append("tor_exit_node")
        if info.get("usageType"):
            usage_type = info["usageType"].lower()
            if "hosting" in usage_type:
                threat_types.append("hosting")
            elif "datacenter" in usage_type:
                threat_types.append("datacenter")

        # 报告数量和类型
        total_reports = info.get("totalReports", 0)
        num_distinct_users = info.get("numDistinctUsers", 0)

        # 报告的分类
        report_categories = {}
        for report in info.get("reports", [])[:10]:
            for cat in report.get("categories", []):
                cat_name = self._category_name(cat)
                report_categories[cat_name] = report_categories.get(cat_name, 0) + 1

        tags = list(report_categories.keys())[:5]

        return TIResult(
            indicator=ip,
            indicator_type="ip",
            verdict=verdict,
            confidence=confidence,
            threat_types=threat_types,
            tags=tags,
            sources=[self.name],
            first_seen=info.get("firstReportedAt"),
            last_seen=info.get("lastReportedAt"),
            raw_data={
                "abuse_confidence_score": abuse_score,
                "total_reports": total_reports,
                "distinct_reporters": num_distinct_users,
                "country": info.get("countryCode", ""),
                "isp": info.get("isp", ""),
                "domain": info.get("domain", ""),
                "is_tor": info.get("isTor", False),
                "usage_type": info.get("usageType", ""),
            },
            query_time=datetime.utcnow().isoformat(),
            provider_name=self.name,
        )

    def _category_name(self, category_id: int) -> str:
        """将分类ID转为名称"""
        categories = {
            1: "dns_compromise",
            2: "dns_poisoning",
            3: "fraud_orders",
            4: "ddos_attack",
            5: "ftp_brute_force",
            6: "ping_of_death",
            7: "phishing",
            8: "fraud_voip",
            9: "open_proxy",
            10: "web_spam",
            11: "email_spam",
            12: "blog_spam",
            13: "vpn_ip",
            14: "port_scan",
            15: "hacking",
            16: "sql_injection",
            17: "spoofing",
            18: "brute_force",
            19: "bad_web_bot",
            20: "exploited_host",
            21: "web_app_attack",
            22: "ssh_brute_force",
            23: "iot_targeted",
        }
        return categories.get(category_id, f"category_{category_id}")