"""
AlienVault OTX 威胁情报提供者

免费API，无查询限制

API文档: https://otx.alienvault.com/api
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any, Dict, Optional

import httpx

from src.core.logger import get_logger
from src.tools.ti_providers.base import TIProvider, TIResult, Verdict

logger = get_logger("threat_agent.ti.alienvault")


class AlienVaultProvider(TIProvider):
    """
    AlienVault OTX 威胁情报提供者

    特点:
    - 免费API，无需注册即可使用基础功能
    - 注册后可获取API Key，查询限制更宽松
    - 支持IP、域名、URL、文件哈希查询
    """

    BASE_URL = "https://otx.alienvault.com/api/v1"

    def __init__(self, api_key: Optional[str] = None):
        """
        初始化

        Args:
            api_key: OTX API Key (可选，无Key也可以查询)
        """
        self.api_key = api_key or os.environ.get("OTX_API_KEY", "")
        self.headers = {}
        if self.api_key:
            self.headers["X-OTX-API-KEY"] = self.api_key

    @property
    def name(self) -> str:
        return "AlienVault OTX"

    def query_ip(self, ip: str) -> TIResult:
        """查询IP地址"""
        url = f"{self.BASE_URL}/indicators/IPv4/{ip}/general"

        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.get(url, headers=self.headers)
                resp.raise_for_status()
                data = resp.json()

            return self._parse_ip_result(ip, data)

        except httpx.HTTPError as e:
            logger.warning(f"AlienVault OTX query failed for IP {ip}: {e}")
            return TIResult(
                indicator=ip,
                indicator_type="ip",
                verdict=Verdict.UNKNOWN,
                provider_name=self.name,
                query_time=datetime.utcnow().isoformat(),
            )

    def query_domain(self, domain: str) -> TIResult:
        """查询域名"""
        url = f"{self.BASE_URL}/indicators/domain/{domain}/general"

        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.get(url, headers=self.headers)
                resp.raise_for_status()
                data = resp.json()

            return self._parse_domain_result(domain, data)

        except httpx.HTTPError as e:
            logger.warning(f"AlienVault OTX query failed for domain {domain}: {e}")
            return TIResult(
                indicator=domain,
                indicator_type="domain",
                verdict=Verdict.UNKNOWN,
                provider_name=self.name,
                query_time=datetime.utcnow().isoformat(),
            )

    def query_hash(self, file_hash: str) -> TIResult:
        """查询文件哈希"""
        url = f"{self.BASE_URL}/indicators/file/{file_hash}/general"

        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.get(url, headers=self.headers)
                resp.raise_for_status()
                data = resp.json()

            return self._parse_hash_result(file_hash, data)

        except httpx.HTTPError as e:
            logger.warning(f"AlienVault OTX query failed for hash {file_hash}: {e}")
            return TIResult(
                indicator=file_hash,
                indicator_type="hash",
                verdict=Verdict.UNKNOWN,
                provider_name=self.name,
                query_time=datetime.utcnow().isoformat(),
            )

    def _parse_ip_result(self, ip: str, data: Dict[str, Any]) -> TIResult:
        """解析IP查询结果"""
        pulse_info = data.get("pulse_info", {})
        pulses = pulse_info.get("count", 0)

        # 判定逻辑
        if pulses > 5:
            verdict = Verdict.MALICIOUS
            confidence = min(0.9, 0.5 + pulses * 0.05)
        elif pulses > 0:
            verdict = Verdict.SUSPICIOUS
            confidence = 0.5 + pulses * 0.1
        else:
            verdict = Verdict.UNKNOWN
            confidence = 0.3

        # 提取威胁类型和标签
        threat_types = set()
        tags = set()
        malware_families = set()
        references = []

        for pulse in pulse_info.get("related", [])[:5]:
            if pulse.get("tags"):
                tags.update(pulse["tags"][:5])
            if pulse.get("name"):
                references.append(
                    f"https://otx.alienvault.com/pulse/{pulse.get('id', '')}"
                )

            # 从标签推断威胁类型
            for tag in pulse.get("tags", []):
                tag_lower = tag.lower()
                if "malware" in tag_lower or "apt" in tag_lower:
                    threat_types.add("malware")
                if "c2" in tag_lower or "c&c" in tag_lower:
                    threat_types.add("c2")
                if "phishing" in tag_lower:
                    threat_types.add("phishing")
                if "spam" in tag_lower:
                    threat_types.add("spam")

        # 获取地理位置信息
        geo = data.get("geo", {})
        country = geo.get("country_code", "")

        return TIResult(
            indicator=ip,
            indicator_type="ip",
            verdict=verdict,
            confidence=confidence,
            threat_types=list(threat_types),
            malware_families=list(malware_families),
            tags=list(tags)[:10],
            sources=[self.name],
            references=references,
            raw_data={
                "pulse_count": pulses,
                "country": country,
                "city": geo.get("city", ""),
                "asn": data.get("asn", ""),
            },
            query_time=datetime.utcnow().isoformat(),
            provider_name=self.name,
        )

    def _parse_domain_result(self, domain: str, data: Dict[str, Any]) -> TIResult:
        """解析域名查询结果"""
        pulse_info = data.get("pulse_info", {})
        pulses = pulse_info.get("count", 0)

        if pulses > 5:
            verdict = Verdict.MALICIOUS
            confidence = min(0.9, 0.5 + pulses * 0.05)
        elif pulses > 0:
            verdict = Verdict.SUSPICIOUS
            confidence = 0.5 + pulses * 0.1
        else:
            verdict = Verdict.UNKNOWN
            confidence = 0.3

        threat_types = set()
        tags = set()
        references = []

        for pulse in pulse_info.get("related", [])[:5]:
            if pulse.get("tags"):
                tags.update(pulse["tags"][:5])
            if pulse.get("name"):
                references.append(
                    f"https://otx.alienvault.com/pulse/{pulse.get('id', '')}"
                )

            for tag in pulse.get("tags", []):
                tag_lower = tag.lower()
                if "malware" in tag_lower or "apt" in tag_lower:
                    threat_types.add("malware")
                if "c2" in tag_lower:
                    threat_types.add("c2")
                if "phishing" in tag_lower:
                    threat_types.add("phishing")
                if "dga" in tag_lower:
                    threat_types.add("dga")

        return TIResult(
            indicator=domain,
            indicator_type="domain",
            verdict=verdict,
            confidence=confidence,
            threat_types=list(threat_types),
            tags=list(tags)[:10],
            sources=[self.name],
            references=references,
            raw_data={"pulse_count": pulses},
            query_time=datetime.utcnow().isoformat(),
            provider_name=self.name,
        )

    def _parse_hash_result(self, file_hash: str, data: Dict[str, Any]) -> TIResult:
        """解析哈希查询结果"""
        pulse_info = data.get("pulse_info", {})
        pulses = pulse_info.get("count", 0)

        # AV检测率
        av_detections = data.get("av_detections", {})
        av_detect_ratio = 0
        if av_detections:
            detected = av_detections.get("positives", 0)
            total = av_detections.get("total", 1)
            av_detect_ratio = detected / total if total > 0 else 0

        # 综合判定
        if pulses > 5 or av_detect_ratio > 0.5:
            verdict = Verdict.MALICIOUS
            confidence = max(0.7, min(0.95, 0.5 + pulses * 0.05 + av_detect_ratio * 0.3))
        elif pulses > 0 or av_detect_ratio > 0.2:
            verdict = Verdict.SUSPICIOUS
            confidence = 0.5 + pulses * 0.1 + av_detect_ratio * 0.2
        else:
            verdict = Verdict.UNKNOWN
            confidence = 0.3

        threat_types = set()
        tags = set()
        malware_families = set()
        references = []

        for pulse in pulse_info.get("related", [])[:5]:
            if pulse.get("tags"):
                tags.update(pulse["tags"][:5])
            if pulse.get("malware_families"):
                malware_families.update(pulse["malware_families"])

            for tag in pulse.get("tags", []):
                tag_lower = tag.lower()
                if "malware" in tag_lower or "apt" in tag_lower:
                    threat_types.add("malware")
                if "ransomware" in tag_lower:
                    threat_types.add("ransomware")
                if "trojan" in tag_lower:
                    threat_types.add("trojan")

        return TIResult(
            indicator=file_hash,
            indicator_type="hash",
            verdict=verdict,
            confidence=confidence,
            threat_types=list(threat_types),
            malware_families=list(malware_families),
            tags=list(tags)[:10],
            sources=[self.name],
            references=references,
            raw_data={
                "pulse_count": pulses,
                "av_detection_ratio": f"{av_detections.get('positives', 0)}/{av_detections.get('total', 0)}",
            },
            query_time=datetime.utcnow().isoformat(),
            provider_name=self.name,
        )