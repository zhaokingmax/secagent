"""
通用JSON告警归一化插件
处理无法被特定插件识别的通用JSON格式告警(兜底插件)
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List

from src.core.models import (
    OCSFClassUid, OCSFDevice, OCSFEndpoint, OCSFFile,
    OCSFMetadata, OCSFProcess, OCSFSeverityId, OCSFUser,
    UnifiedAlert,
)
from src.normalizer.base import AlertNormalizerPlugin


class GenericJSONPlugin(AlertNormalizerPlugin):
    """通用JSON告警归一化插件 — 兜底"""

    @property
    def source_type(self) -> str:
        return "generic_json"

    @property
    def supported_formats(self) -> List[str]:
        return ["json"]

    @property
    def description(self) -> str:
        return "Generic JSON alert normalizer (fallback)"

    def can_handle(self, raw_alert: dict) -> bool:
        """任何JSON字典都可以处理(作为兜底)"""
        return isinstance(raw_alert, dict) and len(raw_alert) > 0

    def normalize(self, raw_alert: dict, tenant_id: str = "default",
                  scenario: str = "public_cloud") -> UnifiedAlert:
        """尽力提取已知字段"""
        alert = UnifiedAlert()
        alert.tenant_id = tenant_id
        alert.scenario = scenario
        alert.class_uid = OCSFClassUid.SECURITY_FINDING
        alert.raw_event = raw_alert

        # Metadata
        alert.metadata = OCSFMetadata(
            uid=alert.alert_id,
            product_name=self._find_field(raw_alert, [
                "product", "source", "product_name", "vendor"]),
        )

        # Finding
        alert.finding_uid = str(self._find_field(raw_alert, [
            "id", "alert_id", "event_id", "finding_id"], ""))
        alert.finding_title = self._find_field(raw_alert, [
            "title", "alert_title", "name", "rule_name",
            "finding_title", "subject", "summary", "event_type"], "Generic Alert")
        alert.finding_desc = self._find_field(raw_alert, [
            "description", "desc", "details", "message", "body"], "")
        alert.message = alert.finding_title

        # Time
        time_val = self._find_field(raw_alert, [
            "timestamp", "time", "created_at", "event_time",
            "occurred_at", "detected_at", "@timestamp"])
        if time_val:
            alert.time = self._parse_time(time_val)
        else:
            alert.time = datetime.now(timezone.utc)

        # Severity
        sev_val = self._find_field(raw_alert, [
            "severity", "priority", "risk_level", "level",
            "severity_id", "threat_level"])
        alert.severity_id, alert.severity = self._map_severity(sev_val)

        # Network
        src_ip = self._find_field(raw_alert, ["src_ip", "source_ip", "srcip", "client_ip"])
        dst_ip = self._find_field(raw_alert, [
            "dst_ip", "dest_ip", "destination_ip", "dstip",
            "target_ip", "remote_ip", "server_ip"])
        if src_ip or dst_ip:
            alert.src_endpoint = OCSFEndpoint(
                ip=src_ip,
                port=self._find_field(raw_alert, ["src_port", "source_port"]),
            )
            alert.dst_endpoint = OCSFEndpoint(
                ip=dst_ip,
                port=self._find_field(raw_alert, [
                    "dst_port", "dest_port", "destination_port"]),
            )
            alert.protocol = self._find_field(raw_alert, ["protocol", "proto"])

        # Device
        hostname = self._find_field(raw_alert, [
            "hostname", "host", "device_name", "endpoint",
            "agent_name", "computer_name"])
        if hostname:
            alert.device = OCSFDevice(
                name=hostname,
                ip=self._find_field(raw_alert, ["host_ip", "device_ip", "agent_ip"]),
                os_name=self._find_field(raw_alert, ["os", "platform", "os_name"]),
            )

        # User
        username = self._find_field(raw_alert, [
            "user", "username", "user_name", "account_name"])
        if username:
            alert.user = OCSFUser(name=username)

        # Process
        proc_name = self._find_field(raw_alert, [
            "process_name", "process", "exe", "program"])
        if proc_name and isinstance(proc_name, str):
            alert.process = OCSFProcess(
                name=proc_name,
                cmd_line=self._find_field(raw_alert, [
                    "cmd_line", "cmdline", "command_line", "command"]),
                pid=self._find_field(raw_alert, ["pid", "process_id"]),
            )

        # File
        file_name = self._find_field(raw_alert, ["file_name", "filename", "file"])
        if file_name and isinstance(file_name, str):
            alert.file = OCSFFile(
                name=file_name,
                path=self._find_field(raw_alert, ["file_path", "filepath", "path"]),
            )

        # Threat
        alert.threat_name = self._find_field(raw_alert, [
            "threat_name", "malware", "threat", "attack_name"]) or ""
        alert.threat_type = self._find_field(raw_alert, [
            "threat_type", "category", "attack_type", "event_category"]) or ""

        # IOC
        iocs = self._find_field(raw_alert, ["ioc", "indicators", "iocs"])
        if isinstance(iocs, list):
            alert.ioc_list = iocs

        # Tags
        tags = self._find_field(raw_alert, ["tags", "labels"])
        if isinstance(tags, list):
            alert.tags = tags

        # Types
        evt_type = self._find_field(raw_alert, [
            "event_type", "alert_type", "type", "category"])
        alert.finding_types = [evt_type] if evt_type else ["generic"]

        # 所有未映射的字段放入extensions
        alert.extensions = {k: v for k, v in raw_alert.items()
                           if k not in self._known_fields()}

        return alert

    def _find_field(self, data: dict, candidates: List[str], default=None):
        """在字典中查找第一个匹配的字段"""
        for key in candidates:
            if key in data and data[key] is not None:
                return data[key]
            # 支持嵌套字段 (一层)
            for v in data.values():
                if isinstance(v, dict) and key in v and v[key] is not None:
                    return v[key]
        return default

    def _map_severity(self, sev_val) -> tuple:
        """映射严重级别"""
        if sev_val is None:
            return (OCSFSeverityId.UNKNOWN, "Unknown")

        if isinstance(sev_val, str):
            sev_map = {
                "info": OCSFSeverityId.INFORMATIONAL,
                "informational": OCSFSeverityId.INFORMATIONAL,
                "low": OCSFSeverityId.LOW,
                "medium": OCSFSeverityId.MEDIUM,
                "high": OCSFSeverityId.HIGH,
                "critical": OCSFSeverityId.CRITICAL,
                "fatal": OCSFSeverityId.FATAL,
            }
            sid = sev_map.get(sev_val.lower(), OCSFSeverityId.UNKNOWN)
            names = {0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium",
                     4: "High", 5: "Critical", 6: "Fatal"}
            return (sid, names.get(int(sid), "Unknown"))

        try:
            num = int(sev_val)
            if 1 <= num <= 6:
                names = {1: "Informational", 2: "Low", 3: "Medium",
                         4: "High", 5: "Critical", 6: "Fatal"}
                return (OCSFSeverityId(num), names[num])
        except (ValueError, TypeError):
            pass

        return (OCSFSeverityId.UNKNOWN, "Unknown")

    def _parse_time(self, time_val) -> datetime:
        """解析时间"""
        if isinstance(time_val, (int, float)):
            return datetime.fromtimestamp(time_val, tz=timezone.utc)

        formats = [
            "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S",
        ]
        for fmt in formats:
            try:
                dt = datetime.strptime(str(time_val), fmt)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt
            except ValueError:
                continue
        return datetime.now(timezone.utc)

    def _known_fields(self) -> set:
        """已知/已提取的字段名"""
        return {
            "id", "alert_id", "event_id", "title", "alert_title", "name",
            "description", "details", "message", "timestamp", "time",
            "severity", "priority", "src_ip", "dst_ip", "hostname", "host",
            "user", "username", "process_name", "file_name", "threat_name",
            "ioc", "tags", "event_type", "category",
        }


def create_plugin() -> GenericJSONPlugin:
    """插件工厂函数"""
    return GenericJSONPlugin()
