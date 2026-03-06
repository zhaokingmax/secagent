"""
Linux EDR 告警归一化插件
支持标准Linux EDR告警格式(进程活动、文件操作、网络连接等)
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


class LinuxEDRPlugin(AlertNormalizerPlugin):
    """Linux EDR 告警归一化插件"""

    @property
    def source_type(self) -> str:
        return "linux_edr"

    @property
    def supported_formats(self) -> List[str]:
        return ["json"]

    @property
    def description(self) -> str:
        return "Linux EDR (Endpoint Detection & Response) alert normalizer"

    def can_handle(self, raw_alert: dict) -> bool:
        """自动检测: 包含进程信息和Linux特征"""
        # 检查典型EDR字段
        has_process = any(k in raw_alert for k in [
            "process", "process_name", "cmd_line", "cmdline",
            "process_cmdline", "command_line"
        ])
        has_host = any(k in raw_alert for k in [
            "host", "hostname", "agent_host", "endpoint"
        ])
        has_edr_marker = any(k in raw_alert for k in [
            "alert_type", "detection_type", "rule_name", "sigma_rule",
            "event_type", "edr_event"
        ])

        # 检查是否为Linux(如果有OS信息)
        os_info = (raw_alert.get("os", "") or
                   raw_alert.get("host_os", "") or
                   raw_alert.get("platform", "")).lower()
        is_linux = "linux" in os_info or not os_info  # 无OS信息时也尝试

        return (has_process or has_edr_marker) and (has_host or has_process) and is_linux

    def normalize(self, raw_alert: dict, tenant_id: str = "default",
                  scenario: str = "ict_private") -> UnifiedAlert:
        """将Linux EDR告警转为OCSF格式"""
        alert = UnifiedAlert()
        alert.tenant_id = tenant_id
        alert.scenario = scenario
        alert.class_uid = OCSFClassUid.DETECTION_FINDING
        alert.raw_event = raw_alert

        # Metadata
        alert.metadata = OCSFMetadata(
            uid=alert.alert_id,
            product_name=raw_alert.get("product", "Linux EDR"),
            product_vendor=raw_alert.get("vendor", ""),
        )

        # Finding Info
        alert.finding_uid = str(raw_alert.get("alert_id", raw_alert.get("event_id", "")))
        alert.finding_title = (
            raw_alert.get("alert_title") or
            raw_alert.get("rule_name") or
            raw_alert.get("detection_name") or
            raw_alert.get("event_type", "Unknown EDR Alert")
        )
        alert.finding_desc = raw_alert.get("description", raw_alert.get("details", ""))
        alert.finding_types = self._extract_types(raw_alert)
        alert.message = alert.finding_title

        # Time
        time_str = (raw_alert.get("timestamp") or
                    raw_alert.get("time") or
                    raw_alert.get("event_time"))
        if time_str:
            alert.time = self._parse_time(time_str)
        else:
            alert.time = datetime.now(timezone.utc)

        # Severity
        alert.severity_id, alert.severity = self._map_severity(raw_alert)

        # Device
        alert.device = OCSFDevice(
            name=raw_alert.get("hostname", raw_alert.get("host", "")),
            ip=raw_alert.get("host_ip", raw_alert.get("agent_ip", "")),
            os_name=raw_alert.get("os", raw_alert.get("host_os", "Linux")),
            type="server",
        )

        # Process
        proc_data = raw_alert.get("process", {})
        if isinstance(proc_data, dict):
            alert.process = OCSFProcess(
                name=proc_data.get("name", ""),
                pid=proc_data.get("pid"),
                cmd_line=proc_data.get("cmd_line", proc_data.get("cmdline", "")),
                file_path=proc_data.get("path", proc_data.get("exe", "")),
                user_name=proc_data.get("user", ""),
            )
            # Parent process
            parent = proc_data.get("parent", {})
            if parent:
                alert.process.parent = OCSFProcess(
                    name=parent.get("name", ""),
                    pid=parent.get("pid"),
                    cmd_line=parent.get("cmd_line", parent.get("cmdline", "")),
                )
        else:
            alert.process = OCSFProcess(
                name=raw_alert.get("process_name", ""),
                pid=raw_alert.get("pid"),
                cmd_line=(raw_alert.get("cmd_line") or
                          raw_alert.get("cmdline") or
                          raw_alert.get("command_line", "")),
                file_path=raw_alert.get("process_path", ""),
            )
            if raw_alert.get("parent_process"):
                alert.process.parent = OCSFProcess(
                    name=raw_alert.get("parent_process", ""),
                    pid=raw_alert.get("parent_pid"),
                )

        # User
        alert.user = OCSFUser(
            name=(raw_alert.get("user") or raw_alert.get("username") or
                  raw_alert.get("user_name", "")),
            uid=raw_alert.get("uid", raw_alert.get("user_id", "")),
        )

        # Network
        if any(k in raw_alert for k in ["src_ip", "dst_ip", "remote_ip",
                                         "dest_ip", "connection"]):
            conn = raw_alert.get("connection", {})
            alert.src_endpoint = OCSFEndpoint(
                ip=raw_alert.get("src_ip", conn.get("src_ip", alert.device.ip)),
                port=raw_alert.get("src_port", conn.get("src_port")),
            )
            alert.dst_endpoint = OCSFEndpoint(
                ip=(raw_alert.get("dst_ip") or raw_alert.get("dest_ip") or
                    raw_alert.get("remote_ip") or conn.get("dst_ip", "")),
                port=(raw_alert.get("dst_port") or raw_alert.get("dest_port") or
                      raw_alert.get("remote_port") or conn.get("dst_port")),
            )
            alert.protocol = raw_alert.get("protocol", conn.get("protocol", ""))
            alert.direction = raw_alert.get("direction", conn.get("direction", ""))

        # File
        file_data = raw_alert.get("file", {})
        if isinstance(file_data, dict) and file_data:
            alert.file = OCSFFile(
                name=file_data.get("name", ""),
                path=file_data.get("path", ""),
                hashes={
                    k: v for k, v in {
                        "md5": file_data.get("md5"),
                        "sha256": file_data.get("sha256"),
                    }.items() if v
                } or None,
            )

        # Threat info
        alert.threat_name = raw_alert.get("threat_name", raw_alert.get("malware_name", ""))
        alert.threat_type = raw_alert.get("threat_type", raw_alert.get("category", ""))

        # IOC
        iocs = raw_alert.get("ioc", raw_alert.get("indicators", []))
        if isinstance(iocs, list):
            alert.ioc_list = iocs
        elif isinstance(iocs, str):
            alert.ioc_list = [iocs]

        # MITRE ATT&CK
        mitre = raw_alert.get("mitre_attack", raw_alert.get("mitre", {}))
        if isinstance(mitre, dict) and mitre:
            alert.add_mitre_mapping(
                tactic_id=mitre.get("tactic_id", ""),
                tactic_name=mitre.get("tactic", ""),
                technique_id=mitre.get("technique_id", ""),
                technique_name=mitre.get("technique", ""),
                sub_technique_id=mitre.get("sub_technique_id", ""),
                sub_technique_name=mitre.get("sub_technique", ""),
            )
        elif isinstance(mitre, list):
            for m in mitre:
                if isinstance(m, dict):
                    alert.add_mitre_mapping(
                        tactic_id=m.get("tactic_id", ""),
                        tactic_name=m.get("tactic", ""),
                        technique_id=m.get("technique_id", ""),
                        technique_name=m.get("technique", ""),
                    )

        # Tags
        tags = raw_alert.get("tags", [])
        if isinstance(tags, list):
            alert.tags = tags

        return alert

    def _extract_types(self, raw: dict) -> List[str]:
        """提取告警类型"""
        types = []
        alert_type = raw.get("alert_type", raw.get("event_type", ""))
        if alert_type:
            types.append(alert_type)
        category = raw.get("category", "")
        if category and category not in types:
            types.append(category)
        return types or ["edr_detection"]

    def _map_severity(self, raw: dict) -> tuple:
        """映射严重级别到OCSF标准"""
        sev = (raw.get("severity") or raw.get("risk_level") or
               raw.get("priority", "")).lower() if raw.get("severity") or raw.get("risk_level") or raw.get("priority") else ""

        sev_map = {
            "info": (OCSFSeverityId.INFORMATIONAL, "Informational"),
            "informational": (OCSFSeverityId.INFORMATIONAL, "Informational"),
            "low": (OCSFSeverityId.LOW, "Low"),
            "medium": (OCSFSeverityId.MEDIUM, "Medium"),
            "high": (OCSFSeverityId.HIGH, "High"),
            "critical": (OCSFSeverityId.CRITICAL, "Critical"),
            "fatal": (OCSFSeverityId.FATAL, "Fatal"),
        }

        # 尝试字符串匹配
        if sev in sev_map:
            return sev_map[sev]

        # 尝试数字映射
        try:
            num = int(raw.get("severity", raw.get("severity_id", 0)))
            if 1 <= num <= 6:
                names = {1: "Informational", 2: "Low", 3: "Medium",
                         4: "High", 5: "Critical", 6: "Fatal"}
                return (OCSFSeverityId(num), names.get(num, "Unknown"))
        except (ValueError, TypeError):
            pass

        return (OCSFSeverityId.UNKNOWN, "Unknown")

    def _parse_time(self, time_str) -> datetime:
        """解析时间字符串"""
        if isinstance(time_str, (int, float)):
            return datetime.fromtimestamp(time_str, tz=timezone.utc)

        formats = [
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%d %H:%M:%S",
            "%Y/%m/%d %H:%M:%S",
        ]
        for fmt in formats:
            try:
                dt = datetime.strptime(str(time_str), fmt)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt
            except ValueError:
                continue

        return datetime.now(timezone.utc)


def create_plugin() -> LinuxEDRPlugin:
    """插件工厂函数 — 供自动发现使用"""
    return LinuxEDRPlugin()
