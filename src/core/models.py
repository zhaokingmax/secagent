"""
统一告警数据模型 — 基于 OCSF v1.7
支持 Security Finding (class_uid=2001) 和 Detection Finding (class_uid=2004)

设计原则:
- 标准字段: 严格遵循 OCSF 规范
- 预定义扩展: 威胁信息、资产上下文、情报富化
- 动态扩展: 保留原始告警全部字段 + 场景特定字段
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any, Dict, List, Optional


# ==================== OCSF 枚举 ====================

class OCSFSeverityId(IntEnum):
    """OCSF 标准严重级别 (severity_id)"""
    UNKNOWN = 0
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5
    FATAL = 6


class OCSFClassUid(IntEnum):
    """OCSF 事件类别"""
    SECURITY_FINDING = 2001
    DETECTION_FINDING = 2004


class OCSFActivityId(IntEnum):
    """OCSF 活动类型"""
    UNKNOWN = 0
    CREATE = 1
    UPDATE = 2
    CLOSE = 3


class TriageVerdict:
    """研判结论"""
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    UNKNOWN = "unknown"


class TriageLevel:
    """研判层级"""
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"


# ==================== OCSF 子对象 ====================

@dataclass
class OCSFMetadata:
    """OCSF metadata object"""
    uid: str = ""
    version: str = "1.7.0"
    product_name: str = ""
    product_vendor: str = ""
    product_version: str = ""
    original_time: Optional[str] = None
    logged_time: Optional[str] = None


@dataclass
class OCSFEndpoint:
    """OCSF endpoint / device object"""
    ip: Optional[str] = None
    port: Optional[int] = None
    hostname: Optional[str] = None
    mac: Optional[str] = None
    domain: Optional[str] = None


@dataclass
class OCSFDevice:
    """OCSF device object"""
    name: Optional[str] = None
    ip: Optional[str] = None
    hostname: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    type: Optional[str] = None  # server/router/firewall/vm/container
    uid: Optional[str] = None
    region: Optional[str] = None


@dataclass
class OCSFProcess:
    """OCSF process object"""
    name: Optional[str] = None
    pid: Optional[int] = None
    cmd_line: Optional[str] = None
    file_path: Optional[str] = None
    uid: Optional[str] = None
    user_name: Optional[str] = None
    parent: Optional[OCSFProcess] = None

    def to_dict(self) -> dict:
        result = {}
        for k, v in self.__dict__.items():
            if v is not None:
                if k == "parent" and isinstance(v, OCSFProcess):
                    result[k] = v.to_dict()
                else:
                    result[k] = v
        return result


@dataclass
class OCSFUser:
    """OCSF user object"""
    name: Optional[str] = None
    uid: Optional[str] = None
    type: Optional[str] = None  # System/User/Service/Admin
    domain: Optional[str] = None
    email: Optional[str] = None


@dataclass
class OCSFFile:
    """OCSF file object"""
    name: Optional[str] = None
    path: Optional[str] = None
    size: Optional[int] = None
    type: Optional[str] = None
    hashes: Optional[Dict[str, str]] = None  # {"md5": "...", "sha256": "..."}


@dataclass
class MITREAttack:
    """MITRE ATT&CK mapping"""
    tactic_id: str = ""         # e.g. "TA0002"
    tactic_name: str = ""       # e.g. "Execution"
    technique_id: str = ""      # e.g. "T1059"
    technique_name: str = ""    # e.g. "Command and Scripting Interpreter"
    sub_technique_id: str = ""  # e.g. "T1059.004"
    sub_technique_name: str = ""  # e.g. "Unix Shell"

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v}


@dataclass
class ResponseAction:
    """响应动作"""
    action_id: str = ""
    action_type: str = ""       # isolate_host/block_ip/disable_account/kill_process
    target: str = ""            # 目标(IP/hostname/username/pid)
    risk_level: str = "medium"  # low/medium/high
    status: str = "pending"     # pending/approved/executed/rejected
    executed_at: Optional[datetime] = None
    result: Optional[str] = None
    approved_by: Optional[str] = None

    def to_dict(self) -> dict:
        result = {}
        for k, v in self.__dict__.items():
            if v is not None:
                if isinstance(v, datetime):
                    result[k] = v.isoformat()
                else:
                    result[k] = v
        return result


# ==================== 核心: 统一告警数据模型 ====================

@dataclass
class UnifiedAlert:
    """
    统一告警数据模型 — 基于 OCSF v1.7 Security Finding / Detection Finding

    Sections:
    1. OCSF Core: 标准分类、时间、严重级别
    2. OCSF Objects: 网络、设备、进程、用户、文件
    3. Threat Extensions: 威胁信息、IOC、ATT&CK
    4. Context Extensions: 资产上下文、情报富化
    5. Triage Results: 研判结果(后续填充)
    6. Operations: 运营字段
    7. Dynamic Extensions: 原始数据、场景扩展
    """

    # ==================== 1. OCSF Core ====================
    alert_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    class_uid: int = OCSFClassUid.SECURITY_FINDING  # 2001 or 2004
    category_uid: int = 2               # Findings
    activity_id: int = OCSFActivityId.CREATE
    time: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    severity_id: int = OCSFSeverityId.UNKNOWN
    severity: str = "Unknown"
    status: str = "New"
    message: str = ""

    # Finding Info
    finding_uid: str = ""               # 原始告警系统的ID
    finding_title: str = ""
    finding_desc: str = ""
    finding_types: List[str] = field(default_factory=list)

    # Metadata
    metadata: OCSFMetadata = field(default_factory=OCSFMetadata)

    # ==================== 2. OCSF Objects ====================
    # Network
    src_endpoint: OCSFEndpoint = field(default_factory=OCSFEndpoint)
    dst_endpoint: OCSFEndpoint = field(default_factory=OCSFEndpoint)
    protocol: Optional[str] = None
    direction: Optional[str] = None     # inbound/outbound/lateral

    # Device
    device: OCSFDevice = field(default_factory=OCSFDevice)

    # Actor (Process + User)
    process: OCSFProcess = field(default_factory=OCSFProcess)
    user: OCSFUser = field(default_factory=OCSFUser)

    # File
    file: OCSFFile = field(default_factory=OCSFFile)

    # ==================== 3. Threat Extensions ====================
    threat_name: Optional[str] = None
    threat_type: Optional[str] = None   # malware/exploit/apt/insider/abuse
    ioc_list: List[str] = field(default_factory=list)
    mitre_attack: List[MITREAttack] = field(default_factory=list)

    # ==================== 4. Context Extensions (富化后填充) ====================
    # 资产上下文
    asset_criticality: Optional[str] = None  # critical/high/medium/low
    asset_owner: Optional[str] = None
    asset_business_unit: Optional[str] = None
    asset_tags: List[str] = field(default_factory=list)

    # 情报富化
    ti_verdict: Optional[str] = None         # malicious/suspicious/clean/unknown
    ti_source: Optional[str] = None
    ti_confidence: Optional[float] = None
    ti_details: Optional[Dict[str, Any]] = None

    # ==================== 5. Triage Results (研判后填充) ====================
    triage_level: Optional[str] = None       # L1/L2/L3
    verdict: Optional[str] = None            # true_positive/false_positive/suspicious
    confidence: Optional[float] = None       # 0.0-1.0
    reasoning_chain: Optional[str] = None    # 完整推理链(Markdown)
    attack_chain: Optional[str] = None       # 攻击链描述
    response_actions: List[ResponseAction] = field(default_factory=list)
    triage_duration_ms: Optional[int] = None
    triage_models_used: List[str] = field(default_factory=list)

    # ==================== 6. Operations ====================
    tenant_id: str = "default"
    scenario: str = "public_cloud"           # public_cloud / ict_private
    ingest_time: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    correlation_id: Optional[str] = None     # 关联事件组ID
    tags: List[str] = field(default_factory=list)

    # ==================== 7. Dynamic Extensions ====================
    raw_event: Dict[str, Any] = field(default_factory=dict)
    extensions: Dict[str, Any] = field(default_factory=dict)

    # ==================== 方法 ====================

    def to_dict(self) -> Dict[str, Any]:
        """序列化为字典(用于JSON输出)"""
        result = {}
        for k, v in self.__dict__.items():
            if v is None:
                continue
            if isinstance(v, datetime):
                result[k] = v.isoformat()
            elif isinstance(v, (OCSFMetadata, OCSFEndpoint, OCSFDevice,
                               OCSFProcess, OCSFUser, OCSFFile)):
                obj_dict = {kk: vv for kk, vv in v.__dict__.items() if vv is not None}
                if isinstance(v, OCSFProcess) and v.parent:
                    obj_dict["parent"] = v.parent.to_dict()
                if obj_dict:
                    result[k] = obj_dict
            elif isinstance(v, list):
                if v:
                    serialized = []
                    for item in v:
                        if hasattr(item, "to_dict"):
                            serialized.append(item.to_dict())
                        elif isinstance(item, datetime):
                            serialized.append(item.isoformat())
                        else:
                            serialized.append(item)
                    result[k] = serialized
            elif isinstance(v, IntEnum):
                result[k] = int(v)
            else:
                result[k] = v
        return result

    def to_json(self) -> str:
        """序列化为JSON字符串"""
        import json
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2, default=str)

    @property
    def severity_label(self) -> str:
        """返回可读的严重级别标签"""
        labels = {0: "Unknown", 1: "Info", 2: "Low", 3: "Medium",
                  4: "High", 5: "Critical", 6: "Fatal"}
        return labels.get(self.severity_id, "Unknown")

    @property
    def is_triaged(self) -> bool:
        """是否已完成研判"""
        return self.verdict is not None

    def add_mitre_mapping(self, tactic_id: str, tactic_name: str,
                          technique_id: str, technique_name: str,
                          sub_technique_id: str = "", sub_technique_name: str = ""):
        """添加 MITRE ATT&CK 映射"""
        self.mitre_attack.append(MITREAttack(
            tactic_id=tactic_id,
            tactic_name=tactic_name,
            technique_id=technique_id,
            technique_name=technique_name,
            sub_technique_id=sub_technique_id,
            sub_technique_name=sub_technique_name,
        ))

    def add_response_action(self, action_type: str, target: str,
                            risk_level: str = "medium") -> ResponseAction:
        """添加响应动作建议"""
        action = ResponseAction(
            action_id=str(uuid.uuid4()),
            action_type=action_type,
            target=target,
            risk_level=risk_level,
        )
        self.response_actions.append(action)
        return action

    def __repr__(self) -> str:
        return (f"UnifiedAlert(id={self.alert_id[:8]}..., "
                f"title='{self.finding_title}', "
                f"severity={self.severity_label}, "
                f"verdict={self.verdict})")
