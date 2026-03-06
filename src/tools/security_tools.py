"""
Agent工具集 — 为CrewAI Agent提供的安全分析工具

工具分类:
- 查询类: 威胁情报、资产信息、ATT&CK映射、历史告警
- 分析类: 异常检测、关联分析
- 执行类: 响应动作(需审批)

注意: ti_lookup 已被 src/tools/ti_aggregator.py 中的真实API实现替代
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from crewai.tools import tool

from src.core.logger import get_logger

logger = get_logger("threat_agent.tools")


# ==================== 威胁情报查询工具 ====================

@tool("威胁情报查询")
def ti_lookup(indicator: str) -> str:
    """
    查询IOC(IP/域名/Hash)在威胁情报平台的信誉评分和关联信息。

    Args:
        indicator: 需要查询的IOC指标(IP地址、域名或文件Hash)

    Returns:
        JSON格式的情报查询结果, 包含信誉评分和威胁描述
    """
    logger.info(f"TI lookup: {indicator}")

    # MVP: 模拟威胁情报查询结果
    # TODO: 集成实际TIP API (STIX/TAXII)
    result = _simulate_ti_lookup(indicator)
    return json.dumps(result, ensure_ascii=False, indent=2)


def _simulate_ti_lookup(indicator: str) -> dict:
    """模拟威胁情报查询 — MVP阶段"""
    # 已知恶意指标 (用于Demo)
    known_malicious = {
        "203.0.113.50": {
            "verdict": "malicious",
            "confidence": 0.95,
            "threat_type": "C2 Server",
            "first_seen": "2025-11-15",
            "tags": ["cobalt-strike", "apt"],
            "references": ["VT: 45/87 engines detected"]
        },
        "evil.example.com": {
            "verdict": "malicious",
            "confidence": 0.90,
            "threat_type": "Phishing Domain",
            "first_seen": "2026-01-20",
            "tags": ["phishing", "credential-theft"],
        },
    }

    if indicator in known_malicious:
        return {
            "indicator": indicator,
            **known_malicious[indicator],
            "source": "internal_tip",
            "query_time": datetime.now(timezone.utc).isoformat(),
        }

    # 默认: 未知
    return {
        "indicator": indicator,
        "verdict": "unknown",
        "confidence": 0.0,
        "message": "No threat intelligence found for this indicator",
        "source": "internal_tip",
        "query_time": datetime.now(timezone.utc).isoformat(),
    }


# ==================== 资产信息查询工具 ====================

@tool("资产信息查询")
def asset_lookup(identifier: str) -> str:
    """
    查询主机/IP的资产信息, 包括资产等级、所属业务单元、负责人等。

    Args:
        identifier: 主机名或IP地址

    Returns:
        JSON格式的资产信息
    """
    logger.info(f"Asset lookup: {identifier}")

    # MVP: 模拟CMDB查询
    result = _simulate_asset_lookup(identifier)
    return json.dumps(result, ensure_ascii=False, indent=2)


def _simulate_asset_lookup(identifier: str) -> dict:
    """模拟CMDB资产查询"""
    known_assets = {
        "prod-web-03": {
            "hostname": "prod-web-03",
            "ip": "10.0.1.15",
            "os": "Ubuntu 22.04 LTS",
            "criticality": "critical",
            "business_unit": "电商平台",
            "owner": "张威",
            "environment": "production",
            "services": ["nginx", "node.js"],
            "last_scan": "2026-03-01",
        },
        "10.0.1.15": {
            "hostname": "prod-web-03",
            "ip": "10.0.1.15",
            "os": "Ubuntu 22.04 LTS",
            "criticality": "critical",
            "business_unit": "电商平台",
            "owner": "张威",
            "environment": "production",
        },
        "dev-test-01": {
            "hostname": "dev-test-01",
            "ip": "10.0.2.100",
            "os": "CentOS 8",
            "criticality": "low",
            "business_unit": "研发部",
            "owner": "李明",
            "environment": "development",
        },
    }

    if identifier in known_assets:
        return {"found": True, **known_assets[identifier]}

    return {
        "found": False,
        "identifier": identifier,
        "message": "Asset not found in CMDB",
        "suggestion": "Manual verification recommended",
    }


# ==================== MITRE ATT&CK 映射工具 ====================

@tool("MITRE ATT&CK映射")
def mitre_attack_lookup(technique_or_behavior: str) -> str:
    """
    根据攻击行为描述或技术ID, 查询MITRE ATT&CK框架中的战术和技术映射。

    Args:
        technique_or_behavior: 攻击行为描述(如'反弹Shell')或技术ID(如'T1059.004')

    Returns:
        JSON格式的ATT&CK映射结果
    """
    logger.info(f"MITRE ATT&CK lookup: {technique_or_behavior}")

    # MVP: 常用技术映射
    result = _simulate_mitre_lookup(technique_or_behavior)
    return json.dumps(result, ensure_ascii=False, indent=2)


def _simulate_mitre_lookup(query: str) -> dict:
    """模拟ATT&CK查询"""
    # 常用映射库
    mappings = {
        "reverse_shell": {
            "tactic": {"id": "TA0002", "name": "Execution"},
            "technique": {"id": "T1059", "name": "Command and Scripting Interpreter"},
            "sub_technique": {"id": "T1059.004", "name": "Unix Shell"},
            "description": "攻击者使用Unix Shell执行反弹Shell连接到C2服务器",
            "severity": "high",
            "detection": "监控包含/dev/tcp或nc -e的命令行",
        },
        "T1059.004": {
            "tactic": {"id": "TA0002", "name": "Execution"},
            "technique": {"id": "T1059", "name": "Command and Scripting Interpreter"},
            "sub_technique": {"id": "T1059.004", "name": "Unix Shell"},
            "description": "Unix Shell: 攻击者使用Unix Shell执行恶意命令",
        },
        "privilege_escalation": {
            "tactic": {"id": "TA0004", "name": "Privilege Escalation"},
            "technique": {"id": "T1548", "name": "Abuse Elevation Control Mechanism"},
            "sub_technique": {"id": "T1548.003", "name": "Sudo and Sudo Caching"},
        },
        "lateral_movement": {
            "tactic": {"id": "TA0008", "name": "Lateral Movement"},
            "technique": {"id": "T1021", "name": "Remote Services"},
            "sub_technique": {"id": "T1021.004", "name": "SSH"},
        },
        "data_exfiltration": {
            "tactic": {"id": "TA0010", "name": "Exfiltration"},
            "technique": {"id": "T1041", "name": "Exfiltration Over C2 Channel"},
        },
        "persistence": {
            "tactic": {"id": "TA0003", "name": "Persistence"},
            "technique": {"id": "T1053", "name": "Scheduled Task/Job"},
            "sub_technique": {"id": "T1053.003", "name": "Cron"},
        },
    }

    query_lower = query.lower().replace(" ", "_").replace("-", "_")

    # 精确匹配
    if query_lower in mappings:
        return {"found": True, "query": query, **mappings[query_lower]}
    if query in mappings:
        return {"found": True, "query": query, **mappings[query]}

    # 关键词匹配
    for key, value in mappings.items():
        if key in query_lower or query_lower in key:
            return {"found": True, "query": query, **value}

    return {
        "found": False,
        "query": query,
        "message": "No direct mapping found. Use LLM reasoning for complex mapping.",
        "suggestion": "Analyze the behavior context and map to ATT&CK manually",
    }


# ==================== 历史告警查询工具 ====================

@tool("历史告警查询")
def alert_history_search(query: str) -> str:
    """
    查询历史相似告警记录, 用于关联分析和趋势判断。

    Args:
        query: 查询条件(IP、主机名、告警类型等)

    Returns:
        JSON格式的历史告警摘要
    """
    logger.info(f"Alert history search: {query}")

    # MVP: 模拟历史查询
    return json.dumps({
        "query": query,
        "total_hits": 0,
        "recent_similar": [],
        "trend": "no_prior_alerts",
        "message": "No historical alerts found (MVP: database not connected)",
    }, ensure_ascii=False, indent=2)


# ==================== 进程链分析工具 ====================

@tool("进程链分析")
def process_tree_analysis(process_info: str) -> str:
    """
    分析进程链(进程树), 识别异常的父子进程关系。

    Args:
        process_info: JSON格式的进程信息(包含进程名、PID、命令行、父进程等)

    Returns:
        进程链分析结果, 包含风险评估
    """
    logger.info(f"Process tree analysis: {process_info[:100]}")

    try:
        proc = json.loads(process_info) if isinstance(process_info, str) else process_info
    except json.JSONDecodeError:
        proc = {"raw": process_info}

    # MVP: 基于规则的简单分析
    risk_patterns = [
        {"pattern": "/dev/tcp", "risk": "high", "desc": "反弹Shell特征"},
        {"pattern": "nc -e", "risk": "high", "desc": "Netcat反弹Shell"},
        {"pattern": "bash -i", "risk": "high", "desc": "交互式Bash"},
        {"pattern": "wget http", "risk": "medium", "desc": "远程文件下载"},
        {"pattern": "curl http", "risk": "medium", "desc": "远程文件下载"},
        {"pattern": "chmod +x", "risk": "medium", "desc": "修改文件执行权限"},
        {"pattern": "crontab", "risk": "medium", "desc": "定时任务修改"},
        {"pattern": "base64 -d", "risk": "medium", "desc": "Base64解码执行"},
    ]

    cmd_line = str(proc.get("cmd_line", proc.get("cmdline", proc.get("raw", ""))))
    findings = []
    for p in risk_patterns:
        if p["pattern"] in cmd_line.lower():
            findings.append(p)

    return json.dumps({
        "process": proc,
        "findings": findings,
        "risk_level": "high" if any(f["risk"] == "high" for f in findings)
                      else ("medium" if findings else "low"),
        "analysis_summary": f"Found {len(findings)} risk pattern(s) in process chain",
    }, ensure_ascii=False, indent=2)
