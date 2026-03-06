"""
MITRE ATT&CK 增强版工具

替换原有的Mock实现，提供基于本地知识库的真实查询。

核心能力:
1. 按ID查询技术详情
2. 按关键词搜索相关技术
3. 根据告警特征智能推荐技术
4. 生成用于Prompt注入的上下文知识
"""

from __future__ import annotations

import json
from typing import Optional

from crewai.tools import tool

from knowledge.attack_knowledge import get_attack_kb
from src.core.logger import get_logger

logger = get_logger("threat_agent.tools.mitre_enhanced")


@tool("MITRE ATT&CK 技术查询")
def mitre_attack_lookup(technique_or_behavior: str) -> str:
    """
    根据攻击行为描述或技术ID, 查询MITRE ATT&CK框架中的战术和技术映射。

    相比旧版本, 此工具提供:
    - 完整的技术描述
    - 检测方法
    - 缓解措施
    - 适用平台
    - 权威的ATT&CK URL

    Args:
        technique_or_behavior: 攻击行为描述(如'反弹Shell')或技术ID(如'T1059.004')

    Returns:
        JSON格式的ATT&CK映射结果
    """
    logger.info(f"MITRE ATT&CK lookup: {technique_or_behavior}")

    kb = get_attack_kb()

    is_id = technique_or_behavior.upper().startswith("T") and (
        technique_or_behavior.replace(".", "").replace("T", "").isdigit()
    )

    if is_id:
        tech = kb.get_technique(technique_or_behavior.upper())
        if tech:
            result = {
                "found": True,
                "query": technique_or_behavior,
                "technique_id": tech.technique_id,
                "name": tech.name,
                "description": tech.description[:500] + "..." if len(tech.description) > 500 else tech.description,
                "is_subtechnique": tech.is_subtechnique,
                "parent_technique_id": tech.parent_id,
                "tactic_ids": tech.tactic_ids,
                "platforms": tech.platforms,
                "detection": tech.detection[:300] if tech.detection else None,
                "mitigation_ids": tech.mitigation_ids,
                "url": tech.url,
            }

            if tech.mitigation_ids:
                result["mitigations"] = []
                for mit_id in tech.mitigation_ids[:3]:
                    mit = kb.get_mitigation(mit_id)
                    if mit:
                        result["mitigations"].append(
                            {
                                "id": mit.mitigation_id,
                                "name": mit.name,
                            }
                        )

            return json.dumps(result, ensure_ascii=False, indent=2)

    results = kb.search_techniques(technique_or_behavior, limit=5)

    if results:
        result = {
            "found": True,
            "query": technique_or_behavior,
            "search_type": "keyword_match",
            "matches": [
                {
                    "technique_id": t.technique_id,
                    "name": t.name,
                    "tactic_ids": t.tactic_ids,
                    "url": t.url,
                }
                for t in results
            ],
            "suggestion": f"找到 {len(results)} 个相关技术，请使用具体技术ID查询详情",
        }
        return json.dumps(result, ensure_ascii=False, indent=2)

    return json.dumps(
        {
            "found": False,
            "query": technique_or_behavior,
            "message": "未找到匹配的MITRE ATT&CK技术",
            "suggestion": "请尝试使用其他关键词或直接使用技术ID (如 T1059.004)",
        },
        ensure_ascii=False,
        indent=2,
    )


@tool("MITRE ATT&CK 智能推荐")
def mitre_suggest_techniques(process_name: str = "", cmd_line: str = "", alert_title: str = "") -> str:
    """
    根据告警特征(进程名、命令行、标题)智能推荐相关的MITRE ATT&CK技术。

    此工具会分析输入特征, 识别攻击模式, 并返回最相关的ATT&CK技术。

    Args:
        process_name: 进程名 (如 'bash', 'powershell')
        cmd_line: 命令行内容 (如 'bash -i >& /dev/tcp/...')
        alert_title: 告警标题 (如 'Linux Reverse Shell Detected')

    Returns:
        JSON格式的推荐技术列表
    """
    logger.info(f"MITRE ATT&CK suggest: process={process_name}, cmd={cmd_line[:50]}...")

    kb = get_attack_kb()

    suggestions = kb.suggest_techniques_from_alert(
        process_name=process_name if process_name else None,
        cmd_line=cmd_line if cmd_line else None,
        alert_title=alert_title if alert_title else None,
        limit=5,
    )

    if suggestions:
        result = {
            "found": True,
            "input": {
                "process_name": process_name,
                "cmd_line": cmd_line[:100] if cmd_line else "",
                "alert_title": alert_title,
            },
            "suggested_techniques": [
                {
                    "technique_id": t.technique_id,
                    "name": t.name,
                    "tactic_ids": t.tactic_ids,
                    "platforms": t.platforms,
                    "url": t.url,
                    "description": t.description[:200] + "..." if len(t.description) > 200 else t.description,
                }
                for t in suggestions
            ],
        }
        return json.dumps(result, ensure_ascii=False, indent=2)

    return json.dumps(
        {
            "found": False,
            "message": "未能根据输入特征推荐相关技术",
        },
        ensure_ascii=False,
        indent=2,
    )


@tool("MITRE ATT&CK 战术列表")
def mitre_list_tactics() -> str:
    """
    获取MITRE ATT&CK框架的所有战术(Tactics)列表。

    战术表示攻击者的目标(如 Initial Access, Execution, Persistence等)。

    Returns:
        JSON格式的战术列表
    """
    logger.info("MITRE ATT&CK list tactics")

    kb = get_attack_kb()
    tactics = kb.get_all_tactics()

    result = {
        "total": len(tactics),
        "tactics": [
            {
                "tactic_id": t.tactic_id,
                "name": t.name,
                "description": t.description[:150] + "..." if len(t.description) > 150 else t.description,
                "url": t.url,
            }
            for t in tactics
        ],
    }

    return json.dumps(result, ensure_ascii=False, indent=2)


def get_technique_context_for_prompt(technique_id: str) -> str:
    """
    获取技术详情用于Prompt注入 (非工具函数, 供CrewAI Task使用)

    Args:
        technique_id: 技术ID (如 T1059.004)

    Returns:
        Markdown格式的知识上下文
    """
    kb = get_attack_kb()
    return kb.get_technique_context_for_prompt(technique_id, include_mitigations=True)


def get_suggested_techniques_context(
    process_name: str = None, cmd_line: str = None, alert_title: str = None, max_techniques: int = 3
) -> str:
    """
    根据告警特征获取推荐技术的上下文用于Prompt注入

    Args:
        process_name: 进程名
        cmd_line: 命令行
        alert_title: 告警标题
        max_techniques: 最多返回的技术数量

    Returns:
        Markdown格式的知识上下文
    """
    kb = get_attack_kb()

    suggestions = kb.suggest_techniques_from_alert(
        process_name=process_name, cmd_line=cmd_line, alert_title=alert_title, limit=max_techniques
    )

    if not suggestions:
        return ""

    context_parts = [
        "# MITRE ATT&CK 相关技术参考",
        "",
        "以下是根据告警特征识别的可能相关的ATT&CK技术:",
        "",
    ]

    for i, tech in enumerate(suggestions, 1):
        context_parts.append(f"## {i}. {tech.technique_id} - {tech.name}")
        context_parts.append("")
        context_parts.append(f"**所属战术**: {', '.join(tech.tactic_ids)}")
        context_parts.append(f"**适用平台**: {', '.join(tech.platforms)}")
        context_parts.append("")
        context_parts.append(f"**描述**: {tech.description[:300]}...")
        context_parts.append("")
        if tech.detection:
            context_parts.append(f"**检测方法**: {tech.detection[:200]}...")
            context_parts.append("")
        context_parts.append("---")
        context_parts.append("")

    return "\n".join(context_parts)
