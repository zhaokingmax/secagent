"""
MITRE ATT&CK 知识库服务

提供对本地ATT&CK数据的查询接口，供Agent工具和Prompt注入使用。

核心功能:
1. 按ID查询技术/战术/缓解措施详情
2. 按关键词匹配相关技术
3. 根据告警特征推荐相关技术
4. 生成用于Prompt注入的知识上下文
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

KNOWLEDGE_DIR = Path(__file__).parent / "mitre_attack"


@dataclass
class Technique:
    """ATT&CK 技术数据结构"""

    technique_id: str
    name: str
    description: str
    is_subtechnique: bool
    parent_id: Optional[str]
    tactic_ids: List[str]
    platforms: List[str]
    data_sources: List[str]
    detection: str
    mitigation_ids: List[str]
    url: str


@dataclass
class Tactic:
    """ATT&CK 战术数据结构"""

    tactic_id: str
    name: str
    description: str
    url: str


@dataclass
class Mitigation:
    """ATT&CK 缓解措施数据结构"""

    mitigation_id: str
    name: str
    description: str
    url: str


class AttackKnowledgeBase:
    """
    ATT&CK 知识库服务

    加载本地JSON数据，提供查询接口
    """

    _instance: Optional["AttackKnowledgeBase"] = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._loaded = False
        return cls._instance

    def __init__(self):
        if self._loaded:
            return

        self._tactics: Dict[str, Tactic] = {}
        self._techniques: Dict[str, Technique] = {}
        self._mitigations: Dict[str, Mitigation] = {}
        self._technique_mitigations: Dict[str, List[str]] = {}

        self._load_data()
        self._loaded = True

    def _load_data(self):
        """加载JSON数据"""
        tactics_file = KNOWLEDGE_DIR / "tactics.json"
        techniques_file = KNOWLEDGE_DIR / "techniques.json"
        mitigations_file = KNOWLEDGE_DIR / "mitigations.json"
        relationships_file = KNOWLEDGE_DIR / "relationships.json"

        if not techniques_file.exists():
            raise FileNotFoundError(f"ATT&CK 数据未下载，请先运行: python scripts/download_attack.py")

        with open(tactics_file, "r", encoding="utf-8") as f:
            tactics_data = json.load(f)
            for t in tactics_data:
                tactic = Tactic(
                    tactic_id=t["tactic_id"],
                    name=t["name"],
                    description=t.get("description", ""),
                    url=t.get("url", ""),
                )
                self._tactics[t["tactic_id"]] = tactic
                self._tactics[t["id"]] = tactic

        with open(techniques_file, "r", encoding="utf-8") as f:
            techniques_data = json.load(f)
            for t in techniques_data:
                tech = Technique(
                    technique_id=t["technique_id"],
                    name=t["name"],
                    description=t.get("description", ""),
                    is_subtechnique=t.get("is_subtechnique", False),
                    parent_id=t.get("parent_id"),
                    tactic_ids=t.get("tactic_ids", []),
                    platforms=t.get("platforms", []),
                    data_sources=t.get("data_sources", []),
                    detection=t.get("detection", ""),
                    mitigation_ids=t.get("mitigation_ids", []),
                    url=t.get("url", ""),
                )
                self._techniques[t["technique_id"]] = tech

        with open(mitigations_file, "r", encoding="utf-8") as f:
            mitigations_data = json.load(f)
            for m in mitigations_data:
                mitigation = Mitigation(
                    mitigation_id=m["mitigation_id"],
                    name=m["name"],
                    description=m.get("description", ""),
                    url=m.get("url", ""),
                )
                self._mitigations[m["mitigation_id"]] = mitigation

        with open(relationships_file, "r", encoding="utf-8") as f:
            relationships_data = json.load(f)
            for rel in relationships_data.get("technique_mitigations", []):
                tech_id = rel["technique_id"]
                mit_id = rel["mitigation_id"]
                if tech_id not in self._technique_mitigations:
                    self._technique_mitigations[tech_id] = []
                self._technique_mitigations[tech_id].append(mit_id)

    def get_technique(self, technique_id: str) -> Optional[Technique]:
        """按ID查询技术"""
        return self._techniques.get(technique_id)

    def get_tactic(self, tactic_id: str) -> Optional[Tactic]:
        """按ID查询战术"""
        return self._tactics.get(tactic_id)

    def get_mitigation(self, mitigation_id: str) -> Optional[Mitigation]:
        """按ID查询缓解措施"""
        return self._mitigations.get(mitigation_id)

    def get_techniques_by_tactic(self, tactic_id: str) -> List[Technique]:
        """获取某个战术下的所有技术"""
        return [tech for tech in self._techniques.values() if tactic_id in tech.tactic_ids]

    def search_techniques(self, keyword: str, limit: int = 10) -> List[Technique]:
        """
        按关键词搜索技术

        Args:
            keyword: 搜索关键词(如 "reverse shell", "powershell")
            limit: 返回结果数量限制

        Returns:
            匹配的技术列表
        """
        keyword_lower = keyword.lower()
        results = []

        for tech in self._techniques.values():
            score = 0

            if keyword_lower in tech.name.lower():
                score += 10
            if keyword_lower in tech.description.lower():
                score += 5
            if keyword_lower in tech.technique_id.lower():
                score += 8

            if score > 0:
                results.append((score, tech))

        results.sort(key=lambda x: (-x[0], x[1].technique_id))
        return [tech for _, tech in results[:limit]]

    def get_technique_context_for_prompt(self, technique_id: str, include_mitigations: bool = True) -> str:
        """
        生成技术详情的Prompt上下文

        Args:
            technique_id: 技术ID (如 T1059.004)
            include_mitigations: 是否包含缓解措施

        Returns:
            Markdown格式的知识上下文
        """
        tech = self.get_technique(technique_id)
        if not tech:
            return f"未找到技术: {technique_id}"

        context_parts = [
            f"## MITRE ATT&CK: {tech.technique_id} - {tech.name}",
            "",
            f"**URL**: {tech.url}",
            "",
            f"**所属战术**: {', '.join(tech.tactic_ids) if tech.tactic_ids else 'N/A'}",
            "",
            f"**适用平台**: {', '.join(tech.platforms) if tech.platforms else 'N/A'}",
            "",
            "### 技术描述",
            tech.description,
        ]

        if tech.detection:
            context_parts.extend(
                [
                    "",
                    "### 检测方法",
                    tech.detection,
                ]
            )

        if include_mitigations and tech.mitigation_ids:
            context_parts.extend(
                [
                    "",
                    "### 缓解措施",
                ]
            )
            for mit_id in tech.mitigation_ids[:5]:
                mit = self.get_mitigation(mit_id)
                if mit:
                    context_parts.append(f"- **{mit.mitigation_id}**: {mit.name}")

        return "\n".join(context_parts)

    def suggest_techniques_from_alert(
        self, process_name: str = None, cmd_line: str = None, alert_title: str = None, limit: int = 5
    ) -> List[Technique]:
        """
        根据告警特征推荐相关ATT&CK技术

        Args:
            process_name: 进程名
            cmd_line: 命令行
            alert_title: 告警标题
            limit: 返回数量限制

        Returns:
            推荐的技术列表
        """
        keywords = []

        if process_name:
            keywords.append(process_name.lower())

        if cmd_line:
            patterns = {
                "reverse shell": "reverse shell",
                "/dev/tcp": "reverse shell",
                "nc -e": "netcat",
                "ncat -e": "netcat",
                "bash -i": "interactive shell",
                "powershell": "powershell",
                "cmd.exe": "command shell",
                "wget": "download",
                "curl": "download",
                "base64": "obfuscation",
                "crontab": "persistence",
                "ssh": "ssh",
            }

            cmd_lower = cmd_line.lower()
            for pattern, keyword in patterns.items():
                if pattern in cmd_lower:
                    keywords.append(keyword)

        if alert_title:
            alert_lower = alert_title.lower()

            title_keywords = {
                "reverse shell": "reverse shell",
                "反弹": "reverse shell",
                "lateral": "lateral movement",
                "横向": "lateral movement",
                "privilege": "privilege escalation",
                "提权": "privilege escalation",
                "persistence": "persistence",
                "持久化": "persistence",
                "exfil": "exfiltration",
                "渗出": "exfiltration",
            }

            for pattern, keyword in title_keywords.items():
                if pattern in alert_lower:
                    keywords.append(keyword)

        unique_keywords = list(set(keywords))
        all_results = []

        for keyword in unique_keywords:
            results = self.search_techniques(keyword, limit=limit)
            all_results.extend(results)

        seen_ids = set()
        unique_results = []
        for tech in all_results:
            if tech.technique_id not in seen_ids:
                seen_ids.add(tech.technique_id)
                unique_results.append(tech)

        return unique_results[:limit]

    def get_all_tactics(self) -> List[Tactic]:
        """获取所有战术"""
        return sorted([t for t in self._tactics.values() if t.tactic_id], key=lambda x: x.tactic_id)

    def get_statistics(self) -> Dict:
        """获取知识库统计信息"""
        metadata_file = KNOWLEDGE_DIR / "metadata.json"
        if metadata_file.exists():
            with open(metadata_file, "r", encoding="utf-8") as f:
                return json.load(f)

        return {
            "tactics": len(self._tactics) // 2,
            "techniques": len(self._techniques),
            "mitigations": len(self._mitigations),
        }


_kb_instance: Optional[AttackKnowledgeBase] = None


def get_attack_kb() -> AttackKnowledgeBase:
    """获取ATT&CK知识库单例"""
    global _kb_instance
    if _kb_instance is None:
        _kb_instance = AttackKnowledgeBase()
    return _kb_instance
