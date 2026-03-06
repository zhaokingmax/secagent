#!/usr/bin/env python3
"""
MITRE ATT&CK 知识库下载脚本

功能:
1. 从 MITRE 官方 STIX 数据源下载完整的 ATT&CK 知识库
2. 解析并提取 Tactics、Techniques、Sub-techniques、Mitigations
3. 建立技术↔战术、技术↔缓解措施的关联关系
4. 输出结构化JSON文件供智能体使用

数据源: https://github.com/mitre/cti
使用库: mitreattack-python (官方推荐)

输出文件:
- knowledge/mitre_attack/tactics.json       战术(14个)
- knowledge/mitre_attack/techniques.json    技术+子技术(200+)
- knowledge/mitre_attack/mitigations.json   缓解措施
- knowledge/mitre_attack/relationships.json 关联关系
- knowledge/mitre_attack/metadata.json      元数据(版本、更新时间)
"""

import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from mitreattack.attackToExcel import attackToExcel
except ImportError:
    print("错误: 请先安装 mitreattack-python")
    print("运行: pip install mitreattack-python")
    sys.exit(1)


OUTPUT_DIR = Path(__file__).parent.parent / "knowledge" / "mitre_attack"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def to_iso_string(value) -> str:
    """将日期对象转换为ISO格式字符串"""
    if value is None:
        return ""
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def download_attack_data(domain: str = "enterprise-attack") -> List[Dict]:
    """
    下载 MITRE ATT&CK STIX 数据

    Args:
        domain: "enterprise-attack" / "mobile-attack" / "ics-attack"

    Returns:
        STIX对象列表
    """
    print(f"[1/6] 正在从 MITRE CTI 下载 {domain} 数据...")

    memory_store = attackToExcel.get_stix_data(domain)
    stix_objects = memory_store.source.query()

    print(f"   ✓ 下载完成，共 {len(stix_objects)} 个STIX对象")
    return stix_objects


def parse_tactics(stix_objects: List[Dict]) -> List[Dict]:
    """解析战术 (Tactics) - 如 Initial Access, Execution 等"""
    print("[2/6] 解析战术 (Tactics)...")

    tactics = []
    for obj in stix_objects:
        if obj.get("type") == "x-mitre-tactic" and not obj.get("revoked", False):
            tactic = {
                "id": obj.get("x_mitre_shortname", ""),
                "tactic_id": "",
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
                "url": "",
                "created": to_iso_string(obj.get("created")),
                "modified": to_iso_string(obj.get("modified")),
            }

            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    tactic["tactic_id"] = ref.get("external_id", "")
                    tactic["url"] = ref.get("url", "")
                    break

            tactics.append(tactic)

    tactics.sort(key=lambda x: x["tactic_id"])

    print(f"   ✓ 解析完成，共 {len(tactics)} 个战术")
    return tactics


def parse_techniques(stix_objects: List[Dict]) -> List[Dict]:
    """解析技术和子技术 (Techniques & Sub-techniques)"""
    print("[3/6] 解析技术和子技术 (Techniques)...")

    techniques = []
    for obj in stix_objects:
        if obj.get("type") == "attack-pattern" and not obj.get("revoked", False):
            tech_id = ""
            url = ""
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    tech_id = ref.get("external_id", "")
                    url = ref.get("url", "")
                    break

            if not tech_id:
                continue

            is_subtechnique = "." in tech_id

            tactic_ids = []
            for phase in obj.get("kill_chain_phases", []):
                if phase.get("kill_chain_name") == "mitre-attack":
                    tactic_ids.append(phase.get("phase_name", "").upper())

            technique = {
                "technique_id": tech_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
                "is_subtechnique": is_subtechnique,
                "parent_id": tech_id.split(".")[0] if is_subtechnique else None,
                "tactic_ids": tactic_ids,
                "platforms": obj.get("x_mitre_platforms", []),
                "data_sources": obj.get("x_mitre_data_sources", []),
                "permissions_required": obj.get("x_mitre_permissions_required", []),
                "system_requirements": obj.get("x_mitre_system_requirements", []),
                "detection": obj.get("x_mitre_detection", ""),
                "mitigation_ids": [],
                "url": url,
                "created": to_iso_string(obj.get("created")),
                "modified": to_iso_string(obj.get("modified")),
            }

            techniques.append(technique)

    techniques.sort(key=lambda x: x["technique_id"])

    print(f"   ✓ 解析完成，共 {len(techniques)} 项 (含子技术)")
    print(f"     - 主技术: {sum(1 for t in techniques if not t['is_subtechnique'])}")
    print(f"     - 子技术: {sum(1 for t in techniques if t['is_subtechnique'])}")

    return techniques


def parse_mitigations(stix_objects: List[Dict]) -> List[Dict]:
    """解析缓解措施 (Mitigations)"""
    print("[4/6] 解析缓解措施 (Mitigations)...")

    mitigations = []
    for obj in stix_objects:
        if obj.get("type") == "course-of-action" and not obj.get("revoked", False):
            mit_id = ""
            url = ""
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    mit_id = ref.get("external_id", "")
                    url = ref.get("url", "")
                    break

            if not mit_id:
                continue

            mitigation = {
                "mitigation_id": mit_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
                "url": url,
                "created": to_iso_string(obj.get("created")),
                "modified": to_iso_string(obj.get("modified")),
            }

            mitigations.append(mitigation)

    mitigations.sort(key=lambda x: x["mitigation_id"])

    print(f"   ✓ 解析完成，共 {len(mitigations)} 个缓解措施")
    return mitigations


def parse_relationships(stix_objects: List[Dict], techniques: List[Dict]) -> Dict[str, List[Dict]]:
    """
    解析关联关系:
    - technique_mitigations: 技术→缓解措施
    """
    print("[5/6] 解析关联关系 (Relationships)...")

    tech_id_map = {}
    mit_id_map = {}

    for obj in stix_objects:
        obj_id = obj.get("id", "")
        if obj.get("type") == "attack-pattern":
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    tech_id_map[obj_id] = ref.get("external_id", "")
                    break
        elif obj.get("type") == "course-of-action":
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    mit_id_map[obj_id] = ref.get("external_id", "")
                    break

    technique_mitigations = []
    technique_examples = []

    for obj in stix_objects:
        if obj.get("type") != "relationship":
            continue

        rel_type = obj.get("relationship_type", "")
        source_ref = obj.get("source_ref", "")
        target_ref = obj.get("target_ref", "")

        if rel_type == "mitigates" and target_ref in tech_id_map and source_ref in mit_id_map:
            technique_mitigations.append(
                {
                    "technique_id": tech_id_map[target_ref],
                    "mitigation_id": mit_id_map[source_ref],
                    "description": obj.get("description", ""),
                }
            )

    relationships = {
        "technique_mitigations": technique_mitigations,
        "technique_examples": technique_examples,
    }

    print(f"   ✓ 解析完成")
    print(f"     - 技术→缓解措施: {len(relationships['technique_mitigations'])}")

    return relationships


def enhance_techniques_with_mitigations(techniques: List[Dict], relationships: Dict[str, List[Dict]]) -> List[Dict]:
    """将缓解措施关联到技术"""
    print("[6/6] 增强技术数据: 关联缓解措施...")

    tech_map = {t["technique_id"]: t for t in techniques}

    for rel in relationships["technique_mitigations"]:
        tech_id = rel["technique_id"]
        if tech_id in tech_map:
            tech_map[tech_id]["mitigation_ids"].append(rel["mitigation_id"])

    print(f"   ✓ 完成")
    return techniques


def save_to_json(data: Any, filename: str):
    """保存为JSON文件"""
    filepath = OUTPUT_DIR / filename
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(f"   ✓ 已保存: {filepath}")


def main():
    """主函数"""
    print("=" * 70)
    print("MITRE ATT&CK 知识库下载工具")
    print("=" * 70)
    print(f"输出目录: {OUTPUT_DIR.absolute()}")
    print()

    start_time = datetime.now()

    try:
        stix_objects = download_attack_data("enterprise-attack")

        tactics = parse_tactics(stix_objects)
        techniques = parse_techniques(stix_objects)
        mitigations = parse_mitigations(stix_objects)
        relationships = parse_relationships(stix_objects, techniques)

        techniques = enhance_techniques_with_mitigations(techniques, relationships)

        print("\n保存数据文件...")
        save_to_json(tactics, "tactics.json")
        save_to_json(techniques, "techniques.json")
        save_to_json(mitigations, "mitigations.json")
        save_to_json(relationships, "relationships.json")

        metadata = {
            "attack_version": "latest",
            "download_time": datetime.now().isoformat(),
            "domain": "enterprise-attack",
            "statistics": {
                "tactics": len(tactics),
                "techniques": sum(1 for t in techniques if not t["is_subtechnique"]),
                "sub_techniques": sum(1 for t in techniques if t["is_subtechnique"]),
                "mitigations": len(mitigations),
                "relationships": {
                    "mitigations": len(relationships["technique_mitigations"]),
                    "examples": len(relationships["technique_examples"]),
                },
            },
        }
        save_to_json(metadata, "metadata.json")

        duration = (datetime.now() - start_time).total_seconds()
        print()
        print("=" * 70)
        print(f"✓ 下载完成！耗时: {duration:.1f} 秒")
        print(f"✓ 文件位置: {OUTPUT_DIR.absolute()}")
        print("=" * 70)

    except Exception as e:
        print(f"\n✗ 错误: {e}")
        import traceback

        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
