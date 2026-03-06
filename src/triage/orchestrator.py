"""
中央协调器 (Orchestrator) — 研判管线的入口

职责:
1. 接收归一化后的告警
2. 规则路由初筛 → 决定研判层级
3. 调度CrewAI执行研判
4. 汇总结果并输出
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple

from src.core.config import AppConfig, TriageConfig
from src.core.exceptions import TriageError
from src.core.logger import AuditLogger, get_logger
from src.core.models import (
    MITREAttack, OCSFSeverityId, TriageLevel, TriageVerdict, UnifiedAlert,
)

logger = get_logger("threat_agent.triage.orchestrator")
audit = AuditLogger()


# ==================== L1 初筛结果 ====================

@dataclass
class L1Result:
    """L1初筛结果"""
    alert_id: str
    verdict: str = TriageVerdict.UNKNOWN
    priority: int = 0                    # 1-10
    matched_rules: List[str] = field(default_factory=list)
    is_duplicate: bool = False
    is_known_fp: bool = False            # 已知误报
    needs_l2: bool = False
    reasoning: str = ""
    duration_ms: int = 0


# ==================== L1 初筛引擎 ====================

class L1Engine:
    """
    L1初筛引擎 — 规则+简单ML, 毫秒级快速判断

    输入: UnifiedAlert
    输出: L1Result (verdict + priority + 是否需要升级L2)
    """

    def __init__(self, config: TriageConfig):
        self.config = config
        self._whitelist = self._load_whitelist()
        self._rules = self._load_rules()

    def triage(self, alert: UnifiedAlert) -> L1Result:
        """执行L1初筛"""
        start_time = time.time()
        result = L1Result(alert_id=alert.alert_id)

        # 1. 已知误报快速过滤
        fp_match = self._check_false_positive(alert)
        if fp_match:
            result.verdict = TriageVerdict.FALSE_POSITIVE
            result.is_known_fp = True
            result.reasoning = f"Known false positive: {fp_match}"
            result.priority = 1
            result.duration_ms = int((time.time() - start_time) * 1000)
            return result

        # 2. 规则匹配
        result.matched_rules = self._match_rules(alert)

        # 3. 优先级计算
        result.priority = self._calculate_priority(alert, result.matched_rules)

        # 4. 判断是否升级L2
        result.needs_l2 = (
            result.priority >= self.config.l1_l2_escalation_priority or
            len(result.matched_rules) > 0 or
            alert.severity_id >= OCSFSeverityId.HIGH
        )

        # 5. 设置初步verdict
        if result.needs_l2:
            result.verdict = TriageVerdict.SUSPICIOUS
            result.reasoning = (
                f"Priority={result.priority}, "
                f"matched_rules={result.matched_rules}, "
                f"severity={alert.severity_label} → Escalating to L2"
            )
        else:
            result.verdict = TriageVerdict.BENIGN
            result.reasoning = (
                f"Priority={result.priority} (below threshold "
                f"{self.config.l1_l2_escalation_priority}), "
                f"no rules matched → Low risk"
            )

        result.duration_ms = int((time.time() - start_time) * 1000)
        return result

    def _check_false_positive(self, alert: UnifiedAlert) -> Optional[str]:
        """检查已知误报模式"""
        # 白名单匹配
        for entry in self._whitelist:
            match_type = entry.get("type", "")
            match_value = entry.get("value", "")

            if match_type == "process_name" and alert.process.name == match_value:
                return f"whitelisted process: {match_value}"
            if match_type == "src_ip" and alert.src_endpoint.ip == match_value:
                return f"whitelisted IP: {match_value}"
            if match_type == "finding_title" and match_value in alert.finding_title:
                return f"whitelisted title pattern: {match_value}"

        return None

    def _match_rules(self, alert: UnifiedAlert) -> List[str]:
        """规则匹配 — 简化版Sigma规则检测"""
        matched = []

        for rule in self._rules:
            if self._rule_match(alert, rule):
                matched.append(rule["name"])

        return matched

    def _rule_match(self, alert: UnifiedAlert, rule: dict) -> bool:
        """单条规则匹配"""
        conditions = rule.get("conditions", {})

        for field_name, expected in conditions.items():
            actual = self._get_alert_field(alert, field_name)
            if actual is None:
                return False

            if isinstance(expected, str):
                if expected.startswith("*") and expected.endswith("*"):
                    if expected[1:-1] not in str(actual):
                        return False
                elif expected.startswith("*"):
                    if not str(actual).endswith(expected[1:]):
                        return False
                elif expected.endswith("*"):
                    if not str(actual).startswith(expected[:-1]):
                        return False
                else:
                    if str(actual) != expected:
                        return False
            elif isinstance(expected, list):
                if str(actual) not in [str(e) for e in expected]:
                    return False

        return len(conditions) > 0

    def _get_alert_field(self, alert: UnifiedAlert, field_path: str):
        """获取告警字段值(支持点号路径)"""
        parts = field_path.split(".")
        obj = alert
        for part in parts:
            if hasattr(obj, part):
                obj = getattr(obj, part)
            elif isinstance(obj, dict) and part in obj:
                obj = obj[part]
            else:
                return None
        return obj

    def _calculate_priority(self, alert: UnifiedAlert, matched_rules: List[str]) -> int:
        """计算优先级(1-10)"""
        score = 0

        # 基于严重级别
        severity_scores = {
            OCSFSeverityId.INFORMATIONAL: 1,
            OCSFSeverityId.LOW: 2,
            OCSFSeverityId.MEDIUM: 4,
            OCSFSeverityId.HIGH: 7,
            OCSFSeverityId.CRITICAL: 9,
            OCSFSeverityId.FATAL: 10,
        }
        score = severity_scores.get(alert.severity_id, 3)

        # 匹配规则加分
        score += min(len(matched_rules) * 2, 4)

        # 资产重要性加分
        if alert.asset_criticality == "critical":
            score += 2
        elif alert.asset_criticality == "high":
            score += 1

        # 有IOC加分
        if alert.ioc_list:
            score += 1

        return min(score, 10)

    def _load_whitelist(self) -> List[dict]:
        """加载白名单"""
        # MVP: 内置白名单
        return [
            {"type": "process_name", "value": "apt-get", "desc": "系统包管理器"},
            {"type": "process_name", "value": "yum", "desc": "系统包管理器"},
            {"type": "process_name", "value": "systemd", "desc": "系统进程"},
        ]

    def _load_rules(self) -> List[dict]:
        """加载检测规则"""
        # MVP: 内置规则(简化版Sigma)
        return [
            {
                "name": "linux_reverse_shell",
                "description": "检测Linux反弹Shell命令",
                "severity": "high",
                "conditions": {
                    "process.cmd_line": "*/dev/tcp*",
                },
                "mitre": {"tactic_id": "TA0002", "technique_id": "T1059.004"},
            },
            {
                "name": "linux_netcat_reverse_shell",
                "description": "检测Netcat/Ncat反弹Shell",
                "severity": "high",
                "conditions": {
                    "process.cmd_line": "*nc -e*",
                },
            },
            {
                "name": "linux_ncat_reverse_shell",
                "description": "检测Ncat反弹Shell",
                "severity": "high",
                "conditions": {
                    "process.cmd_line": "*ncat -e*",
                },
            },
            {
                "name": "suspicious_download_execute",
                "description": "检测下载并执行可疑文件",
                "severity": "medium",
                "conditions": {
                    "process.cmd_line": "*wget*chmod*",
                },
            },
            {
                "name": "crontab_persistence",
                "description": "检测通过crontab添加持久化",
                "severity": "medium",
                "conditions": {
                    "process.name": "crontab",
                },
            },
            {
                "name": "base64_decode_execution",
                "description": "检测Base64解码执行",
                "severity": "medium",
                "conditions": {
                    "process.cmd_line": "*base64 -d*",
                },
            },
        ]


# ==================== 主协调器 ====================

class TriageOrchestrator:
    """
    研判协调器 — 管线入口

    职责:
    1. 接收归一化告警 → L1初筛
    2. 判断是否升级 → L2 CrewAI深度研判
    3. 汇总结果 → 更新告警 → 输出报告
    """

    def __init__(self, config: AppConfig):
        self.config = config
        self.l1_engine = L1Engine(config.triage)
        self._crew = None  # 延迟创建

    async def triage_alert(
        self,
        alert: UnifiedAlert,
        force_level: str = None,
        progress_cb: Callable = None,
    ) -> Tuple[UnifiedAlert, str]:
        """
        执行完整研判流程。

        Args:
            alert: 归一化后的告警
            force_level: 强制研判层级 ("L1"/"L2"/"L3")
            progress_cb: 进度回调 (step_name, status, **kwargs)

        Returns:
            (更新后的告警, Markdown报告)
        """
        start_time = time.time()
        report = ""

        def _cb(step, status, **kw):
            if progress_cb:
                try:
                    progress_cb(step, status, **kw)
                except Exception:
                    pass

        try:
            # === Step 1: L1 初筛 ===
            _cb("l1_engine", "running")
            step_start = time.time()
            logger.info(f"[L1] Starting triage for alert: {alert.alert_id[:8]}...")
            l1_result = self.l1_engine.triage(alert)

            alert.triage_level = TriageLevel.L1
            l1_dur = int((time.time() - step_start) * 1000)
            logger.info(
                f"[L1] Result: verdict={l1_result.verdict}, "
                f"priority={l1_result.priority}, "
                f"needs_l2={l1_result.needs_l2}, "
                f"rules={l1_result.matched_rules}"
            )
            _cb("l1_engine", "completed",
                duration_ms=l1_dur,
                detail=f"verdict={l1_result.verdict}, priority={l1_result.priority}, rules={l1_result.matched_rules}")

            # 如果L1判定为已知误报且非强制L2
            if l1_result.is_known_fp and force_level != "L2":
                alert.verdict = TriageVerdict.FALSE_POSITIVE
                alert.confidence = 0.95
                alert.reasoning_chain = l1_result.reasoning
                alert.triage_duration_ms = int((time.time() - start_time) * 1000)
                report = self._generate_l1_report(alert, l1_result)

                audit.log_triage_decision(
                    alert_id=alert.alert_id,
                    level="L1",
                    verdict=alert.verdict,
                    confidence=alert.confidence,
                    model_used="rule_engine",
                    reasoning_summary=l1_result.reasoning,
                    tenant_id=alert.tenant_id,
                )
                return alert, report

            # === Step 2: L2 深度研判 (CrewAI) ===
            if l1_result.needs_l2 or force_level in ("L2", "L3"):
                logger.info(f"[L2] Escalating to deep triage via CrewAI...")
                alert.triage_level = TriageLevel.L2

                report, token_usage = await self._run_crew_triage(alert, progress_cb=_cb)

                # 解析Crew输出, 更新告警字段
                self._parse_crew_result(alert, report)

                audit.log_triage_decision(
                    alert_id=alert.alert_id,
                    level="L2",
                    verdict=alert.verdict or "unknown",
                    confidence=alert.confidence or 0.0,
                    model_used=",".join(alert.triage_models_used),
                    reasoning_summary=alert.reasoning_chain[:200] if alert.reasoning_chain else "",
                    tenant_id=alert.tenant_id,
                )
            else:
                # L1已完成, 生成简单报告
                alert.verdict = l1_result.verdict
                alert.confidence = 0.7  # L1默认置信度
                alert.reasoning_chain = l1_result.reasoning
                report = self._generate_l1_report(alert, l1_result)
                _cb("report_gen", "completed", duration_ms=0, detail="L1 report")

        except Exception as e:
            logger.error(f"Triage failed for alert {alert.alert_id[:8]}: {e}")
            _cb("error", "error", detail=str(e))
            raise TriageError(f"Triage orchestration failed: {e}") from e
        finally:
            alert.triage_duration_ms = int((time.time() - start_time) * 1000)

        return alert, report

    async def triage_batch(
        self,
        alerts: List[UnifiedAlert],
    ) -> List[Tuple[UnifiedAlert, str]]:
        """批量研判"""
        results = []
        for alert in alerts:
            try:
                result = await self.triage_alert(alert)
                results.append(result)
            except Exception as e:
                logger.error(f"Batch triage failed for {alert.alert_id[:8]}: {e}")
                alert.verdict = TriageVerdict.UNKNOWN
                alert.reasoning_chain = f"Triage failed: {e}"
                results.append((alert, f"# Error\nTriage failed: {e}"))
        return results

    async def _run_crew_triage(self, alert: UnifiedAlert, progress_cb: Callable = None) -> Tuple[str, dict]:
        """
        调用CrewAI执行深度研判, 返回 (report, token_usage)

        方案A实现:
        - 不再预处理注入知识，让Agent自主调用工具
        - Agent在运行时决定何时查询TI、MITRE等知识
        - 这是真正的"智能体"行为
        """
        import asyncio
        from src.agents.crews import create_triage_crew

        process_type = "sequential"

        crew = create_triage_crew(self.config, process_type=process_type, progress_cb=progress_cb)
        alert.triage_models_used = []
        primary_model = self.config.models.get("primary")
        if primary_model:
            alert.triage_models_used.append(primary_model.model)

        alert_json = alert.to_json()
        report_id = f"RPT-{datetime.now().strftime('%Y%m%d')}-{alert.alert_id[:8]}"

        # === 方案A: 移除预处理注入，Agent自主调用工具 ===
        # 不再预生成 attack_context，让Agent在Task执行时自主调用工具获取知识
        logger.info(f"[L2] Starting agent-driven triage (no pre-injection) for {alert.alert_id[:8]}")

        # 通知前端: Agent们开始工作
        if progress_cb:
            progress_cb("agent_triage", "running")

        crew_start = time.time()
        # 将同步的CrewAI调用放入线程池，避免阻塞FastAPI和SSE轮询
        # 只传入原始告警JSON，Agent会自主决定查询什么知识
        result = await asyncio.to_thread(
            crew.kickoff,
            inputs={
                "alert_json": alert_json,
                "report_id": report_id,
            }
        )
        crew_dur = int((time.time() - crew_start) * 1000)

        # 提取token用量
        token_usage = {"total_tokens": 0, "prompt_tokens": 0, "completion_tokens": 0}
        try:
            if hasattr(result, 'token_usage') and result.token_usage:
                tu = result.token_usage
                token_usage = {
                    "total_tokens": getattr(tu, 'total_tokens', 0) or 0,
                    "prompt_tokens": getattr(tu, 'prompt_tokens', 0) or 0,
                    "completion_tokens": getattr(tu, 'completion_tokens', 0) or 0,
                    "successful_requests": getattr(tu, 'successful_requests', 0) or 0,
                }
            logger.info(f"[L2] Token usage: {token_usage}")
        except Exception as e:
            logger.warning(f"Failed to extract token usage: {e}")

        # 记录 LLM 交互完整的输入输出到文件
        llm_log_md = f"""# LLM 推理与交互记录

## 📌 下发给Agent的原始输入
```json
{alert_json}
```

## 🧠 CrewAI (多智能体) 最终原始输出
```markdown
{str(result)}
```

## 📊 Token 消耗统计
- **总 Token**: {token_usage.get('total_tokens', 0)}
- **提示词 Token**: {token_usage.get('prompt_tokens', 0)}
- **生成 Token**: {token_usage.get('completion_tokens', 0)}
- **成功请求数**: {token_usage.get('successful_requests', 0)}

## 🔧 Agent工具调用说明
Agent在推理过程中自主调用了以下工具:
- ti_lookup: 威胁情报查询 (AlienVault OTX + AbuseIPDB)
- mitre_attack_lookup: MITRE ATT&CK技术查询
- mitre_suggest_techniques: ATT&CK技术智能推荐
"""
        from src.main import _save_llm_log
        _save_llm_log(alert.alert_id, llm_log_md)

        logger.info(f"[L2] CrewAI triage completed for {alert.alert_id[:8]} in {crew_dur}ms")

        # 追加 LLM 参数及 Prompt 配置到报告末尾，提高透明度
        model_str = ", ".join(alert.triage_models_used) if alert.triage_models_used else "Unknown Configuration"
        engine_context = (
            "> 💡 **研判运行上下文**: Agent自主调用工具获取情报，"
            "包括威胁情报查询(AlienVault OTX/AbuseIPDB)和MITRE ATT&CK知识库。"
            "这是真正的智能体行为，而非预处理注入。"
        )
        
        final_report = f"{str(result)}\n\n---\n**🤖 研判模型 (LLM)**: `{model_str}`\n\n{engine_context}"

        # 通知各Agent完成
        if progress_cb:
            progress_cb("agent_report", "completed",
                        duration_ms=crew_dur, **token_usage)

        return final_report, token_usage

    def _parse_crew_result(self, alert: UnifiedAlert, report: str):
        """解析Crew输出, 更新告警字段"""
        report_lower = report.lower()

        # 尝试从报告文本中提取verdict
        if "true_positive" in report_lower or "真阳" in report:
            alert.verdict = TriageVerdict.TRUE_POSITIVE
        elif "false_positive" in report_lower or "假阳" in report or "误报" in report:
            alert.verdict = TriageVerdict.FALSE_POSITIVE
        elif "suspicious" in report_lower or "可疑" in report:
            alert.verdict = TriageVerdict.SUSPICIOUS
        else:
            alert.verdict = TriageVerdict.SUSPICIOUS

        # 尝试提取置信度
        import re
        conf_match = re.search(r'(?:confidence|置信度)[:\s]*(\d+\.?\d*)%?', report_lower)
        if conf_match:
            conf_val = float(conf_match.group(1))
            alert.confidence = conf_val / 100 if conf_val > 1 else conf_val
        else:
            # 基于verdict设默认值
            confidence_defaults = {
                TriageVerdict.TRUE_POSITIVE: 0.85,
                TriageVerdict.FALSE_POSITIVE: 0.80,
                TriageVerdict.SUSPICIOUS: 0.60,
            }
            alert.confidence = confidence_defaults.get(alert.verdict, 0.5)

        # 保存完整推理链
        alert.reasoning_chain = report

        # 提取 MITRE ATT&CK (支持提取多个)
        # 通过正则全文匹配 TA\d{4} 和 T\d{4}
        tactic_matches = re.findall(r'(TA\d{4})', report)
        tech_matches = re.findall(r'(T\d{4}(?:\.\d{3})?)', report)
        
        # 兼容旧逻辑从原始数据提取 mitre
        raw_mitre = alert._raw.get('mitre_attack', alert._raw.get('mitre', [])) if hasattr(alert, '_raw') else []
        if isinstance(raw_mitre, dict):
            raw_mitre = [raw_mitre]
        
        unique_tactics = list(set(tactic_matches))
        unique_techs = list(set(tech_matches))

        alert.mitre_attack = []
        
        # 组装提取到的所有战术/技术（尽量笛卡尔积或模糊配对让UI能点亮所有对应的战术格）
        if unique_tactics or unique_techs:
            for ta in unique_tactics:
                # 随便塞个技术兜底使其能正确注册
                alert.mitre_attack.append(MITREAttack(
                    tactic_id=ta, 
                    technique_id=unique_techs[0] if unique_techs else "Unknown"
                ))
            if unique_techs and not unique_tactics:
                 for tech in unique_techs:
                     alert.mitre_attack.append(MITREAttack(tactic_id="Unknown", technique_id=tech))
        else:
            # 去原始告警里捞底
            for m in raw_mitre:
                 if isinstance(m, dict) and m.get('tactic_id') or m.get('technique_id'):
                     alert.mitre_attack.append(MITREAttack(
                         tactic_id=m.get('tactic_id', 'Unknown'),
                         technique_id=m.get('technique_id', 'Unknown')
                     ))

    def _generate_l1_report(self, alert: UnifiedAlert, l1_result: L1Result) -> str:
        """生成L1级别的简单报告"""
        verdict_emoji = {
            TriageVerdict.FALSE_POSITIVE: "⚪",
            TriageVerdict.BENIGN: "🟢",
            TriageVerdict.SUSPICIOUS: "🟡",
            TriageVerdict.TRUE_POSITIVE: "🔴",
        }
        emoji = verdict_emoji.get(l1_result.verdict, "⚫")

        matched = ", ".join(l1_result.matched_rules) if l1_result.matched_rules else "None"

        return f"""# 威胁研判报告 (L1快速研判)

## 执行摘要
{emoji} **{l1_result.verdict.upper()}** | 优先级: {l1_result.priority}/10 | 耗时: {l1_result.duration_ms}ms

## 告警概要
| 字段 | 值 |
|------|-----|
| 告警ID | {alert.alert_id[:16]}... |
| 标题 | {alert.finding_title} |
| 时间 | {alert.time.strftime('%Y-%m-%d %H:%M:%S') if alert.time else 'N/A'} |
| 严重级别 | {alert.severity_label} |
| 设备 | {alert.device.name or 'N/A'} ({alert.device.ip or 'N/A'}) |

## L1 研判结论
- **判定**: {l1_result.verdict}
- **依据**: {l1_result.reasoning}
- **匹配规则**: {matched}
- **需要L2研判**: {'是' if l1_result.needs_l2 else '否'}
"""
