"""
结构化日志模块 — 支持推理链追踪和审计
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Optional


class StructuredFormatter(logging.Formatter):
    """结构化JSON日志格式化器"""

    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        # 附加字段
        if hasattr(record, "alert_id"):
            log_entry["alert_id"] = record.alert_id
        if hasattr(record, "tenant_id"):
            log_entry["tenant_id"] = record.tenant_id
        if hasattr(record, "agent_name"):
            log_entry["agent_name"] = record.agent_name
        if hasattr(record, "triage_level"):
            log_entry["triage_level"] = record.triage_level
        if hasattr(record, "extra_data"):
            log_entry["data"] = record.extra_data

        if record.exc_info and record.exc_info[1]:
            log_entry["exception"] = str(record.exc_info[1])

        return json.dumps(log_entry, ensure_ascii=False, default=str)


def setup_logger(
    name: str = "threat_agent",
    level: int = logging.INFO,
    json_output: bool = True,
) -> logging.Logger:
    """设置结构化日志"""
    logger = logging.getLogger(name)
    logger.setLevel(level)

    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        if json_output:
            handler.setFormatter(StructuredFormatter())
        else:
            handler.setFormatter(logging.Formatter(
                "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
            ))
        logger.addHandler(handler)

    return logger


def get_logger(name: str = "threat_agent") -> logging.Logger:
    """获取已配置的日志器"""
    return logging.getLogger(name)


class AuditLogger:
    """审计日志记录器 — 记录Who/When/What/Result"""

    def __init__(self, logger: Optional[logging.Logger] = None):
        self.logger = logger or get_logger("threat_agent.audit")

    def log_action(
        self,
        action: str,
        actor: str,
        target: str,
        result: str,
        alert_id: str = "",
        tenant_id: str = "",
        details: Dict[str, Any] = None,
    ):
        """记录审计事件"""
        audit_record = {
            "audit_type": "action",
            "action": action,
            "actor": actor,
            "target": target,
            "result": result,
            "alert_id": alert_id,
            "tenant_id": tenant_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if details:
            audit_record["details"] = details

        self.logger.info(
            json.dumps(audit_record, ensure_ascii=False, default=str)
        )

    def log_triage_decision(
        self,
        alert_id: str,
        level: str,
        verdict: str,
        confidence: float,
        model_used: str,
        reasoning_summary: str = "",
        tenant_id: str = "",
    ):
        """记录研判决策"""
        decision_record = {
            "audit_type": "triage_decision",
            "alert_id": alert_id,
            "level": level,
            "verdict": verdict,
            "confidence": confidence,
            "model_used": model_used,
            "reasoning_summary": reasoning_summary[:500],
            "tenant_id": tenant_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.logger.info(
            json.dumps(decision_record, ensure_ascii=False, default=str)
        )
