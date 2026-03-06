"""
归一化引擎 — 支持单条/批量告警处理 + 文件导入(MVP优先接口)
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

from src.core.exceptions import NormalizationError
from src.core.logger import get_logger
from src.core.models import UnifiedAlert
from src.normalizer.base import AlertNormalizerPlugin
from src.normalizer.registry import PluginRegistry

logger = get_logger("threat_agent.normalizer.engine")


class NormalizationEngine:
    """
    归一化引擎 — 系统入口

    职责:
    1. 接收原始告警(单条/批量/文件)
    2. 自动匹配或指定插件
    3. 转换为统一 OCSF 格式
    4. 校验完整性
    """

    def __init__(self, registry: PluginRegistry, tenant_id: str = "default",
                 scenario: str = "public_cloud"):
        self.registry = registry
        self.default_tenant_id = tenant_id
        self.default_scenario = scenario

    def normalize_single(
        self,
        raw_alert: dict,
        source_hint: str = None,
        tenant_id: str = None,
        scenario: str = None,
    ) -> UnifiedAlert:
        """
        单条告警归一化。

        Args:
            raw_alert: 原始告警JSON字典
            source_hint: 插件类型提示
            tenant_id: 租户ID(默认使用引擎配置)
            scenario: 场景(默认使用引擎配置)

        Returns:
            UnifiedAlert

        Raises:
            NormalizationError: 归一化失败
        """
        tenant = tenant_id or self.default_tenant_id
        scn = scenario or self.default_scenario

        try:
            # 1. 查找插件
            plugin = self.registry.find_plugin(raw_alert, source_hint)
            logger.info(f"Using plugin: {plugin.source_type}")

            # 2. 归一化
            alert = plugin.normalize(raw_alert, tenant_id=tenant, scenario=scn)

            # 3. 校验
            errors = plugin.validate(alert)
            if errors:
                logger.warning(f"Normalization validation warnings: {errors}")

            # 4. 确保摄入时间
            if not alert.ingest_time:
                alert.ingest_time = datetime.now(timezone.utc)

            # 5. 保留原始数据
            if not alert.raw_event:
                alert.raw_event = raw_alert

            logger.info(
                f"Normalized alert: {alert.alert_id[:8]}... "
                f"title='{alert.finding_title}' "
                f"severity={alert.severity_label}"
            )
            return alert

        except Exception as e:
            logger.error(f"Normalization failed: {e}")
            raise NormalizationError(f"Failed to normalize alert: {e}") from e

    def normalize_batch(
        self,
        raw_alerts: List[dict],
        source_hint: str = None,
        tenant_id: str = None,
        scenario: str = None,
    ) -> Tuple[List[UnifiedAlert], List[dict]]:
        """
        批量告警归一化。

        Returns:
            (成功列表, 失败列表) — 失败列表包含 {"raw": raw_alert, "error": str}
        """
        successes: List[UnifiedAlert] = []
        failures: List[dict] = []

        for i, raw in enumerate(raw_alerts):
            try:
                alert = self.normalize_single(raw, source_hint, tenant_id, scenario)
                successes.append(alert)
            except Exception as e:
                failures.append({
                    "index": i,
                    "raw": raw,
                    "error": str(e),
                })
                logger.warning(f"Failed to normalize alert #{i}: {e}")

        logger.info(
            f"Batch normalization complete: "
            f"{len(successes)} success, {len(failures)} failed"
        )
        return successes, failures

    def import_from_file(
        self,
        file_path: str,
        source_hint: str = None,
        tenant_id: str = None,
        scenario: str = None,
    ) -> Tuple[List[UnifiedAlert], List[dict]]:
        """
        从JSON文件导入告警 — MVP优先接口。

        支持格式:
        - 单条告警: {...}
        - 多条告警: [{...}, {...}, ...]
        - 带元数据: {"alerts": [...], "source": "..."}

        Args:
            file_path: JSON文件路径

        Returns:
            (成功列表, 失败列表)
        """
        path = Path(file_path)
        if not path.exists():
            raise NormalizationError(f"File not found: {file_path}")

        if path.suffix.lower() not in (".json",):
            raise NormalizationError(f"Unsupported file format: {path.suffix}")

        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise NormalizationError(f"Invalid JSON in file: {e}") from e

        # 解析不同格式
        if isinstance(data, list):
            raw_alerts = data
        elif isinstance(data, dict):
            if "alerts" in data:
                raw_alerts = data["alerts"]
                source_hint = source_hint or data.get("source")
            else:
                raw_alerts = [data]
        else:
            raise NormalizationError(f"Unexpected data type: {type(data)}")

        logger.info(f"Importing {len(raw_alerts)} alert(s) from {file_path}")
        return self.normalize_batch(raw_alerts, source_hint, tenant_id, scenario)
