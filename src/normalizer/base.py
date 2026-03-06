"""
告警归一化插件基类 — 所有告警源适配器必须继承此类
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from src.core.models import UnifiedAlert


class AlertNormalizerPlugin(ABC):
    """告警归一化插件基类"""

    @property
    @abstractmethod
    def source_type(self) -> str:
        """插件标识: 'cloud_fw' / 'linux_edr' / 'router_syslog' 等"""
        ...

    @property
    @abstractmethod
    def supported_formats(self) -> List[str]:
        """支持的输入格式: ['json', 'syslog', 'cef']"""
        ...

    @property
    def description(self) -> str:
        """插件描述"""
        return f"{self.source_type} normalizer plugin"

    @abstractmethod
    def can_handle(self, raw_alert: dict) -> bool:
        """
        判断此插件是否能处理该原始告警。
        自动检测逻辑: 根据字段特征判断告警来源。
        """
        ...

    @abstractmethod
    def normalize(self, raw_alert: dict, tenant_id: str = "default",
                  scenario: str = "public_cloud") -> UnifiedAlert:
        """
        将原始告警转换为统一 OCSF 格式。

        Args:
            raw_alert: 原始告警JSON字典
            tenant_id: 租户ID
            scenario: 场景标识

        Returns:
            UnifiedAlert 实例
        """
        ...

    def validate(self, alert: UnifiedAlert) -> List[str]:
        """
        校验归一化结果完整性。

        Returns:
            问题列表(空列表表示通过)
        """
        errors = []
        if not alert.alert_id:
            errors.append("missing alert_id")
        if not alert.time:
            errors.append("missing time")
        if not alert.finding_title:
            errors.append("missing finding_title")
        if alert.severity_id == 0:
            errors.append("severity_id is UNKNOWN (0)")
        return errors

    def __repr__(self) -> str:
        return f"<Plugin: {self.source_type} ({', '.join(self.supported_formats)})>"
