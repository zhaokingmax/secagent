"""
插件注册中心 — 自动发现和管理归一化插件
"""

from __future__ import annotations

import importlib
import pkgutil
from pathlib import Path
from typing import Dict, List, Optional

from src.core.exceptions import PluginNotFoundError
from src.core.logger import get_logger
from src.normalizer.base import AlertNormalizerPlugin

logger = get_logger("threat_agent.normalizer.registry")


class PluginRegistry:
    """插件注册中心"""

    def __init__(self):
        self._plugins: Dict[str, AlertNormalizerPlugin] = {}

    def register(self, plugin: AlertNormalizerPlugin):
        """注册插件"""
        self._plugins[plugin.source_type] = plugin
        logger.info(f"Registered normalizer plugin: {plugin}")

    def unregister(self, source_type: str):
        """注销插件"""
        if source_type in self._plugins:
            del self._plugins[source_type]
            logger.info(f"Unregistered plugin: {source_type}")

    def get_plugin(self, source_type: str) -> Optional[AlertNormalizerPlugin]:
        """按类型获取插件"""
        return self._plugins.get(source_type)

    def find_plugin(self, raw_alert: dict, source_hint: str = None) -> AlertNormalizerPlugin:
        """
        查找能处理该告警的插件。

        Args:
            raw_alert: 原始告警
            source_hint: 类型提示(优先使用)

        Returns:
            匹配的插件

        Raises:
            PluginNotFoundError: 找不到合适的插件
        """
        # 1. 如果有类型提示, 优先使用
        if source_hint and source_hint in self._plugins:
            plugin = self._plugins[source_hint]
            if plugin.can_handle(raw_alert):
                return plugin

        # 2. 遍历所有插件, 自动匹配
        for plugin in self._plugins.values():
            try:
                if plugin.can_handle(raw_alert):
                    return plugin
            except Exception as e:
                logger.warning(f"Plugin {plugin.source_type} failed can_handle: {e}")
                continue

        raise PluginNotFoundError(
            f"No plugin found for alert. Available plugins: "
            f"{list(self._plugins.keys())}. "
            f"Alert keys: {list(raw_alert.keys())[:10]}"
        )

    def list_plugins(self) -> List[AlertNormalizerPlugin]:
        """列出所有已注册插件"""
        return list(self._plugins.values())

    def auto_discover(self, package_path: str = "src.normalizer.plugins"):
        """
        自动发现并注册 plugins/ 目录下的所有插件。
        每个插件模块需要提供一个 `create_plugin()` 工厂函数。
        """
        try:
            package = importlib.import_module(package_path)
            package_dir = Path(package.__file__).parent

            for _, module_name, _ in pkgutil.iter_modules([str(package_dir)]):
                if module_name.startswith("_"):
                    continue
                try:
                    module = importlib.import_module(f"{package_path}.{module_name}")
                    if hasattr(module, "create_plugin"):
                        plugin = module.create_plugin()
                        self.register(plugin)
                    else:
                        logger.debug(f"Plugin module {module_name} has no create_plugin()")
                except Exception as e:
                    logger.warning(f"Failed to load plugin {module_name}: {e}")

        except Exception as e:
            logger.error(f"Failed to auto-discover plugins: {e}")
