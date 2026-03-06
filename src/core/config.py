"""
配置管理模块 — 加载全局配置、场景配置、模型配置
支持环境变量替换、多场景热切换
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml


# ==================== 配置数据类 ====================

@dataclass
class LLMModelConfig:
    """单个LLM模型配置"""
    api_type: str = "openai"        # openai | anthropic
    base_url: str = ""
    api_key: str = ""
    model: str = ""
    temperature: float = 0.1
    max_tokens: int = 4096
    timeout: int = 120


@dataclass
class TriageConfig:
    """研判引擎配置"""
    # L1
    l1_sigma_rules_path: str = "./config/rules/sigma/"
    l1_whitelist_path: str = "./config/rules/whitelist.yaml"
    l1_l2_escalation_priority: int = 5
    l1_dedup_window_seconds: int = 300
    l1_cluster_similarity: float = 0.85

    # L2
    l2_max_reasoning_tokens: int = 4096
    l2_l3_escalation_confidence: float = 0.85

    # L3
    l3_auto_execute_confidence: float = 0.92
    l3_high_risk_actions: List[str] = field(
        default_factory=lambda: ["isolate_host", "disable_account"])
    l3_approval_timeout_minutes: int = 30


@dataclass
class AppConfig:
    """全局应用配置"""
    name: str = "Threat Assessment Agent"
    version: str = "0.1.0"
    debug: bool = True
    host: str = "0.0.0.0"
    port: int = 8000

    # 数据库
    database_url: str = "postgresql://postgres:postgres@localhost:5432/threat_agent"
    redis_url: str = "redis://localhost:6379/0"
    vector_db_dir: str = "./data/chromadb"

    # 多租户
    default_tenant_id: str = "default"

    # 研判配置
    triage: TriageConfig = field(default_factory=TriageConfig)

    # 模型配置
    models: Dict[str, LLMModelConfig] = field(default_factory=dict)
    model_assignment: Dict[str, str] = field(default_factory=dict)

    # 场景配置
    active_scenario: str = "public_cloud"
    scenario_configs: Dict[str, Dict] = field(default_factory=dict)

    # 置信度
    confidence_method: str = "multi_model_voting"
    confidence_dynamic_adjustment: bool = True

    # 审计
    audit_reasoning_trace: bool = True
    audit_full_log: bool = True
    audit_archive_days: int = 90

    # 反馈
    feedback_collection: str = "manual"
    feedback_trigger: str = "realtime"


# ==================== 环境变量替换 ====================

def _resolve_env_vars(value: Any) -> Any:
    """递归替换配置中的 ${ENV_VAR} 引用"""
    if isinstance(value, str):
        pattern = r'\$\{([^}]+)\}'
        matches = re.findall(pattern, value)
        for match in matches:
            env_val = os.environ.get(match, "")
            value = value.replace(f"${{{match}}}", env_val)
        return value
    elif isinstance(value, dict):
        return {k: _resolve_env_vars(v) for k, v in value.items()}
    elif isinstance(value, list):
        return [_resolve_env_vars(item) for item in value]
    return value


# ==================== 配置加载器 ====================

class ConfigLoader:
    """配置加载器 — 从YAML文件加载配置"""

    def __init__(self, config_dir: str = "config"):
        self.config_dir = Path(config_dir)
        self._config: Optional[AppConfig] = None

    def load(self) -> AppConfig:
        """加载所有配置文件"""
        # 1. 加载全局配置
        settings = self._load_yaml("settings.yaml")

        # 2. 加载模型配置
        models_data = self._load_yaml("models.yaml")

        # 3. 加载场景配置
        scenario_configs = {}
        scenarios_dir = self.config_dir / "scenarios"
        if scenarios_dir.exists():
            for f in scenarios_dir.glob("*.yaml"):
                scenario_data = self._load_yaml(f"scenarios/{f.name}")
                scenario_name = scenario_data.get("scenario", f.stem)
                scenario_configs[scenario_name] = scenario_data

        # 4. 组装AppConfig
        config = AppConfig()

        # App配置
        app_cfg = settings.get("app", {})
        config.name = app_cfg.get("name", config.name)
        config.version = app_cfg.get("version", config.version)
        config.debug = app_cfg.get("debug", config.debug)
        config.host = app_cfg.get("host", config.host)
        config.port = app_cfg.get("port", config.port)

        # 数据库配置
        db_cfg = settings.get("database", {})
        config.database_url = db_cfg.get("url", config.database_url)
        redis_cfg = settings.get("redis", {})
        config.redis_url = redis_cfg.get("url", config.redis_url)
        vdb_cfg = settings.get("vector_db", {})
        config.vector_db_dir = vdb_cfg.get("persist_directory", config.vector_db_dir)

        # 租户配置
        tenant_cfg = settings.get("tenant", {})
        config.default_tenant_id = tenant_cfg.get("default_id", config.default_tenant_id)

        # 研判配置
        triage_cfg = settings.get("triage", {})
        l1 = triage_cfg.get("l1", {})
        l2 = triage_cfg.get("l2", {})
        l3 = triage_cfg.get("l3", {})
        config.triage = TriageConfig(
            l1_sigma_rules_path=l1.get("sigma_rules_path", "./config/rules/sigma/"),
            l1_whitelist_path=l1.get("whitelist_path", "./config/rules/whitelist.yaml"),
            l1_l2_escalation_priority=l1.get("l2_escalation_priority", 5),
            l1_dedup_window_seconds=l1.get("dedup_window_seconds", 300),
            l1_cluster_similarity=l1.get("cluster_similarity", 0.85),
            l2_max_reasoning_tokens=l2.get("max_reasoning_tokens", 4096),
            l2_l3_escalation_confidence=l2.get("l3_escalation_confidence", 0.85),
            l3_auto_execute_confidence=l3.get("auto_execute_confidence", 0.92),
            l3_high_risk_actions=l3.get("high_risk_actions", ["isolate_host", "disable_account"]),
            l3_approval_timeout_minutes=l3.get("approval_timeout_minutes", 30),
        )

        # 模型配置
        if models_data:
            models = models_data.get("models", {})
            for name, mcfg in models.items():
                mcfg = _resolve_env_vars(mcfg)
                config.models[name] = LLMModelConfig(
                    api_type=mcfg.get("api_type", "openai"),
                    base_url=mcfg.get("base_url", ""),
                    api_key=mcfg.get("api_key", ""),
                    model=mcfg.get("model", ""),
                    temperature=mcfg.get("temperature", 0.1),
                    max_tokens=mcfg.get("max_tokens", 4096),
                    timeout=mcfg.get("timeout", 120),
                )
            config.model_assignment = models_data.get("assignment", {})

        # 场景配置
        config.scenario_configs = scenario_configs

        # 置信度配置
        conf_cfg = settings.get("confidence", {})
        config.confidence_method = conf_cfg.get("method", "multi_model_voting")
        config.confidence_dynamic_adjustment = conf_cfg.get("dynamic_adjustment", True)

        # 审计配置
        audit_cfg = settings.get("audit", {})
        config.audit_reasoning_trace = audit_cfg.get("reasoning_trace", True)
        config.audit_full_log = audit_cfg.get("full_audit_log", True)
        config.audit_archive_days = audit_cfg.get("archive_days", 90)

        self._config = config
        return config

    def _load_yaml(self, filename: str) -> Dict:
        """加载单个YAML文件"""
        filepath = self.config_dir / filename
        if not filepath.exists():
            return {}
        with open(filepath, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return data if data else {}

    def get_config(self) -> AppConfig:
        """获取已加载的配置(懒加载)"""
        if self._config is None:
            self.load()
        return self._config

    def get_scenario_config(self, scenario: str = None) -> Dict:
        """获取指定场景配置"""
        if self._config is None:
            self.load()
        scenario = scenario or self._config.active_scenario
        return self._config.scenario_configs.get(scenario, {})

    def get_model_config(self, role: str = None) -> LLMModelConfig:
        """根据角色获取对应的模型配置"""
        if self._config is None:
            self.load()
        # 查找角色对应的模型名
        model_name = self._config.model_assignment.get(role, "primary")
        # 返回模型配置
        return self._config.models.get(model_name, LLMModelConfig())


# ==================== 全局单例 ====================

_config_loader: Optional[ConfigLoader] = None


def get_config_loader(config_dir: str = "config") -> ConfigLoader:
    """获取全局配置加载器"""
    global _config_loader
    if _config_loader is None:
        _config_loader = ConfigLoader(config_dir)
    return _config_loader


def get_config(config_dir: str = "config") -> AppConfig:
    """快捷方法: 获取全局配置"""
    return get_config_loader(config_dir).get_config()
