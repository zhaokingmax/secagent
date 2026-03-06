"""
LLM工厂 — 创建CrewAI LLM实例
支持Qwen、MiniMax、DeepSeek、GLM等国产模型通过OpenAI兼容API接入
使用ModelScope等自定义API平台
"""

from __future__ import annotations

from typing import Optional

from crewai import LLM

from src.core.config import LLMModelConfig, get_config_loader
from src.core.logger import get_logger

logger = get_logger("threat_agent.agents.llm_factory")


def create_llm(model_config: LLMModelConfig) -> LLM:
    """
    创建CrewAI LLM实例。

    对于自定义API(如ModelScope), 使用 openai/ 前缀 + base_url + api_key。
    CrewAI内部通过litellm路由到OpenAI兼容接口。

    Args:
        model_config: LLM模型配置

    Returns:
        CrewAI LLM实例
    """
    if not model_config or not model_config.model:
        raise ValueError("Model config is empty or missing model name")

    model_name = model_config.model

    # 对于自定义OpenAI兼容API, 使用 openai/ 前缀让litellm处理
    # 注意: 如果model名称已经包含 "/", litellm会按provider/model解析
    # ModelScope模型名如 "ZhipuAI/GLM-5" 需要特殊处理
    if model_config.api_type == "openai":
        # 使用 openai/ 前缀, litellm 将走 OpenAI compatible 路径
        model_string = f"openai/{model_name}"
    elif model_config.api_type == "anthropic":
        model_string = f"anthropic/{model_name}"
    else:
        model_string = model_name

    base_url = model_config.base_url or None
    api_key = model_config.api_key or None

    logger.info(
        f"Creating LLM: model={model_string}, "
        f"base_url={base_url[:40] if base_url else 'default'}..., "
        f"temperature={model_config.temperature}"
    )

    kwargs = {
        "model": model_string,
        "base_url": base_url,
        "api_key": api_key,
        "temperature": model_config.temperature,
        "max_tokens": model_config.max_tokens,
        "timeout": model_config.timeout,
    }

    # Kimi/Moonshot API does not support the 'stop' parameter at all. 
    # LiteLLM might inject it, so we explicitly try passing stop=[] or removing it
    # But wait, stop=[] breaks OpenAI. We'll pass stop=[] ONLY for moonshot/kimi
    if "moonshot" in model_string.lower() or "kimi" in model_string.lower():
        kwargs["stop"] = []

    llm = LLM(**kwargs)

    return llm


def get_llm_for_role(role: str, config_dir: str = "config") -> LLM:
    """
    根据角色获取对应的LLM实例。

    Args:
        role: Agent角色名 (triage_agent/forensic_agent/report_agent)
        config_dir: 配置目录

    Returns:
        CrewAI LLM实例
    """
    loader = get_config_loader(config_dir)
    model_config = loader.get_model_config(role)
    return create_llm(model_config)
