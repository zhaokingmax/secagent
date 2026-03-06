"""自定义异常类"""


class ThreatAgentError(Exception):
    """基础异常"""
    pass


class NormalizationError(ThreatAgentError):
    """告警归一化错误"""
    pass


class PluginNotFoundError(NormalizationError):
    """找不到合适的归一化插件"""
    pass


class TriageError(ThreatAgentError):
    """研判引擎错误"""
    pass


class LLMError(ThreatAgentError):
    """LLM调用错误"""
    pass


class ConfigError(ThreatAgentError):
    """配置错误"""
    pass


class ResponseExecutionError(ThreatAgentError):
    """响应执行错误"""
    pass


class ApprovalRequiredError(ThreatAgentError):
    """需要人工审批"""
    def __init__(self, action_type: str, target: str, reason: str = ""):
        self.action_type = action_type
        self.target = target
        self.reason = reason
        super().__init__(f"Approval required for {action_type} on {target}: {reason}")
