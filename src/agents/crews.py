"""
CrewAI Crew定义 — 研判管线的核心编排

支持两种Process模式:
- Sequential: 简单场景(研判→溯源→报告 顺序执行)
- Hierarchical: 复杂场景(Manager Agent动态分配任务)

方案A实现: Agent自主调用工具获取知识，而非预处理注入
"""

from __future__ import annotations

from typing import Callable, Optional

from crewai import Agent, Crew, Process, Task

from src.agents.llm_factory import create_llm
from src.core.config import AppConfig, LLMModelConfig
from src.core.logger import get_logger
from src.tools.security_tools import (
    alert_history_search,
    asset_lookup,
    process_tree_analysis,
)
# 使用新的TI聚合工具 (真实API)
from src.tools.ti_aggregator import ti_lookup, ti_batch_lookup
from src.tools.mitre_enhanced import (
    mitre_attack_lookup,
    mitre_suggest_techniques,
)

logger = get_logger("threat_agent.agents.crews")


# ==================== Agent 定义 ====================


def create_triage_agent(llm_config: LLMModelConfig) -> Agent:
    """
    创建告警研判Agent

    核心能力:
    - 自主调用工具获取威胁情报、MITRE知识
    - 多维度分析后综合研判
    - 输出完整推理链
    """
    llm = create_llm(llm_config)
    return Agent(
        role="高级安全告警研判分析师 (Senior Alert Triage Analyst)",
        goal=(
            "对安全告警进行深度研判。"
            "**你必须主动使用工具获取情报**，而不是凭空猜测。"
            "准确判断真假阳性，输出完整推理链、MITRE ATT&CK映射和置信度评分。"
        ),
        backstory=(
            "你是一位拥有10年SOC经验的L3安全分析师。你精通MITRE ATT&CK框架，"
            "擅长从多维度分析告警上下文——包括进程链、网络连接、威胁情报和资产重要性。"
            "\n\n"
            "**重要**: 你的分析必须基于工具查询的真实数据，不能凭空臆断。"
            "每次研判前，你都要主动调用工具获取情报。"
            "\n\n"
            "你对Linux系统攻击手法（如反弹Shell、提权、横向移动）有深入理解。"
            "你以CrowdStrike Charlotte AI和SentinelOne Purple AI为标杆来要求自己的分析质量。"
        ),
        tools=[
            # 威胁情报查询 (真实API)
            ti_lookup,
            ti_batch_lookup,
            # MITRE ATT&CK知识库 (本地)
            mitre_attack_lookup,
            mitre_suggest_techniques,
            # 其他分析工具
            asset_lookup,
            alert_history_search,
            process_tree_analysis,
        ],
        llm=llm,
        verbose=True,
        memory=True,
        max_iter=10,  # 增加迭代次数，允许更多工具调用
        max_rpm=20,
    )


def create_forensic_agent(llm_config: LLMModelConfig) -> Agent:
    """创建溯源分析Agent"""
    llm = create_llm(llm_config)
    return Agent(
        role="数字取证与溯源分析专家 (Digital Forensics Investigator)",
        goal=(
            "还原完整攻击链，重建攻击时间线，确定攻击入口点、横向移动路径和影响范围，并给出针对性响应建议。"
            "**主动使用工具获取相关情报**。"
        ),
        backstory=(
            "你是一位资深数字取证专家，擅长将零散的安全事件拼接成完整的攻击故事。"
            "你能从进程树、网络流量、文件操作和用户行为中发现隐藏的攻击路径。"
            "你的溯源报告以逻辑严密、证据充分著称。"
        ),
        tools=[
            alert_history_search,
            asset_lookup,
            process_tree_analysis,
            ti_lookup,
            mitre_attack_lookup,
            mitre_suggest_techniques,
        ],
        llm=llm,
        verbose=True,
        memory=True,
        max_iter=8,
    )


def create_report_agent(llm_config: LLMModelConfig) -> Agent:
    """创建报告生成Agent"""
    llm = create_llm(llm_config)
    return Agent(
        role="安全研判报告撰写专家 (Security Report Writer)",
        goal=(
            "将研判和溯源结果转化为结构化、可读性强的Markdown威胁研判报告，"
            "包含执行摘要、推理过程、ATT&CK映射、时间线和响应建议"
        ),
        backstory=(
            "你是一位安全报告撰写专家，擅长将复杂的技术分析转化为清晰的报告。"
            "你的报告需要让L1分析师能快速理解结论，让管理层能把握业务影响。"
            "你严格遵循标准报告模板，确保信息完整且有条理。"
        ),
        tools=[],  # 报告Agent不需要工具
        llm=llm,
        verbose=True,
        memory=True,
        max_iter=3,
    )


# ==================== Crew 编排 ====================


def create_triage_crew(
    config: AppConfig,
    process_type: str = "sequential",
    progress_cb: Optional[Callable] = None,
) -> Crew:
    """
    创建研判Crew — 核心研判管线。

    方案A核心变化:
    - Task description不再预注入知识，而是引导Agent主动调用工具
    - Agent在运行时自主决定何时查询什么信息
    - 真正实现"智能体"行为

    Args:
        config: 应用配置
        process_type: "sequential" 或 "hierarchical"
        progress_cb: 进度回调 (step_name, status, **kwargs)
    """
    # 获取模型配置
    primary_model = config.models.get("primary", LLMModelConfig())

    # 创建Agents
    triage_agent = create_triage_agent(primary_model)
    forensic_agent = create_forensic_agent(primary_model)
    report_agent = create_report_agent(primary_model)

    def get_cb(current_task, next_task=None):
        def cb(output):
            if progress_cb:
                progress_cb(current_task, "completed", detail=f"已完成 {current_task} 分析输出")
                if next_task:
                    progress_cb(next_task, "running")
        return cb

    # ==================== 关键: Task description 引导Agent自主调用工具 ====================

    triage_task = Task(
        description=(
            "对以下安全告警进行深度研判分析:\n\n"
            "```json\n{alert_json}\n```\n\n"
            "---\n\n"
            "## 分析步骤 (必须按顺序执行)\n\n"
            "### 第1步: 提取关键指标\n"
            "从告警中提取所有可疑指标:\n"
            "- 源IP地址 (src_ip)\n"
            "- 目标IP地址 (dst_ip)\n"
            "- 域名 (如有)\n"
            "- 文件哈希 (如有)\n"
            "- 进程名和命令行\n\n"
            "### 第2步: 威胁情报查询 (必须调用 ti_lookup 工具)\n"
            "**重要**: 对于每个IP、域名、Hash，你**必须**调用 ti_lookup 工具获取真实情报。\n"
            "不要凭空判断，必须基于工具返回的数据。\n\n"
            "示例调用:\n"
            "```\n"
            "ti_lookup('203.0.113.50')  # 查询IP\n"
            "ti_lookup('evil.example.com')  # 查询域名\n"
            "```\n\n"
            "### 第3步: MITRE ATT&CK 映射 (必须调用工具)\n"
            "根据进程名、命令行特征，调用以下工具获取ATT&CK知识:\n"
            "- mitre_suggest_techniques: 根据进程名/命令行推荐技术\n"
            "- mitre_attack_lookup: 查询具体技术详情\n\n"
            "示例:\n"
            "```\n"
            "mitre_suggest_techniques(process_name='bash', cmd_line='bash -i >& /dev/tcp/...')\n"
            "mitre_attack_lookup('T1059.004')\n"
            "```\n\n"
            "### 第4步: 进程链分析\n"
            "分析命令行中的可疑模式:\n"
            "- 是否包含 /dev/tcp (反弹Shell特征)\n"
            "- 是否有 nc -e, ncat -e (Netcat反弹)\n"
            "- 是否有 base64 -d (混淆解码)\n\n"
            "### 第5步: 综合研判\n"
            "基于以上工具查询结果，综合判断:\n"
            "- verdict: true_positive / false_positive / suspicious\n"
            "- confidence: 0.0-1.0\n"
            "- reasoning: 完整推理链\n\n"
            "---\n\n"
            "**输出要求 (JSON格式)**:\n"
            "```json\n"
            "{\n"
            "  \"verdict\": \"true_positive|false_positive|suspicious\",\n"
            "  \"confidence\": 0.85,\n"
            "  \"reasoning\": \"1. 威胁情报显示IP xxx 为恶意C2服务器... 2. MITRE映射为T1059.004...\",\n"
            "  \"mitre_mapping\": {\n"
            "    \"technique_id\": \"T1059.004\",\n"
            "    \"technique_name\": \"Unix Shell\",\n"
            "    \"tactic_id\": \"TA0002\",\n"
            "    \"tactic_name\": \"Execution\"\n"
            "  },\n"
            "  \"ti_findings\": \"IP 203.0.113.50 被标记为C2服务器，置信度95%\",\n"
            "  \"risk_assessment\": \"高风险，生产服务器被入侵\"\n"
            "}\n"
            "```\n"
        ),
        agent=triage_agent,
        expected_output=(
            "JSON格式的研判结果，必须包含: verdict, confidence, reasoning, mitre_mapping, ti_findings"
        ),
        callback=get_cb("agent_triage", "agent_forensic") if progress_cb else None,
    )

    forensic_task = Task(
        description=(
            "基于研判分析结果，进行溯源和攻击链还原:\n\n"
            "原始告警信息:\n"
            "```json\n{alert_json}\n```\n\n"
            "---\n\n"
            "## 溯源分析步骤\n\n"
            "### 第1步: 攻击时间线重建\n"
            "根据告警时间、进程信息重建攻击时间线。\n\n"
            "### 第2步: 攻击入口分析\n"
            "分析攻击者是如何进入系统的:\n"
            "- SSH暴力破解?\n"
            "- Web漏洞利用?\n"
            "- 钓鱼邮件?\n\n"
            "### 第3步: 横向移动分析\n"
            "使用 ti_lookup 查询涉及的IP，判断是否有横向移动痕迹。\n\n"
            "### 第4步: 影响范围评估\n"
            "评估受影响的资产和数据范围。\n\n"
            "---\n\n"
            "**输出要求**:\n"
            "- timeline: 攻击时间线(按时间排序)\n"
            "- entry_point: 攻击入口\n"
            "- lateral_movement: 横向移动路径(如有)\n"
            "- impact_scope: 影响范围\n"
            "- recommendations: 具体响应建议列表"
        ),
        agent=forensic_agent,
        context=[triage_task],
        expected_output="攻击溯源结果，包含时间线、入口点、影响范围和响应建议",
        callback=get_cb("agent_forensic", "agent_report") if progress_cb else None,
    )

    report_task = Task(
        description=(
            "基于研判和溯源结果，生成完整的威胁研判Markdown报告。\n\n"
            "报告格式要求:\n"
            "```markdown\n"
            "# 威胁研判报告 #RPT-{report_id}\n\n"
            "## 执行摘要\n"
            "用一句话总结: 告警真/假阳性 + 置信度 + 严重级别 + 核心发现\n\n"
            "## 告警概要\n"
            "| 字段 | 值 |\n"
            "|------|-----|\n"
            "| 告警ID | ... |\n"
            "| 时间 | ... |\n"
            "| 来源 | ... |\n"
            "| 设备 | ... |\n"
            "| 严重级别 | ... |\n\n"
            "## 威胁情报发现\n"
            "列出 ti_lookup 工具返回的关键发现\n\n"
            "## 研判结论\n"
            "判定结果和置信度\n\n"
            "## 推理过程\n"
            "每步分析的依据和结论(编号列表)\n\n"
            "## MITRE ATT&CK 映射\n"
            "| 战术 | 技术 | 子技术 | 描述 |\n\n"
            "## 攻击时间线\n"
            "按时间排序的事件序列\n\n"
            "## 影响范围\n"
            "受影响的资产/数据/业务\n\n"
            "## 响应建议\n"
            "优先级排序的具体actions\n"
            "```\n"
        ),
        agent=report_agent,
        context=[triage_task, forensic_task],
        expected_output="完整的Markdown格式威胁研判报告",
        callback=get_cb("agent_report", None) if progress_cb else None,
    )

    # 创建Crew
    process = Process.hierarchical if process_type == "hierarchical" else Process.sequential

    crew_config = {
        "agents": [triage_agent, forensic_agent, report_agent],
        "tasks": [triage_task, forensic_task, report_task],
        "process": process,
        "verbose": True,
        "memory": True,
    }

    # Hierarchical模式需要manager_llm
    if process_type == "hierarchical":
        manager_model = config.models.get("primary", LLMModelConfig())
        crew_config["manager_llm"] = create_llm(manager_model)

    crew = Crew(**crew_config)

    logger.info(f"Created triage crew: process={process_type}, agents={len(crew.agents)}, tasks={len(crew.tasks)}")
    return crew