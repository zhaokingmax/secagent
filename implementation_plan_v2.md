# 威胁研判智能体 V2.0 — 系统架构设计

> 基于团队头脑风暴 27 项设计决策的完整架构方案（2026-03-05）
> 前序版本见 [implementation_plan.md](file:///C:/Users/Administrator/.gemini/antigravity/brain/565aa2fc-2ab9-4bb2-ba41-971bb678d07f/implementation_plan.md)

---

## 1. 项目定位

| 维度 | 决策 |
|------|------|
| **产品形态** | 商业产品，多租户、可配置、高扩展性 |
| **适用场景** | 公有云（多源异构安全服务）+ ICT私有化（Linux EDR / 路由器 / 5G核心网） |
| **架构统一，场景解耦** | 通过 Skill / Case Profile 区分场景，核心引擎共享 |
| **研判深度** | L1→L2→L3 分层研判，按事件类型动态决定深度 |
| **对标产品** | CrowdStrike Charlotte AI · SentinelOne Autonomous Response · Palo Alto Cortex XDR |

---

## 2. 技术栈确定

| 组件 | 选型 | 理由 |
|------|------|------|
| **语言** | Python 3.11+ | AI/ML 生态丰富 |
| **Agent框架** | **CrewAI** | 原生多Agent协作、角色/任务/工具分离 |
| **Web框架** | FastAPI | 高性能异步、自动文档 |
| **任务队列** | RQ (Redis Queue) | 轻量，与Redis共用 |
| **主数据库** | PostgreSQL | 成熟稳定，JSONB扩展字段 |
| **向量数据库** | ChromaDB | 轻量、嵌入式、适合demo |
| **缓存/消息** | Redis | 去重缓存 + 消息队列 + RQ后端 |
| **告警Schema** | **OCSF** (v1.7) | 业界趋势，AWS/CrowdStrike采用 |
| **LLM接口** | OpenAI / Anthropic API兼容 | 支持 Qwen / MiniMax 等，配置URL+Key |
| **部署** | Docker/K8s（私有化） + SaaS | 双模式 |

---

## 3. 系统架构总览

```
┌──────────────────────────────────────────────────────────────────────────┐
│                         接入层 (Ingestion)                               │
│   文件导入(MVP优先) │ REST API │ Kafka/MQ消费 │ 定时拉取                    │
├──────────────────────────────────────────────────────────────────────────┤
│                     告警归一化引擎 (Normalizer)                            │
│         插件化适配器 │ OCSF Schema映射 │ 去重 │ 批量处理                      │
├──────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  ┌─────────────── 中央协调器 (Orchestrator) ──────────────────┐            │
│  │  规则路由 + AI动态调整 │ 层级升级 │ 人机协同 │ 任务分发    │            │
│  └────────────────────────────────────────────────────────────┘            │
│       │            │             │            │           │               │
│  ┌────┴───┐  ┌─────┴────┐  ┌────┴───┐  ┌────┴───┐  ┌────┴───┐          │
│  │L1 初筛  │  │L2 深度   │  │L3 自主  │  │溯源分析 │  │报告生成 │          │
│  │Agent   │  │研判Agent │  │决策Agent│  │Agent   │  │Agent   │          │
│  └────────┘  └──────────┘  └────────┘  └────────┘  └────────┘          │
│       │            │             │                                        │
│  ┌────┴────────────┴─────────────┴─────────────────────────┐             │
│  │               共享工具层 (Shared Tools)                    │             │
│  │  情报查询 │ 资产查询 │ ATT&CK映射 │ 历史告警 │ 响应执行   │             │
│  └─────────────────────────────────────────────────────────┘             │
│                                                                          │
├──────────────────────────────────────────────────────────────────────────┤
│                     数据 & 知识层                                          │
│  PostgreSQL │ ChromaDB │ Redis │ MITRE ATT&CK │ 威胁情报 │ 案例库         │
├──────────────────────────────────────────────────────────────────────────┤
│                     可观测性 & 审计                                        │
│  推理链记录 │ 审计日志 │ MTTR/MTTD │ 误报反馈学习 │ 效果追踪               │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## 4. OCSF统一告警数据模型

> 采用 **OCSF v1.7 Security Finding** (class_uid=2001) 为基础，扩展预定义字段 + 动态扩展字段。

```python
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, List, Dict, Any
from enum import IntEnum

class OCSFSeverity(IntEnum):
    """OCSF标准严重级别"""
    UNKNOWN = 0
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5
    FATAL = 6

class OCSFActivityId(IntEnum):
    """OCSF Security Finding活动类型"""
    UNKNOWN = 0
    CREATE = 1
    UPDATE = 2
    CLOSE = 3

@dataclass
class UnifiedAlert:
    """
    统一告警数据模型 — 基于OCSF Security Finding
    标准字段 + 预定义扩展 + 动态扩展
    """

    # ===================== OCSF Core =====================
    # Metadata (OCSF metadata object)
    alert_id: str                          # metadata.uid - 全局唯一ID
    version: str = "1.7.0"                 # metadata.version - OCSF版本
    product_name: str = ""                 # metadata.product.name - 来源产品
    product_vendor: str = ""               # metadata.product.vendor_name

    # Classification
    class_uid: int = 2001                  # Security Finding
    category_uid: int = 2                  # Findings
    activity_id: int = 1                   # Create
    type_uid: int = 200101                 # Security Finding: Create

    # Event
    time: datetime = None                  # 事件发生时间
    severity_id: int = 0                   # OCSF严重级别
    severity: str = "Unknown"
    status: str = "New"                    # New/In Progress/Resolved
    message: str = ""                      # 告警描述

    # Finding Info (OCSF finding_info object)
    finding_uid: str = ""                  # 原始告警ID
    finding_title: str = ""                # 告警标题
    finding_desc: str = ""                 # 详细描述
    finding_created_time: datetime = None
    finding_types: List[str] = field(default_factory=list)  # 告警类型列表

    # ===================== OCSF Objects =====================
    # Network (OCSF src_endpoint / dst_endpoint)
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    direction: Optional[str] = None        # inbound/outbound/lateral

    # Device / Host (OCSF device object)
    device_name: Optional[str] = None
    device_ip: Optional[str] = None
    device_os_name: Optional[str] = None
    device_type: Optional[str] = None      # server/router/firewall/vm

    # Actor (OCSF actor object - 进程 & 用户)
    process_name: Optional[str] = None
    process_pid: Optional[int] = None
    process_cmd_line: Optional[str] = None
    process_file_path: Optional[str] = None
    parent_process_name: Optional[str] = None
    parent_process_pid: Optional[int] = None
    user_name: Optional[str] = None
    user_uid: Optional[str] = None
    user_type: Optional[str] = None        # System/User/Service

    # File (OCSF file object)
    file_name: Optional[str] = None
    file_path: Optional[str] = None
    file_hash_md5: Optional[str] = None
    file_hash_sha256: Optional[str] = None
    file_size: Optional[int] = None

    # ===================== 预定义扩展字段 =====================
    # 威胁信息
    threat_name: Optional[str] = None
    threat_type: Optional[str] = None      # malware/exploit/apt/insider
    ioc_list: List[str] = field(default_factory=list)
    mitre_attack: List[Dict[str, str]] = field(default_factory=list)
    # e.g. [{"tactic": "TA0001", "technique": "T1059.001", "name": "PowerShell"}]

    # 资产上下文(富化后填充)
    asset_criticality: Optional[str] = None  # critical/high/medium/low
    asset_owner: Optional[str] = None
    asset_business_unit: Optional[str] = None

    # 情报富化(富化后填充)
    ti_verdict: Optional[str] = None         # malicious/suspicious/clean/unknown
    ti_source: Optional[str] = None
    ti_confidence: Optional[float] = None

    # ===================== 研判结果(Triage后填充) =====================
    triage_level: Optional[str] = None       # L1/L2/L3
    verdict: Optional[str] = None            # true_positive/false_positive/suspicious
    confidence: Optional[float] = None       # 0.0-1.0
    reasoning_chain: Optional[str] = None    # 完整推理链(Markdown)
    response_actions: List[Dict] = field(default_factory=list)
    triage_duration_ms: Optional[int] = None

    # ===================== 运营字段 =====================
    tenant_id: str = "default"
    scenario: str = "public_cloud"           # public_cloud / ict_private
    ingest_time: datetime = None
    correlation_id: Optional[str] = None     # 关联事件组ID
    tags: List[str] = field(default_factory=list)

    # ===================== 动态扩展(保留原始全部字段) =====================
    raw_event: Dict[str, Any] = field(default_factory=dict)    # 原始告警JSON
    extensions: Dict[str, Any] = field(default_factory=dict)   # 场景特定扩展
    # 例如 ICT场景: {"ne_type": "router", "protocol_stack": "BGP", ...}
    # 例如 5G场景: {"nf_type": "AMF", "supi": "...", "pdu_session_id": "..."}
```

---

## 5. 告警归一化模块

### 5.1 插件化架构

```mermaid
graph LR
    A[原始告警输入] --> B{PluginRegistry}
    B --> C1[云防火墙Plugin]
    B --> C2[云WAF Plugin]
    B --> C3[云主机安全Plugin]
    B --> C4[Linux EDR Plugin]
    B --> C5[路由器Syslog Plugin]
    B --> C6[5G核心网Plugin]
    B --> C7[通用JSON Plugin]
    C1 & C2 & C3 & C4 & C5 & C6 & C7 --> D[UnifiedAlert<br/>OCSF格式]
    D --> E[去重/聚类预处理]
    E --> F[送入研判引擎]
```

### 5.2 插件基类

```python
class AlertNormalizerPlugin(ABC):
    """告警归一化插件基类"""

    @property
    @abstractmethod
    def source_type(self) -> str: ...          # "cloud_fw" / "linux_edr" 等
    @property
    @abstractmethod
    def supported_formats(self) -> List[str]: ... # ["json", "syslog", "cef"]

    @abstractmethod
    def can_handle(self, raw: dict) -> bool: ...
    @abstractmethod
    def normalize(self, raw: dict, tenant_id: str, scenario: str) -> UnifiedAlert: ...

    def validate(self, alert: UnifiedAlert) -> List[str]:
        """校验必填字段完整性"""
        errors = []
        if not alert.alert_id: errors.append("missing alert_id")
        if not alert.time: errors.append("missing time")
        if not alert.finding_title: errors.append("missing finding_title")
        return errors
```

### 5.3 归一化引擎（支持单条/批量 + 文件导入）

```python
class NormalizationEngine:
    """归一化引擎 — 系统入口"""

    def normalize_single(self, raw: dict, source_hint: str = None) -> UnifiedAlert: ...
    def normalize_batch(self, raws: List[dict], source_hint: str = None) -> List[UnifiedAlert]: ...

    def import_from_file(self, file_path: str) -> List[UnifiedAlert]:
        """从JSON文件导入告警 — MVP优先接口"""
        with open(file_path) as f:
            data = json.load(f)
        alerts = data if isinstance(data, list) else [data]
        return self.normalize_batch(alerts)
```

---

## 6. CrewAI多智能体协作架构

### 6.1 智能体角色定义

| Agent | CrewAI Role | 优先级 | 核心职责 |
|-------|-------------|--------|---------|
| **告警归一化Agent** | Alert Normalizer | P1(5) | 将原始告警转为OCSF统一格式 |
| **告警研判Agent** | Alert Triage Analyst | P1(5) | L1初筛 + L2深度研判（核心） |
| **溯源分析Agent** | Forensic Investigator | P1(5) | 攻击链还原、时间线重建、根因分析 |
| **报告生成Agent** | Report Writer | P1(5) | 生成Markdown研判报告 |
| **安全问答Agent** | Security Advisor | P2(4) | 自然语言查询与解释 |
| **威胁情报Agent** | Threat Intel Analyst | P2(3) | IOC查询、情报关联、STIX/TAXII |
| **响应执行Agent** | Response Executor | P2(3) | L3自主决策、响应动作执行 |
| **威胁狩猎Agent** | Threat Hunter | P3(3) | 主动假设验证、异常基线搜索 |

### 6.2 CrewAI Agent定义示例

```python
from crewai import Agent, Task, Crew, Process

# === Agent定义 ===
triage_agent = Agent(
    role="高级安全告警研判分析师",
    goal="对告警进行深度研判，准确判断真假阳性，输出完整推理链和MITRE ATT&CK映射",
    backstory="""你是一位拥有10年SOC经验的L3安全分析师，精通MITRE ATT&CK框架，
    擅长从多维度分析告警上下文，准确识别攻击行为。你的判断需要有理有据，
    每个结论都要提供完整的证据链。""",
    tools=[ti_lookup, asset_query, mitre_mapper, alert_history, anomaly_detector],
    llm=create_llm(config),  # 可配置模型
    verbose=True,
    memory=True,
    max_iter=5,
    max_rpm=10,  # 安全限制
)

forensic_agent = Agent(
    role="数字取证与溯源分析专家",
    goal="还原完整攻击链，重建时间线，确定攻击影响范围和根因",
    backstory="""你是一位资深数字取证专家，擅长将零散的安全事件拼接成完整攻击故事。
    你能从进程链、网络连接、文件操作中发现隐藏的攻击路径。""",
    tools=[alert_history, asset_query, process_tree, network_flow, ti_lookup],
    llm=create_llm(config),
    verbose=True,
    memory=True,
)

report_agent = Agent(
    role="安全研判报告撰写专家",
    goal="将研判结果转化为结构化、可读性强的Markdown报告，包含结论、证据链和建议",
    backstory="""你是一位安全报告撰写专家，擅长将技术分析转化为清晰的报告，
    让L1分析师和管理层都能理解。""",
    tools=[],
    llm=create_llm(config),
    verbose=True,
)
```

### 6.3 中央协调器 — 混合路由策略

```mermaid
flowchart TD
    A[统一告警 UnifiedAlert] --> B[中央协调器 Orchestrator]
    B --> C{规则路由初筛}
    C -->|已知误报模式| D[标记false_positive<br/>跳过深度研判]
    C -->|低严重度/重复| E[L1 Agent<br/>快速分类+评分]
    C -->|高严重度/匹配规则| F[L2 Agent<br/>深度研判]
    C -->|不确定| G[AI判断路由]
    G --> E
    G --> F

    E --> H{AI判断是否升级}
    H -->|置信度低/可疑| F
    H -->|确认低风险| I[输出L1报告]

    F --> J{AI判断是否需要L3}
    J -->|高置信真阳| K[溯源Agent]
    J -->|需人工确认| L[输出L2报告+推理链]

    K --> M[L3 Agent<br/>响应建议/自动执行]
    M --> N[报告Agent<br/>生成完整报告]

    style B fill:#1565C0,color:#fff
    style F fill:#E65100,color:#fff
    style M fill:#B71C1C,color:#fff
    style N fill:#2E7D32,color:#fff
```

### 6.4 CrewAI Crew编排

```python
# === 研判任务流定义 ===
triage_task = Task(
    description="""对以下告警进行深度研判:
    {alert_json}

    要求:
    1. 分析告警上下文(资产重要性、用户行为基线、历史关联)
    2. 查询威胁情报确认IOC
    3. 映射MITRE ATT&CK战术和技术
    4. 综合判断真假阳性，给出0.0-1.0置信度
    5. 输出完整推理链""",
    agent=triage_agent,
    expected_output="JSON格式研判结果: {verdict, confidence, reasoning, mitre_mapping}"
)

forensic_task = Task(
    description="""基于研判结果进行溯源分析:
    {triage_result}

    要求:
    1. 还原攻击时间线
    2. 确定攻击入口点和横向移动路径
    3. 评估影响范围
    4. 给出响应建议""",
    agent=forensic_agent,
    context=[triage_task],  # 依赖研判结果
    expected_output="JSON格式溯源结果: {timeline, attack_chain, impact, recommendations}"
)

report_task = Task(
    description="""生成完整的威胁研判Markdown报告，包含:
    1. 执行摘要(一句话结论)
    2. 告警概要(时间、来源、严重级别)
    3. 研判结论(真/假阳 + 置信度)
    4. 推理过程(为什么这样判断)
    5. MITRE ATT&CK映射
    6. 攻击时间线(如有)
    7. 影响范围
    8. 响应建议(具体动作)""",
    agent=report_agent,
    context=[triage_task, forensic_task],
    expected_output="Markdown格式完整研判报告",
    output_file="triage_report.md"
)

# === Crew组装 ===
triage_crew = Crew(
    agents=[triage_agent, forensic_agent, report_agent],
    tasks=[triage_task, forensic_task, report_task],
    process=Process.sequential,  # 顺序执行: 研判→溯源→报告
    verbose=True,
    memory=True,
)

# === 执行 ===
result = triage_crew.kickoff(inputs={"alert_json": alert.to_json()})
```

---

## 7. Agent工具体系

### 7.1 工具分类与权限

| 类别 | 工具 | 权限级别 | 说明 |
|------|------|---------|------|
| **查询类** | `ti_lookup` | 普通 | 查询威胁情报(IOC信誉) |
| | `asset_query` | 普通 | 查询资产信息(CMDB) |
| | `alert_history` | 普通 | 查询历史相似告警 |
| | `mitre_mapper` | 普通 | ATT&CK技术映射 |
| | `vuln_query` | 普通 | 查询漏洞信息 |
| **分析类** | `anomaly_detector` | 普通 | ML异常检测 |
| | `process_tree` | 普通 | 进程树/进程链分析 |
| | `network_flow` | 普通 | 网络流分析 |
| | `correlation` | 普通 | 多告警关联分析 |
| **执行类** | `isolate_host` | **需审批** | 隔离主机 |
| | `block_ip` | **需审批** | 封禁IP |
| | `disable_account` | **需审批** | 禁用账号 |
| | `kill_process` | **需审批** | 终止进程 |

### 7.2 工具定义方式

工具通过 YAML 配置文件定义，运行时自动注册：

```yaml
# config/tools.yaml
tools:
  ti_lookup:
    type: query
    description: "查询IOC在威胁情报平台的信誉评分和关联信息"
    permission: normal
    providers:
      - name: custom_tip
        api_url: "${TI_API_URL}"
        api_key: "${TI_API_KEY}"
        protocol: stix_taxii  # 支持STIX/TAXII

  isolate_host:
    type: execution
    description: "隔离指定主机，断开网络连接"
    permission: approval_required
    risk_level: high
    approval_roles: ["soc_manager", "admin"]
```

---

## 8. 置信度与决策机制

### 8.1 多模型交叉验证

```python
class ConfidenceEngine:
    """
    置信度引擎 — 多模型投票/交叉验证
    + 按告警类型/租户可配置阈值
    + 基于历史准确率动态调整
    """

    def calculate_confidence(self, alert, models_results: List[dict]) -> float:
        # 1. 多模型投票
        votes = [r["verdict"] for r in models_results]
        agreement_ratio = max(Counter(votes).values()) / len(votes)

        # 2. 各模型自身confidence加权平均
        weighted_conf = sum(r["confidence"] * r["model_weight"] for r in models_results)

        # 3. 综合
        final_confidence = 0.6 * weighted_conf + 0.4 * agreement_ratio

        # 4. 历史准确率动态调整
        historical_accuracy = self.get_accuracy_for_type(alert.finding_types)
        final_confidence *= historical_accuracy

        return min(final_confidence, 1.0)

    def get_threshold(self, tenant_id: str, alert_type: str) -> dict:
        """按租户/告警类型返回可配置阈值"""
        return {
            "l2_escalation": 0.5,   # <0.5 升级L2
            "l3_escalation": 0.85,  # >=0.85 可进入L3
            "auto_execute": 0.92,   # >=0.92 且低风险 → 自动执行
        }
```

### 8.2 低置信度处理

```
置信度 < l2_escalation → 自动升级到L2深度研判
L2结果置信度仍低 → 转人工审核(创建工单)
人工标注结果 → 反馈学习(更新规则/知识库/阈值)
```

---

## 9. 响应执行与安全控制

### 9.1 执行模式

```mermaid
flowchart LR
    A[L3 响应建议] --> B{风险评估}
    B -->|低风险 + 高置信| C[自动执行]
    B -->|高风险操作| D[人工审批]
    B -->|中等| E{租户策略}
    E -->|保守| D
    E -->|激进| C

    C --> F[执行 + 记录审计]
    D --> G[创建审批工单]
    G --> H{审批结果}
    H -->|通过| F
    H -->|拒绝| I[记录 + 归档]
    H -->|超时30min| J[自动升级通知]
```

### 9.2 安全控制四层

| 层次 | 机制 | 说明 |
|------|------|------|
| **RBAC** | 基于角色的工具访问控制 | 不同角色可用不同执行类工具 |
| **审批工作流** | 高风险操作需manager审批 | `isolate_host`、`disable_account`等 |
| **执行前预览** | 模拟执行结果预览 | 展示预期影响再确认 |
| **完整审计** | 每个动作记录who/when/what/result | 不可篡改审计链 |

### 9.3 响应动作库

| 类型 | 动作 | 风险级别 |
|------|------|---------|
| **端点** | 隔离主机、终止进程、删除文件 | 高/中/中 |
| **网络** | 封禁IP、阻断域名 | 中/中 |
| **身份** | 禁用账号、重置密码 | 高/中 |
| **云资源** | 隔离云主机、撤销权限、关闭端口 | 高/高/中 |

---

## 10. 可观测性与学习机制

### 10.1 推理链记录

```python
@dataclass
class ReasoningTrace:
    """推理链记录 — 结构化JSON + 可视化"""
    trace_id: str
    alert_id: str
    steps: List[ReasoningStep]    # 每步思考过程
    final_verdict: str
    confidence: float
    duration_ms: int
    model_used: str
    created_at: datetime

@dataclass
class ReasoningStep:
    step_num: int
    action: str        # "query_ti" / "check_asset" / "analyze_pattern"
    input_data: str    # 输入
    output_data: str   # 输出
    reasoning: str     # 推理过程
    timestamp: datetime
```

存储策略：**按时间/重要性归档**
- 高置信真阳：长期保留（案例库学习）
- 低优先级假阳：30天后归档

### 10.2 反馈学习闭环

```mermaid
flowchart LR
    A[人工标注<br/>误报/漏报] --> B[反馈收集器]
    B --> C[实时更新规则/阈值]
    B --> D[更新知识库<br/>ChromaDB]
    B --> E[积累训练数据<br/>后续Fine-tune]
    C --> F[下次研判<br/>自动应用]
    D --> F
```

| 学习应用 | 机制 | 触发 |
|---------|------|------|
| 调整规则/阈值 | 误报 → 自动生成白名单规则 | 实时 |
| 更新知识库 | 新案例 → 向量化存入ChromaDB | 实时 |
| Fine-tune模型 | 积累数据后批量训练 | 定期/手动 |
| 历史准确率更新 | 影响置信度动态调整 | 实时 |

---

## 11. 研判报告输出格式

输出为 **Markdown结构化报告**，示例结构：

```markdown
# 威胁研判报告 #RPT-20260305-001

## 执行摘要
🔴 **真阳性** | 置信度: 92% | 严重级别: HIGH
该告警确认为一次针对Linux服务器的反弹Shell攻击(MITRE T1059.004)。

## 告警概要
| 字段 | 值 |
|------|-----|
| 告警ID | ALT-2026-03-05-12345 |
| 时间 | 2026-03-05 08:15:32 UTC |
| 来源 | Linux EDR |
| 设备 | prod-web-03 (10.0.1.15) |

## 研判推理链
1. **规则匹配**: Sigma规则`linux_reverse_shell`命中...
2. **威胁情报**: 目标IP `203.0.113.50` 在VirusTotal...
3. **进程分析**: `bash -i >& /dev/tcp/...` 典型反弹Shell...
4. **资产上下文**: 该主机为生产Web服务器，资产等级: Critical...
5. **综合判断**: 确认真阳性，置信度92%

## MITRE ATT&CK映射
| 战术 | 技术 | 子技术 |
|------|------|--------|
| TA0002 Execution | T1059 Command and Scripting | T1059.004 Unix Shell |

## 攻击时间线
- 08:14:12 — 异常SSH登录
- 08:15:30 — 执行反弹Shell命令
- 08:15:32 — EDR检测并告警

## 响应建议
1. 🔴 **[高优先]** 隔离主机 `prod-web-03` — *已自动执行*
2. 🟡 **[中优先]** 封禁IP `203.0.113.50` — *待审批*
3. 🟢 **[建议]** 排查SSH密钥泄露 — *需人工操作*
```

---

## 12. 项目目录结构

```
d:\AI编程\安全智能体\threat_assessment_agent\
├── pyproject.toml
├── README.md
├── config/
│   ├── settings.yaml              # 全局配置
│   ├── models.yaml                # LLM模型配置
│   ├── tools.yaml                 # 工具配置
│   ├── thresholds.yaml            # 阈值配置(按告警类型/租户)
│   └── scenarios/
│       ├── public_cloud.yaml
│       └── ict_private.yaml
│
├── src/
│   ├── __init__.py
│   ├── main.py                    # FastAPI入口
│   │
│   ├── core/                      # 核心框架
│   │   ├── config.py              # 配置加载
│   │   ├── models.py              # UnifiedAlert数据模型
│   │   ├── exceptions.py
│   │   └── logger.py              # 结构化日志
│   │
│   ├── normalizer/                # 告警归一化
│   │   ├── base.py                # 插件基类
│   │   ├── engine.py              # 归一化引擎(含文件导入)
│   │   ├── registry.py            # 插件注册
│   │   └── plugins/
│   │       ├── cloud_fw.py
│   │       ├── linux_edr.py
│   │       └── generic_json.py
│   │
│   ├── agents/                    # CrewAI智能体
│   │   ├── llm_factory.py         # LLM实例工厂(OpenAI/Anthropic)
│   │   ├── triage_agent.py        # 告警研判Agent
│   │   ├── forensic_agent.py      # 溯源分析Agent
│   │   ├── report_agent.py        # 报告生成Agent
│   │   ├── response_agent.py      # 响应执行Agent
│   │   ├── ti_agent.py            # 威胁情报Agent
│   │   └── crews/
│   │       ├── triage_crew.py     # L1+L2研判Crew
│   │       ├── deep_crew.py       # L2+溯源+报告Crew
│   │       └── full_crew.py       # L1→L2→L3完整Crew
│   │
│   ├── tools/                     # Agent工具集
│   │   ├── base.py                # 工具基类
│   │   ├── ti_lookup.py           # 威胁情报查询
│   │   ├── asset_query.py         # 资产信息查询
│   │   ├── mitre_mapper.py        # ATT&CK映射
│   │   ├── alert_history.py       # 历史告警查询
│   │   ├── anomaly_detector.py    # ML异常检测
│   │   └── response_actions.py    # 响应动作执行
│   │
│   ├── triage/                    # 研判引擎
│   │   ├── orchestrator.py        # 中央协调器
│   │   ├── l1_engine.py           # L1初筛(规则+ML)
│   │   ├── l2_engine.py           # L2深度研判(CrewAI)
│   │   ├── l3_engine.py           # L3自主决策
│   │   ├── confidence.py          # 置信度引擎(多模型投票)
│   │   └── rules/
│   │       ├── sigma_loader.py
│   │       └── whitelist.py
│   │
│   ├── intelligence/              # 威胁情报
│   │   ├── manager.py
│   │   ├── stix_taxii.py
│   │   └── providers/
│   │       └── custom_tip.py
│   │
│   ├── response/                  # 响应执行
│   │   ├── manager.py
│   │   ├── approval.py            # 审批工作流
│   │   └── executors/
│   │       ├── isolate_host.py
│   │       ├── block_ip.py
│   │       └── disable_account.py
│   │
│   ├── knowledge/                 # 知识库
│   │   ├── mitre_attack.py        # ATT&CK知识库
│   │   ├── vector_store.py        # ChromaDB向量存储
│   │   └── case_library.py        # 历史案例库
│   │
│   ├── audit/                     # 审计与可观测
│   │   ├── reasoning_trace.py     # 推理链记录
│   │   ├── audit_log.py           # 操作审计
│   │   ├── metrics.py             # MTTR/MTTD
│   │   └── feedback.py            # 反馈学习
│   │
│   ├── api/                       # REST API
│   │   ├── routes/
│   │   │   ├── alerts.py          # 告警提交/导入
│   │   │   ├── triage.py          # 研判结果
│   │   │   ├── reports.py         # 报告查询
│   │   │   └── config.py          # 配置管理
│   │   ├── schemas.py
│   │   └── middleware.py          # 认证/租户
│   │
│   └── db/
│       ├── database.py            # PostgreSQL连接
│       ├── models.py              # SQLAlchemy ORM
│       └── migrations/
│
├── tests/
│   ├── fixtures/                  # 测试告警样本
│   │   ├── cloud_fw_alert.json
│   │   ├── linux_edr_alert.json
│   │   ├── router_syslog_alert.json
│   │   └── batch_alerts.json
│   ├── test_normalizer/
│   ├── test_triage/
│   ├── test_agents/
│   └── test_e2e/
│
└── docker/
    ├── Dockerfile
    └── docker-compose.yaml
```

---

## 13. MVP实施计划

> [!IMPORTANT]
> MVP聚焦核心研判管线 + 文件导入演示，暂缓多租户管理后台和生产级部署。
> Demo重点：**智能体交互与研判过程展示**。

### Phase 1: 脚手架 + 数据模型（P1）
- 项目初始化、依赖管理
- `UnifiedAlert` OCSF数据模型
- 配置管理、日志模块
- PostgreSQL/Redis/ChromaDB连接

### Phase 2: 告警归一化模块（P1）
- 插件基类 + 注册机制
- 3个MVP插件: `cloud_fw` / `linux_edr` / `generic_json`
- 归一化引擎 + **文件导入接口**
- 测试用告警样本

### Phase 3: CrewAI Agent + 工具集（P1核心）
- LLM工厂(OpenAI/Anthropic接口)
- 研判Agent + 溯源Agent + 报告Agent定义
- 查询类工具实现(情报/资产/ATT&CK/历史告警)
- Crew编排(triage_crew / deep_crew)

### Phase 4: 研判引擎（P1核心）
- 中央协调器(规则路由 + AI动态路由)
- L1初筛(规则匹配 + 优先级评分)
- L2深度研判(CrewAI Agent调用)
- L3响应建议生成
- 置信度引擎(多模型投票)

### Phase 5: 审计 + API + 端到端测试（P1）
- 推理链记录
- FastAPI接口(告警导入/结果查询/报告查询)
- 端到端测试: 文件导入 → 归一化 → L1 → L2 → 溯源 → 报告
- Markdown报告输出验证

### Phase 6: P2功能补充
- 威胁情报Agent + STIX/TAXII
- 响应执行Agent + 审批工作流
- 反馈学习机制
- 知识库管理(ChromaDB案例库)

---

## 14. Verification Plan

### 自动化测试

```bash
cd d:\AI编程\安全智能体\threat_assessment_agent
python -m pytest tests/ -v --cov=src
```

### 端到端演示流程

```bash
# 1. 启动服务
python -m src.main

# 2. 文件导入告警(MVP优先接口)
curl -X POST http://localhost:8000/api/v1/alerts/import \
  -F "file=@tests/fixtures/linux_edr_alert.json"

# 3. 查看研判结果
curl http://localhost:8000/api/v1/triage/{alert_id}

# 4. 获取Markdown报告
curl http://localhost:8000/api/v1/reports/{alert_id}
```

### 验证要点
- [ ] 归一化: 3种格式的告警 → 统一OCSF格式
- [ ] L1初筛: 已知误报模式正确过滤
- [ ] L2研判: LLM输出完整推理链 + ATT&CK映射
- [ ] 溯源: 攻击时间线正确重建
- [ ] 报告: Markdown格式完整可读
- [ ] 置信度: 多模型投票结果合理
- [ ] 审计: 推理链完整记录
