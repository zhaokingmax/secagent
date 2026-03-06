# 威胁研判智能体 (Threat Assessment Agent)

商业级多智能体安全告警研判系统，对标 CrowdStrike Charlotte AI / SentinelOne Autonomous Response。

## 技术栈

- **Agent框架**: CrewAI (多智能体协作)
- **Web框架**: FastAPI
- **数据库**: PostgreSQL + ChromaDB + Redis
- **告警Schema**: OCSF v1.7
- **LLM**: OpenAI/Anthropic API 兼容 (Qwen/MiniMax等)

## 快速开始

```bash
# 安装依赖
pip install -e ".[dev]"

# 配置
cp config/settings.yaml.example config/settings.yaml
# 编辑 config/settings.yaml 和 config/models.yaml

# 启动
python -m src.main

# 导入告警文件进行研判
curl -X POST http://localhost:8000/api/v1/alerts/import \
  -F "file=@tests/fixtures/linux_edr_alert.json"
```

## 架构

```
接入层 → 告警归一化 → 中央协调器 → L1/L2/L3 Agent → 报告输出
```

详见 [V2架构设计文档](docs/architecture_v2.md)
