"""
FastAPI 应用入口 — 威胁研判智能体 REST API (v3)

核心接口:
- POST /api/v1/alerts/import    — 多文件导入(异步)
- GET  /api/v1/triage/{id}      — 实时进度(含steps/tokens)
- GET  /api/v1/reports/{id}     — 报告
- CRUD /api/v1/config/profiles  — LLM Profile管理
- POST /api/v1/config/profiles/{id}/test — 测试连接
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import traceback
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.core.config import ConfigLoader, get_config
from src.core.logger import setup_logger
from src.core.models import UnifiedAlert
from src.normalizer.engine import NormalizationEngine
from src.normalizer.registry import PluginRegistry
from src.triage.orchestrator import TriageOrchestrator

# ==================== 初始化 ====================

logger = setup_logger("threat_agent", json_output=False)

app = FastAPI(
    title="威胁研判智能体 (Threat Assessment Agent)",
    description="商业级多智能体安全告警研判系统",
    version="0.3.0",
)

app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

_web_dir = Path(__file__).parent.parent / "web"
if _web_dir.exists():
    app.mount("/web", StaticFiles(directory=str(_web_dir)), name="web")

# 数据目录
_data_dir = Path(__file__).parent.parent / "data"
_uploads_dir = _data_dir / "uploads"
_results_dir = _data_dir / "results"
_reports_dir = _data_dir / "reports"
_llm_logs_dir = _data_dir / "llm_logs"
_errors_dir = _data_dir / "errors"
_profiles_file = _data_dir / "llm_profiles.json"

# 全局状态
_registry: Optional[PluginRegistry] = None
_engine: Optional[NormalizationEngine] = None
_orchestrator: Optional[TriageOrchestrator] = None
_results_store: Dict[str, dict] = {}
_active_profile_id: str = "default"


# ==================== LLM Profile 管理 ====================

def _load_profiles() -> List[dict]:
    if _profiles_file.exists():
        return json.loads(_profiles_file.read_text(encoding="utf-8"))
    return []


def _save_profiles(profiles: List[dict]):
    _profiles_file.write_text(json.dumps(profiles, ensure_ascii=False, indent=2), encoding="utf-8")


def _mask_key(key: str) -> str:
    if not key or len(key) < 6:
        return "****"
    return "****" + key[-4:]


def _init_default_profiles():
    """从config/models.yaml初始化默认profiles"""
    if _profiles_file.exists():
        return
    config = get_config(_find_config_dir())
    profiles = []
    for role, model_cfg in config.models.items():
        if hasattr(model_cfg, 'model'):
            profiles.append({
                "id": role,
                "name": f"{model_cfg.model.split('/')[-1]} ({role})",
                "api_type": model_cfg.api_type or "openai",
                "model": model_cfg.model,
                "base_url": model_cfg.base_url or "",
                "api_key": model_cfg.api_key or "",
                "temperature": model_cfg.temperature or 0.1,
            })
        elif isinstance(model_cfg, dict):
            profiles.append({
                "id": role,
                "name": f"{model_cfg.get('model','unknown').split('/')[-1]} ({role})",
                "api_type": model_cfg.get("api_type", "openai"),
                "model": model_cfg.get("model", ""),
                "base_url": model_cfg.get("base_url", ""),
                "api_key": model_cfg.get("api_key", ""),
                "temperature": model_cfg.get("temperature", 0.1),
            })
    if profiles:
        _save_profiles(profiles)
        logger.info(f"Initialized {len(profiles)} LLM profiles from config")


# ==================== 启动 ====================

@app.on_event("startup")
async def startup():
    global _registry, _engine, _orchestrator, _active_profile_id

    logger.info("=" * 60)
    logger.info("  Threat Assessment Agent v0.3.0 Starting...")
    logger.info("=" * 60)

    for d in [_uploads_dir, _results_dir, _reports_dir, _errors_dir, _llm_logs_dir]:
        d.mkdir(parents=True, exist_ok=True)

    _init_default_profiles()

    config_dir = _find_config_dir()
    config = get_config(config_dir)
    logger.info(f"Loaded config: {config.name} v{config.version}")

    _registry = PluginRegistry()
    _registry.auto_discover()
    logger.info(f"Plugins: {[p.source_type for p in _registry.list_plugins()]}")

    _engine = NormalizationEngine(
        registry=_registry,
        tenant_id=config.default_tenant_id,
        scenario=config.active_scenario,
    )

    _orchestrator = TriageOrchestrator(config)
    _load_history()

    profiles = _load_profiles()
    if profiles:
        _active_profile_id = profiles[0]["id"]

    logger.info(f"Dashboard: http://{config.host}:{config.port}")


def _find_config_dir() -> str:
    for c in ["config", str(Path(__file__).parent.parent / "config"), str(Path.cwd() / "config")]:
        if Path(c).exists():
            return c
    return "config"


def _load_history():
    count = 0
    for f in sorted(_results_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            _results_store[data["alert_id"]] = data
            count += 1
        except Exception:
            pass
    if count:
        logger.info(f"Loaded {count} historical results")


def _save_result(aid: str, result: dict):
    try:
        p = _results_dir / f"{aid}.json"
        # 不保存report到json (太大), 用单独文件
        save_data = {k: v for k, v in result.items() if k != "report"}
        p.write_text(json.dumps(save_data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    except Exception as e:
        logger.error(f"Save result failed: {e}")


def _save_report(aid: str, report: str):
    try:
        (_reports_dir / f"{aid}.md").write_text(report, encoding="utf-8")
    except Exception as e:
        logger.error(f"Save report failed: {e}")

def _save_llm_log(aid: str, log_content: str):
    try:
        (_llm_logs_dir / f"{aid}.md").write_text(log_content, encoding="utf-8")
    except Exception as e:
        logger.error(f"Save LLM log failed: {e}")

def _save_upload(filename: str, content: bytes) -> str:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in filename)
    path = _uploads_dir / f"{ts}_{safe}"
    path.write_bytes(content)
    return str(path)


# ==================== 错误统计 ====================

_error_stats = {"total_errors": 0, "by_type": {}, "by_date": {}}


def _save_error(error_data: dict):
    """保存错误记录到errors目录，按日期分文件夹"""
    try:
        date_str = datetime.now().strftime("%Y-%m-%d")
        error_dir = _errors_dir / date_str
        error_dir.mkdir(parents=True, exist_ok=True)

        # 生成错误文件名
        ts = datetime.now().strftime("%H%M%S")
        aid = error_data.get("alert_id", "unknown")[:8]
        error_type = error_data.get("error_type", "unknown")[:20]
        filename = f"{ts}_{aid}_{error_type}.json"

        # 保存错误详情
        error_path = error_dir / filename
        error_path.write_text(
            json.dumps(error_data, ensure_ascii=False, indent=2, default=str),
            encoding="utf-8"
        )

        # 更新统计
        _error_stats["total_errors"] += 1
        et = error_data.get("error_type", "unknown")
        _error_stats["by_type"][et] = _error_stats["by_type"].get(et, 0) + 1
        _error_stats["by_date"][date_str] = _error_stats["by_date"].get(date_str, 0) + 1

        # 保存统计文件
        stats_path = _errors_dir / "error_stats.json"
        stats_path.write_text(
            json.dumps(_error_stats, ensure_ascii=False, indent=2),
            encoding="utf-8"
        )

        logger.error(f"Error saved: {filename}")
    except Exception as e:
        logger.error(f"Failed to save error: {e}")


def _load_error_stats():
    """加载错误统计"""
    global _error_stats
    stats_path = _errors_dir / "error_stats.json"
    if stats_path.exists():
        try:
            _error_stats = json.loads(stats_path.read_text(encoding="utf-8"))
        except Exception:
            pass


# ==================== Dashboard ====================

@app.get("/")
async def root():
    idx = _web_dir / "index.html"
    if idx.exists():
        return FileResponse(str(idx), media_type="text/html")
    return {"name": "Threat Assessment Agent", "version": "0.3.0"}


@app.get("/api/v1/health")
async def health():
    running = sum(1 for v in _results_store.values() if v.get("status") == "running")
    return {
        "name": "Threat Assessment Agent", "version": "0.3.0",
        "status": "running",
        "active_jobs": running,
        "total_results": len(_results_store),
        "active_profile": _active_profile_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ==================== LLM Profile CRUD ====================

@app.get("/api/v1/config/profiles")
async def list_profiles():
    profiles = _load_profiles()
    safe = []
    for p in profiles:
        sp = {**p, "api_key": _mask_key(p.get("api_key", ""))}
        safe.append(sp)
    return {"profiles": safe, "active_id": _active_profile_id}


@app.post("/api/v1/config/profiles")
async def create_profile(body: dict):
    profiles = _load_profiles()
    pid = body.get("id") or f"p_{uuid.uuid4().hex[:8]}"
    profile = {
        "id": pid,
        "name": body.get("name", "Unnamed"),
        "api_type": body.get("api_type", "openai"),
        "model": body.get("model", ""),
        "base_url": body.get("base_url", ""),
        "api_key": body.get("api_key", ""),
        "temperature": float(body.get("temperature", 0.1)),
    }
    profiles.append(profile)
    _save_profiles(profiles)
    return {"status": "ok", "profile": {**profile, "api_key": _mask_key(profile["api_key"])}}


@app.put("/api/v1/config/profiles/{profile_id}")
async def update_profile(profile_id: str, body: dict):
    profiles = _load_profiles()
    for i, p in enumerate(profiles):
        if p["id"] == profile_id:
            for k in ["name", "api_type", "model", "base_url", "temperature"]:
                if k in body and body[k] is not None:
                    profiles[i][k] = body[k]
            # api_key: 只在非空时更新 (避免掩码值覆盖)
            if body.get("api_key") and not body["api_key"].startswith("****"):
                profiles[i]["api_key"] = body["api_key"]
            _save_profiles(profiles)
            return {"status": "ok"}
    raise HTTPException(404, "Profile not found")


@app.delete("/api/v1/config/profiles/{profile_id}")
async def delete_profile(profile_id: str):
    profiles = _load_profiles()
    profiles = [p for p in profiles if p["id"] != profile_id]
    _save_profiles(profiles)
    return {"status": "ok"}


@app.put("/api/v1/config/active")
async def set_active_profile(body: dict):
    global _active_profile_id
    pid = body.get("profile_id")
    profiles = _load_profiles()
    if not any(p["id"] == pid for p in profiles):
        raise HTTPException(404, "Profile not found")
    _active_profile_id = pid
    logger.info(f"Active LLM profile: {pid}")
    return {"status": "ok", "active_id": pid}


@app.post("/api/v1/config/profiles/{profile_id}/test")
async def test_profile(profile_id: str):
    import httpx
    profiles = _load_profiles()
    profile = next((p for p in profiles if p["id"] == profile_id), None)
    if not profile:
        raise HTTPException(404, "Profile not found")

    base_url = profile.get("base_url", "").rstrip("/")
    api_key = profile.get("api_key", "")
    model = profile.get("model", "")
    api_type = profile.get("api_type", "openai")

    if not base_url or not api_key:
        return {"status": "error", "message": "API 地址或 Key 为空"}

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            if api_type == "anthropic":
                resp = await client.post(
                    f"{base_url}/messages",
                    headers={"x-api-key": api_key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"},
                    json={"model": model, "max_tokens": 10, "messages": [{"role": "user", "content": "Say OK"}]},
                )
            else:
                resp = await client.post(
                    f"{base_url}/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                    json={"model": model, "messages": [{"role": "user", "content": "Say OK"}], "max_tokens": 10},
                )

            if resp.status_code == 200:
                data = resp.json()
                if api_type == "anthropic":
                    content = data.get("content", [{}])[0].get("text", "")
                else:
                    content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
                return {"status": "ok", "message": f"✅ 连接成功! 响应: {content[:50]}"}
            else:
                return {"status": "error", "message": f"HTTP {resp.status_code}: {resp.text[:200]}"}
    except Exception as e:
        return {"status": "error", "message": f"连接失败: {str(e)}"}


# ==================== 告警提交 (异步+多文件) ====================

@app.post("/api/v1/alerts/import")
async def import_alerts_files(files: List[UploadFile] = File(...)):
    """多文件导入 — 将所有文件中的所有告警聚合成一个整体的研判任务"""
    
    all_raw_alerts = []
    file_names = []
    
    for file in files:
        if not file.filename.endswith(".json"):
            continue
            
        content = await file.read()
        _save_upload(file.filename, content)
        file_names.append(file.filename)
        
        try:
            data = json.loads(content)
            if isinstance(data, list):
                all_raw_alerts.extend(data)
            elif isinstance(data, dict):
                # 支持直接传字典、包含在 `alerts` 列表中、或者是普通云告警
                if "alerts" in data and isinstance(data["alerts"], list):
                    all_raw_alerts.extend(data["alerts"])
                else:
                    all_raw_alerts.append(data)
        except json.JSONDecodeError as e:
            logger.error(f"JSON Parse error for {file.filename}: {e}")
            continue

    if not all_raw_alerts:
        return {"total_files": len(files), "results": [{"error": "No valid raw alerts found in files"}]}
        
    # 执行归一化(合并批量提取)
    alerts, failures = _engine.normalize_batch(all_raw_alerts)
    if not alerts:
        return {"total_files": len(files), "results": [{"error": "Normalization failed"}]}

    # 若存在多条告警，通过聚合它们的信息生成一个合并版的特大告警(或者创建一个抽象告警代表多组合)
    # 此处我们取其中的第一个告警作为主元，把其余内容塞进其额外上下文中。
    primary_alert = alerts[0]
    
    # 构建动态关联名: [时间] [主IP] [多维度事件组合]
    time_str = datetime.now().strftime("%Y%m%d_%H%M")
    ip_str = getattr(primary_alert.src_endpoint, 'ip', getattr(primary_alert.dst_endpoint, 'ip', 'Unknown'))
    if len(alerts) > 1:
        types_set = list(set([a.finding_title for a in alerts]))[:3]
        events_summary = " + ".join(types_set)
        if len(types_set) < len(alerts):
            events_summary += f"等{len(alerts)}个告警"
        finding_title = f"[{time_str}] [{ip_str}] 聚合研判: {events_summary}"
        
        # 将其他告警作为上下文合并到第一个告警。我们在原始数据中打包。
        if not hasattr(primary_alert, '_raw'):
            primary_alert._raw = {}
        primary_alert._raw['aggregated_alerts_count'] = len(alerts)
        primary_alert._raw['aggregated_alerts'] = [a.to_dict() for a in alerts[1:]]
        primary_alert.finding_title = finding_title
    else:
        finding_title = f"[{time_str}] [{ip_str}] {primary_alert.finding_title}"
        primary_alert.finding_title = finding_title

    aid = primary_alert.alert_id
    
    # 初始化 steps 列表
    _results_store[aid] = {
        "alert_id": aid,
        "status": "running",
        "filename": f"{len(files)} files ({', '.join(file_names[:2])}{'...' if len(file_names)>2 else ''})",
        "finding_title": primary_alert.finding_title,
        "severity": primary_alert.severity_label,
        "submitted_at": datetime.now(timezone.utc).isoformat(),
        "steps": [
            {"name": "normalize", "label": "📥 归一化聚合", "status": "completed",
             "started_at": datetime.now(timezone.utc).isoformat(),
             "completed_at": datetime.now(timezone.utc).isoformat(),
             "duration_ms": 10, "detail": f"聚合了 {len(alerts)} 条告警"},
            {"name": "l1_engine", "label": "⚙️ L1 规则匹配", "status": "pending"},
            {"name": "agent_triage", "label": "🤖 Agent 深度研判", "status": "pending"},
            {"name": "agent_forensic", "label": "🔍 Agent 攻击溯源", "status": "pending"},
            {"name": "agent_report", "label": "📝 Agent 报告生成", "status": "pending"},
        ],
        "token_usage": {},
    }
    
    asyncio.create_task(_run_triage_async(primary_alert, "L2"))

    return {"total_files": len(files), "results": [{"alert_id": aid, "status": "running", "finding_title": finding_title}]}


async def _run_triage_async(alert: UnifiedAlert, force_level: Optional[str]):
    """后台异步研判 + 实时步骤进度更新"""
    aid = alert.alert_id

    # 动态注入当前选中的大模型配置，修复切换不生效的问题
    global _active_profile_id, _orchestrator
    profiles = _load_profiles()
    active_profile = next((p for p in profiles if p["id"] == _active_profile_id), None)
    if active_profile:
        from src.core.config import LLMModelConfig
        llm_config = LLMModelConfig(
            model=active_profile.get("model", ""),
            api_type=active_profile.get("api_type", "openai"),
            base_url=active_profile.get("base_url", ""),
            api_key=active_profile.get("api_key", ""),
            temperature=active_profile.get("temperature", 0.1)
        )
        # 更新 orchestrator 使用的 config
        _orchestrator.config.models["primary"] = llm_config

    def progress_cb(step_name: str, status: str, **kwargs):
        """更新 _results_store 中的步骤进度"""
        steps = _results_store.get(aid, {}).get("steps", [])
        for s in steps:
            if s["name"] == step_name:
                s["status"] = status
                if status == "running":
                    s["started_at"] = datetime.now(timezone.utc).isoformat()
                elif status in ("completed", "error"):
                    s["completed_at"] = datetime.now(timezone.utc).isoformat()
                    if "duration_ms" in kwargs:
                        s["duration_ms"] = kwargs["duration_ms"]
                    if "detail" in kwargs:
                        s["detail"] = kwargs["detail"]
                    # Token info
                    for tk in ["total_tokens", "prompt_tokens", "completion_tokens", "successful_requests"]:
                        if tk in kwargs:
                            s[tk] = kwargs[tk]
                break

    try:
        triaged_alert, report = await _orchestrator.triage_alert(
            alert, force_level=force_level, progress_cb=progress_cb
        )

        result_entry = {
            "alert_id": aid,
            "status": "completed",
            "filename": _results_store.get(aid, {}).get("filename", ""),
            "triage_level": triaged_alert.triage_level,
            "verdict": triaged_alert.verdict,
            "confidence": triaged_alert.confidence,
            "severity": triaged_alert.severity_label,
            "finding_title": triaged_alert.finding_title,
            "duration_ms": triaged_alert.triage_duration_ms,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "submitted_at": _results_store.get(aid, {}).get("submitted_at"),
            "steps": _results_store.get(aid, {}).get("steps", []),
            "token_usage": _results_store.get(aid, {}).get("token_usage", {}),
            "mitre_attack": [],
            "report": report,
        }

        # 提取MITRE信息
        if triaged_alert.mitre_attack:
            result_entry["mitre_attack"] = [
                {"tactic_id": m.tactic_id, "tactic_name": m.tactic_name,
                 "technique_id": m.technique_id, "technique_name": m.technique_name}
                for m in triaged_alert.mitre_attack
            ]
        # 从TacticItems也提取
        if hasattr(alert, '_raw') and isinstance(alert._raw, dict):
            for ti in alert._raw.get("TacticItems", []):
                result_entry["mitre_attack"].append({
                    "tactic_id": ti.get("TacticId"), "tactic_name": ti.get("TacticDisplayName"),
                })

        # 聚合token到顶层
        total_tok = {"total_tokens": 0, "prompt_tokens": 0, "completion_tokens": 0, "successful_requests": 0}
        for s in result_entry["steps"]:
            for k in total_tok:
                total_tok[k] += s.get(k, 0)
        result_entry["token_usage"] = total_tok

        _results_store[aid] = result_entry
        _save_result(aid, result_entry)
        if report:
            _save_report(aid, report)

        logger.info(f"Triage done: {aid[:8]} → {triaged_alert.verdict} ({triaged_alert.confidence}) tokens={total_tok['total_tokens']}")

    except Exception as e:
        tb = traceback.format_exc()
        logger.error(f"Triage failed {aid[:8]}: {e}\n{tb}")
        _results_store[aid] = {
            **_results_store.get(aid, {}),
            "alert_id": aid,
            "status": "error",
            "error": str(e),
        }
        # 标记当前running的step为error
        for s in _results_store[aid].get("steps", []):
            if s.get("status") == "running":
                s["status"] = "error"
                s["detail"] = str(e)[:200]


# ==================== 结果查询 ====================

@app.get("/api/v1/triage/{alert_id}")
async def get_triage_result(alert_id: str):
    if alert_id not in _results_store:
        raise HTTPException(404, "Not found")
    r = _results_store[alert_id]
    return {k: v for k, v in r.items() if k != "report"}


@app.get("/api/v1/reports/{alert_id}")
async def get_report(alert_id: str):
    if alert_id in _results_store and _results_store[alert_id].get("report"):
        return PlainTextResponse(_results_store[alert_id]["report"], media_type="text/markdown")
    path = _reports_dir / f"{alert_id}.md"
    if path.exists():
        return PlainTextResponse(path.read_text(encoding="utf-8"), media_type="text/markdown")
    raise HTTPException(404, "Report not found")


@app.get("/api/v1/llm_logs/{alert_id}")
async def get_llm_log(alert_id: str):
    path = _llm_logs_dir / f"{alert_id}.md"
    if path.exists():
        return PlainTextResponse(path.read_text(encoding="utf-8"), media_type="text/markdown")
    raise HTTPException(404, "LLM Log not found")


@app.get("/api/v1/reports/{alert_id}/download")
async def download_report(alert_id: str):
    path = _reports_dir / f"{alert_id}.md"
    if not path.exists() and alert_id in _results_store and _results_store[alert_id].get("report"):
        _save_report(alert_id, _results_store[alert_id]["report"])
    if path.exists():
        return FileResponse(str(path), filename=f"report_{alert_id[:8]}.md", media_type="text/markdown")
    raise HTTPException(404, "Report not found")


@app.get("/api/v1/results")
async def list_results():
    items = []
    for k, v in _results_store.items():
        items.append({
            "alert_id": k,
            "status": v.get("status", "completed"),
            "verdict": v.get("verdict"),
            "confidence": v.get("confidence"),
            "severity": v.get("severity"),
            "finding_title": v.get("finding_title"),
            "triage_level": v.get("triage_level"),
            "duration_ms": v.get("duration_ms"),
            "filename": v.get("filename"),
            "token_usage": v.get("token_usage", {}),
        })
    return {"total": len(items), "results": items}


# ==================== 入口 ====================

def main():
    import uvicorn
    config_dir = _find_config_dir()
    try:
        app_config = get_config(config_dir)
        host = app_config.host
        port = app_config.port
    except Exception:
        host = "0.0.0.0"
        port = 8000
    uvicorn.run("src.main:app", host=host, port=port, reload=True)


if __name__ == "__main__":
    main()
