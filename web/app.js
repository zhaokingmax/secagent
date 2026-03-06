/**
 * 威胁研判智能体 — SOC Dashboard v3
 * 支持: LLM Profiles / 多文件 / 实时步骤进度 / Token计量 / MITRE矩阵
 */

const API = '';
let currentAlertId = null;
let pollingTimers = {};
let pendingFiles = [];  // 待上传的File对象列表
let _editingProfileId = null;  // 正在编辑的profile ID (null=新建)

// ==================== 初始化 ====================
document.addEventListener('DOMContentLoaded', () => {
    checkHealth();
    setupDragDrop();
    loadProfiles();
    loadHistory();
    setInterval(checkHealth, 10000); // 每10s刷新状态
});

// ==================== 健康检查 ====================
async function checkHealth() {
    try {
        const res = await fetch(`${API}/api/v1/health`);
        const d = await res.json();
        document.getElementById('statusDot').style.background = 'var(--accent-green)';
        document.getElementById('statusText').textContent = `${d.status} • ${d.active_jobs} 运行中 • ${d.total_results} 条记录`;
    } catch {
        document.getElementById('statusDot').style.background = 'var(--accent-red)';
        document.getElementById('statusText').textContent = '服务未连接';
    }
}

// ==================== 多文件拖拽 ====================
function setupDragDrop() {
    const zone = document.getElementById('dropZone');
    const input = document.getElementById('fileInput');
    zone.addEventListener('click', () => input.click());
    zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('drag-over'); });
    zone.addEventListener('dragleave', () => zone.classList.remove('drag-over'));
    zone.addEventListener('drop', e => {
        e.preventDefault();
        zone.classList.remove('drag-over');
        addFiles(Array.from(e.dataTransfer.files));
    });
    input.addEventListener('change', e => { addFiles(Array.from(e.target.files)); input.value = ''; });
}

function addFiles(files) {
    files.forEach(f => {
        if (!f.name.endsWith('.json')) {
            showToast(`${f.name}: 仅支持 JSON`, 'error');
            return;
        }
        if (!pendingFiles.find(p => p.name === f.name)) {
            pendingFiles.push(f);
        }
    });
    renderFileList();
    document.getElementById('submitBtn').disabled = (pendingFiles.length === 0);
}

function removeFile(idx) {
    pendingFiles.splice(idx, 1);
    renderFileList();
    document.getElementById('submitBtn').disabled = (pendingFiles.length === 0);
}

function renderFileList() {
    const el = document.getElementById('fileList');
    if (pendingFiles.length === 0) { el.innerHTML = ''; return; }
    el.innerHTML = pendingFiles.map((f, i) => `
    <div class="file-item">
      <span>📄</span>
      <span class="name">${f.name}</span>
      <span class="size">${(f.size / 1024).toFixed(1)}KB</span>
      <span class="remove" onclick="removeFile(${i})">✕</span>
    </div>
  `).join('');
    document.getElementById('dropZone').querySelector('.title').textContent = `✅ ${pendingFiles.length} 个文件就绪`;
}

// ==================== 提交研判 ====================
async function submitAlerts() {
    if (pendingFiles.length === 0) return;

    const btn = document.getElementById('submitBtn');
    btn.disabled = true;

    const formData = new FormData();
    pendingFiles.forEach(f => formData.append('files', f));

    try {
        const res = await fetch(`${API}/api/v1/alerts/import`, { method: 'POST', body: formData });
        if (!res.ok) {
            const err = await res.json();
            throw new Error(err.detail || err.error || `HTTP ${res.status}`);
        }
        const data = await res.json();
        showToast(`已提交 ${data.results.length} 条告警`, 'info');

        data.results.forEach(r => {
            if (r.alert_id) {
                startPolling(r.alert_id);
                if (!currentAlertId) selectJob(r.alert_id);
            }
        });

        loadHistory();
        checkHealth();
    } catch (err) {
        showToast(`提交失败: ${err.message}`, 'error');
    }

    // 清空文件列表
    pendingFiles = [];
    renderFileList();
    document.getElementById('dropZone').querySelector('.title').textContent = '拖拽 JSON 文件到这里';
    btn.disabled = false;
}

// ==================== 轮询研判进度 ====================
function startPolling(alertId) {
    if (pollingTimers[alertId]) return;
    const poll = async () => {
        try {
            const res = await fetch(`${API}/api/v1/triage/${alertId}`);
            if (!res.ok) return;
            const result = await res.json();
            loadHistory();
            if (currentAlertId === alertId) updateJobDisplay(result);

            if (result.status === 'completed' || result.status === 'error') {
                clearInterval(pollingTimers[alertId]);
                delete pollingTimers[alertId];
                if (result.status === 'completed') {
                    showToast(`✅ ${result.finding_title || alertId.slice(0, 8)} 研判完成`, 'success');
                    if (currentAlertId === alertId) {
                        loadReport(alertId);
                        loadLlmLog(alertId);
                    }
                } else {
                    showToast(`❌ ${alertId.slice(0, 8)} 研判失败`, 'error');
                }
                checkHealth();
            }
        } catch { /* ignore */ }
    };
    poll();
    pollingTimers[alertId] = setInterval(poll, 2000);
}

// ==================== 选择Job查看 ====================
function selectJob(alertId) {
    currentAlertId = alertId;
    document.getElementById('emptyState').style.display = 'none';
    document.getElementById('workspace').style.display = 'flex';
    switchTab('steps');

    fetch(`${API}/api/v1/triage/${alertId}`)
        .then(r => r.json())
        .then(result => {
            updateJobDisplay(result);
            if (result.status === 'completed') {
                loadReport(alertId);
                loadLlmLog(alertId);
                renderMitreMatrix('mitreMatrix', result.mitre_attack || []);
            }
        })
        .catch(() => { });

    document.querySelectorAll('.history-item').forEach(el => {
        el.classList.toggle('active', el.dataset.alertId === alertId);
    });
    startPolling(alertId);
}

function updateJobDisplay(result) {
    renderSteps(result);
    if (result.status === 'completed') {
        showResult(result);
        renderMitreMatrix('mitreMatrix', result.mitre_attack || []);
    }
}

// ==================== 步骤进度 (核心UI) ====================
function renderSteps(result) {
    const steps = result.steps || [];
    const timeline = document.getElementById('stepsTimeline');
    const summary = document.getElementById('stepsSummary');

    // 汇总统计
    const token = result.token_usage || {};
    const completed = steps.filter(s => s.status === 'completed').length;
    const total = steps.length;
    const totalDur = steps.reduce((sum, s) => sum + (s.duration_ms || 0), 0);

    summary.innerHTML = `
    <div class="stat">步骤: <span class="stat-value">${completed}/${total}</span></div>
    <div class="stat">总耗时: <span class="stat-value">${(totalDur / 1000).toFixed(1)}s</span></div>
    <div class="stat">Tokens: <span class="stat-value">${formatNum(token.total_tokens || 0)}</span></div>
    <div class="stat">LLM调用: <span class="stat-value">${token.successful_requests || 0} 次</span></div>
  `;

    timeline.innerHTML = steps.map(step => {
        const statusIcon = { completed: '✅', running: '⏳', error: '❌', pending: '⬜' }[step.status] || '⬜';
        const statusText = { completed: '已完成', running: '进行中...', error: '失败', pending: '等待中' }[step.status] || '';
        const dur = step.duration_ms ? `${(step.duration_ms / 1000).toFixed(1)}s` : '';
        const tokens = step.total_tokens ? formatNum(step.total_tokens) : '';
        const calls = step.successful_requests ? `${step.successful_requests}次` : '';

        return `
    <div class="step-item ${step.status}">
      <div class="step-icon">${statusIcon}</div>
      <div class="step-body">
        <div class="step-header">
          <span class="step-label">${step.label}</span>
          <span class="step-status-badge">${statusText}</span>
          ${step.status === 'running' ? '<span class="spinner"></span>' : ''}
        </div>
        <div class="step-metrics">
          ${dur ? `<span class="metric">⏱ <span class="metric-val">${dur}</span></span>` : ''}
          ${tokens ? `<span class="metric">🔤 <span class="metric-val">${tokens} tokens</span></span>` : ''}
          ${calls ? `<span class="metric">📞 <span class="metric-val">${calls}</span></span>` : ''}
        </div>
        ${step.detail ? `<div class="step-detail">${step.detail}</div>` : ''}
      </div>
    </div>`;
    }).join('');
}

// ==================== 研判结果 ====================
function showResult(result) {
    const banner = document.getElementById('verdictBanner');
    banner.className = `verdict-banner ${result.verdict || ''}`;
    const map = { true_positive: '🔴 真实攻击', false_positive: '🟢 误报', suspicious: '🟡 可疑' };
    document.getElementById('verdictValue').textContent = map[result.verdict] || result.verdict || '—';

    document.getElementById('metricConfidence').textContent = result.confidence ? `${(result.confidence * 100).toFixed(0)}%` : '—';
    document.getElementById('metricSeverity').textContent = result.severity || '—';
    document.getElementById('metricLevel').textContent = result.triage_level || '—';
    document.getElementById('metricDuration').textContent = result.duration_ms ? `${(result.duration_ms / 1000).toFixed(1)}s` : '—';

    const tok = result.token_usage || {};
    document.getElementById('metricTokens').textContent = formatNum(tok.total_tokens || 0);
    document.getElementById('metricPromptTokens').textContent = formatNum(tok.prompt_tokens || 0);
    document.getElementById('metricCompTokens').textContent = formatNum(tok.completion_tokens || 0);
    document.getElementById('metricLLMCalls').textContent = tok.successful_requests || '—';

    const confEl = document.getElementById('metricConfidence');
    if (result.confidence >= 0.8) confEl.style.color = 'var(--accent-red)';
    else if (result.confidence >= 0.5) confEl.style.color = 'var(--accent-amber)';
    else confEl.style.color = 'var(--accent-green)';
}

// ==================== 报告 ====================
async function loadReport(alertId) {
    try {
        const res = await fetch(`${API}/api/v1/reports/${alertId}`);
        if (!res.ok) { document.getElementById('reportContent').innerHTML = '<div class="empty-state" style="padding:30px"><div class="subtitle">暂无报告</div></div>'; return; }
        const text = await res.text();
        document.getElementById('reportContent').innerHTML = window.marked ? marked.parse(text) : `<pre>${escapeHtml(text)}</pre>`;
        // 报告加载后刷新MITRE矩阵(从文本提取)
        renderMitreMatrix('mitreMatrix', []);
    } catch { /* */ }
}

async function loadLlmLog(alertId) {
    try {
        const res = await fetch(`${API}/api/v1/llm_logs/${alertId}`);
        if (!res.ok) { document.getElementById('llmContent').innerHTML = '<div class="empty-state" style="padding:30px"><div class="subtitle">暂无LLM交互记录</div></div>'; return; }
        const text = await res.text();
        document.getElementById('llmContent').innerHTML = window.marked ? marked.parse(text) : `<pre>${escapeHtml(text)}</pre>`;
    } catch { document.getElementById('llmContent').innerHTML = '<div class="empty-state" style="padding:30px"><div class="subtitle">获取失败</div></div>'; }
}

// ==================== Tab 切换 ====================
function switchTab(name) {
    const tabs = ['steps', 'result', 'mitre', 'report', 'llm'];
    document.querySelectorAll('.tab-btn').forEach((btn, i) => btn.classList.toggle('active', tabs[i] === name));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    const panel = document.getElementById(`tab${name.charAt(0).toUpperCase() + name.slice(1)}`);
    if (panel) panel.classList.add('active');
}

// ==================== 历史记录 ====================
async function loadHistory() {
    try {
        const res = await fetch(`${API}/api/v1/results`);
        if (!res.ok) return;
        const data = await res.json();
        renderHistory(data.results);
    } catch { /* */ }
}

function renderHistory(items) {
    const list = document.getElementById('historyList');
    if (!items || items.length === 0) {
        list.innerHTML = '<div class="empty-state" style="padding:20px"><div class="icon" style="font-size:24px">📭</div><div class="subtitle">暂无</div></div>';
        return;
    }
    list.innerHTML = items.map(item => {
        const tok = item.token_usage || {};
        const tokStr = tok.total_tokens ? ` • ${formatNum(tok.total_tokens)}tk` : '';
        return `
    <div class="history-item ${item.alert_id === currentAlertId ? 'active' : ''}" data-alert-id="${item.alert_id}" onclick="selectJob('${item.alert_id}')">
      <div class="history-verdict ${item.status === 'running' ? 'running' : (item.verdict || '')}"></div>
      <div class="history-info">
        <div class="history-title">${item.finding_title || item.alert_id.slice(0, 8)}</div>
        <div class="history-meta">${item.status === 'running' ? '⏳ 研判中...' : `${item.verdict || '—'} • ${((item.confidence || 0) * 100).toFixed(0)}%${tokStr}`}${item.filename ? ` • ${item.filename}` : ''}</div>
      </div>
      ${item.status === 'completed' ? `<button class="history-dl-btn" onclick="event.stopPropagation();window.open('${API}/api/v1/reports/${item.alert_id}/download','_blank')">📥</button>` : ''}
    </div>`;
    }).join('');
}

// ==================== LLM Profile 管理 ====================
async function loadProfiles() {
    try {
        const res = await fetch(`${API}/api/v1/config/profiles`);
        if (!res.ok) return;
        const data = await res.json();
        renderProfiles(data.profiles, data.active_id);
    } catch { /* */ }
}

function renderProfiles(profiles, activeId) {
    const list = document.getElementById('profileList');
    if (!profiles || profiles.length === 0) {
        list.innerHTML = '<div style="padding:10px;font-size:11px;color:var(--text-muted)">暂无配置</div>';
        return;
    }
    list.innerHTML = profiles.map(p => `
    <div class="profile-item ${p.id === activeId ? 'active' : ''}" onclick="setActiveProfile('${p.id}')">
      <div class="radio"></div>
      <div class="info">
        <div class="name">${p.name}</div>
        <div class="meta">${p.api_type} • ${p.model} • Key: ${p.api_key}</div>
      </div>
      <div class="actions">
        <button class="act-btn" onclick="event.stopPropagation();editProfile('${p.id}')" title="编辑">✏️</button>
        <button class="act-btn" onclick="event.stopPropagation();deleteProfile('${p.id}')" title="删除">🗑️</button>
      </div>
    </div>
  `).join('');
}

async function setActiveProfile(pid) {
    try {
        await fetch(`${API}/api/v1/config/active`, {
            method: 'PUT', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ profile_id: pid }),
        });
        loadProfiles();
        showToast(`已切换活跃模型: ${pid}`, 'success');
    } catch { showToast('切换失败', 'error'); }
}

function showProfileEditor(profileData) {
    _editingProfileId = profileData ? profileData.id : null;
    document.getElementById('profileEditor').style.display = 'block';
    document.getElementById('peditName').value = profileData ? profileData.name : '';
    document.getElementById('peditType').value = profileData ? profileData.api_type : 'openai';
    document.getElementById('peditModel').value = profileData ? profileData.model : '';
    document.getElementById('peditUrl').value = profileData ? profileData.base_url : '';
    document.getElementById('peditKey').value = '';  // 不回填key
    document.getElementById('peditTemp').value = profileData ? profileData.temperature : 0.1;
    document.getElementById('profileTestResult').className = 'config-test-result';
}

function hideProfileEditor() {
    document.getElementById('profileEditor').style.display = 'none';
    _editingProfileId = null;
}

async function editProfile(pid) {
    try {
        const res = await fetch(`${API}/api/v1/config/profiles`);
        const data = await res.json();
        const p = data.profiles.find(x => x.id === pid);
        if (p) showProfileEditor(p);
    } catch { /* */ }
}

async function saveProfile() {
    const body = {
        name: document.getElementById('peditName').value,
        api_type: document.getElementById('peditType').value,
        model: document.getElementById('peditModel').value,
        base_url: document.getElementById('peditUrl').value,
        api_key: document.getElementById('peditKey').value || undefined,
        temperature: parseFloat(document.getElementById('peditTemp').value),
    };

    try {
        let res;
        if (_editingProfileId) {
            res = await fetch(`${API}/api/v1/config/profiles/${_editingProfileId}`, {
                method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
            });
        } else {
            res = await fetch(`${API}/api/v1/config/profiles`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
            });
        }
        if (res.ok) {
            showToast('配置已保存', 'success');
            hideProfileEditor();
            loadProfiles();
        } else { showToast('保存失败', 'error'); }
    } catch { showToast('保存失败', 'error'); }
}

async function testProfile() {
    const el = document.getElementById('profileTestResult');
    el.className = 'config-test-result loading';
    el.textContent = '⏳ 测试连接中...';

    // 如果是编辑已有的，先保存key再测试
    const pid = _editingProfileId;
    const newKey = document.getElementById('peditKey').value;
    if (pid && newKey) {
        await fetch(`${API}/api/v1/config/profiles/${pid}`, {
            method: 'PUT', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ api_key: newKey }),
        });
    }

    const targetId = pid || 'default';
    try {
        const res = await fetch(`${API}/api/v1/config/profiles/${targetId}/test`, { method: 'POST' });
        const data = await res.json();
        if (data.status === 'ok') {
            el.className = 'config-test-result success';
            el.textContent = data.message;
        } else {
            el.className = 'config-test-result error';
            el.textContent = data.message;
        }
    } catch (e) {
        el.className = 'config-test-result error';
        el.textContent = `请求失败: ${e.message}`;
    }
}

async function deleteProfile(pid) {
    if (!confirm('确定删除此配置?')) return;
    try {
        await fetch(`${API}/api/v1/config/profiles/${pid}`, { method: 'DELETE' });
        loadProfiles();
        showToast('已删除', 'info');
    } catch { showToast('删除失败', 'error'); }
}

// ==================== UI Utilities ====================
function toggleCollapsible(panelId, btn) {
    btn.classList.toggle('open');
    document.getElementById(panelId).classList.toggle('open');
}

function showToast(msg, type = 'info') {
    const c = document.getElementById('toastContainer');
    const t = document.createElement('div');
    t.className = `toast toast-${type}`;
    const icons = { success: '✅', error: '❌', info: 'ℹ️' };
    t.innerHTML = `<span>${icons[type] || 'ℹ️'}</span><span>${msg}</span>`;
    c.appendChild(t);
    setTimeout(() => t.remove(), 4000);
}

function formatNum(n) {
    if (!n) return '0';
    if (n >= 1000) return (n / 1000).toFixed(1) + 'k';
    return String(n);
}

function escapeHtml(t) { const d = document.createElement('div'); d.textContent = t; return d.innerHTML; }
