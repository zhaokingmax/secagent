/**
 * MITRE ATT&CK Enterprise Matrix v18.1 — 可视化组件
 * 14个战术列, 每个战术下挂常见技术
 * 默认蓝色, 触发的战术/技术标红
 */

const MITRE_TACTICS = [
    {
        id: "TA0043", name: "Reconnaissance", nameZh: "侦察",
        techniques: [
            { id: "T1595", name: "Active Scanning" },
            { id: "T1592", name: "Gather Victim Host Info" },
            { id: "T1589", name: "Gather Victim Identity Info" },
            { id: "T1590", name: "Gather Victim Network Info" },
            { id: "T1591", name: "Gather Victim Org Info" },
            { id: "T1598", name: "Phishing for Information" },
            { id: "T1597", name: "Search Closed Sources" },
            { id: "T1596", name: "Search Open Technical DBs" },
            { id: "T1593", name: "Search Open Websites" },
            { id: "T1594", name: "Search Victim-Owned Websites" },
        ]
    },
    {
        id: "TA0042", name: "Resource Development", nameZh: "资源开发",
        techniques: [
            { id: "T1650", name: "Acquire Access" },
            { id: "T1583", name: "Acquire Infrastructure" },
            { id: "T1586", name: "Compromise Accounts" },
            { id: "T1584", name: "Compromise Infrastructure" },
            { id: "T1587", name: "Develop Capabilities" },
            { id: "T1585", name: "Establish Accounts" },
            { id: "T1588", name: "Obtain Capabilities" },
            { id: "T1608", name: "Stage Capabilities" },
        ]
    },
    {
        id: "TA0001", name: "Initial Access", nameZh: "初始访问",
        techniques: [
            { id: "T1659", name: "Content Injection" },
            { id: "T1189", name: "Drive-by Compromise" },
            { id: "T1190", name: "Exploit Public-Facing App" },
            { id: "T1133", name: "External Remote Services" },
            { id: "T1200", name: "Hardware Additions" },
            { id: "T1566", name: "Phishing" },
            { id: "T1091", name: "Replication Through Media" },
            { id: "T1195", name: "Supply Chain Compromise" },
            { id: "T1199", name: "Trusted Relationship" },
            { id: "T1078", name: "Valid Accounts" },
        ]
    },
    {
        id: "TA0002", name: "Execution", nameZh: "执行",
        techniques: [
            { id: "T1651", name: "Cloud Admin Command" },
            { id: "T1059", name: "Command & Scripting" },
            { id: "T1609", name: "Container Admin Command" },
            { id: "T1610", name: "Deploy Container" },
            { id: "T1203", name: "Exploitation for Client Exec" },
            { id: "T1559", name: "Inter-Process Communication" },
            { id: "T1106", name: "Native API" },
            { id: "T1053", name: "Scheduled Task/Job" },
            { id: "T1648", name: "Serverless Execution" },
            { id: "T1129", name: "Shared Modules" },
            { id: "T1072", name: "Software Deployment Tools" },
            { id: "T1569", name: "System Services" },
            { id: "T1204", name: "User Execution" },
            { id: "T1047", name: "WMI" },
        ]
    },
    {
        id: "TA0003", name: "Persistence", nameZh: "持久化",
        techniques: [
            { id: "T1098", name: "Account Manipulation" },
            { id: "T1197", name: "BITS Jobs" },
            { id: "T1547", name: "Boot/Logon Autostart" },
            { id: "T1037", name: "Boot/Logon Init Scripts" },
            { id: "T1176", name: "Browser Extensions" },
            { id: "T1554", name: "Compromise Host Software" },
            { id: "T1136", name: "Create Account" },
            { id: "T1543", name: "Create/Modify System Process" },
            { id: "T1546", name: "Event Triggered Execution" },
            { id: "T1133", name: "External Remote Services" },
            { id: "T1574", name: "Hijack Execution Flow" },
            { id: "T1525", name: "Implant Internal Image" },
            { id: "T1556", name: "Modify Auth Process" },
            { id: "T1137", name: "Office Application Startup" },
            { id: "T1542", name: "Pre-OS Boot" },
            { id: "T1053", name: "Scheduled Task/Job" },
            { id: "T1505", name: "Server Software Component" },
            { id: "T1078", name: "Valid Accounts" },
        ]
    },
    {
        id: "TA0004", name: "Privilege Escalation", nameZh: "权限提升",
        techniques: [
            { id: "T1548", name: "Abuse Elevation Control" },
            { id: "T1134", name: "Access Token Manipulation" },
            { id: "T1547", name: "Boot/Logon Autostart" },
            { id: "T1037", name: "Boot/Logon Init Scripts" },
            { id: "T1543", name: "Create/Modify System Process" },
            { id: "T1484", name: "Domain/Tenant Policy Mod" },
            { id: "T1611", name: "Escape to Host" },
            { id: "T1546", name: "Event Triggered Execution" },
            { id: "T1068", name: "Exploitation for Priv Esc" },
            { id: "T1574", name: "Hijack Execution Flow" },
            { id: "T1055", name: "Process Injection" },
            { id: "T1053", name: "Scheduled Task/Job" },
            { id: "T1078", name: "Valid Accounts" },
        ]
    },
    {
        id: "TA0005", name: "Defense Evasion", nameZh: "防御绕过",
        techniques: [
            { id: "T1548", name: "Abuse Elevation Control" },
            { id: "T1134", name: "Access Token Manipulation" },
            { id: "T1197", name: "BITS Jobs" },
            { id: "T1140", name: "Deobfuscate/Decode" },
            { id: "T1006", name: "Direct Volume Access" },
            { id: "T1484", name: "Domain/Tenant Policy Mod" },
            { id: "T1480", name: "Execution Guardrails" },
            { id: "T1211", name: "Exploitation for Def Evasion" },
            { id: "T1222", name: "File/Dir Permissions Mod" },
            { id: "T1564", name: "Hide Artifacts" },
            { id: "T1574", name: "Hijack Execution Flow" },
            { id: "T1562", name: "Impair Defenses" },
            { id: "T1070", name: "Indicator Removal" },
            { id: "T1202", name: "Indirect Command Execution" },
            { id: "T1036", name: "Masquerading" },
            { id: "T1556", name: "Modify Auth Process" },
            { id: "T1578", name: "Modify Cloud Compute Infra" },
            { id: "T1112", name: "Modify Registry" },
            { id: "T1601", name: "Modify System Image" },
            { id: "T1027", name: "Obfuscated Files/Info" },
            { id: "T1542", name: "Pre-OS Boot" },
            { id: "T1055", name: "Process Injection" },
            { id: "T1207", name: "Rogue Domain Controller" },
            { id: "T1014", name: "Rootkit" },
            { id: "T1218", name: "System Binary Proxy Exec" },
            { id: "T1216", name: "System Script Proxy Exec" },
            { id: "T1221", name: "Template Injection" },
            { id: "T1205", name: "Traffic Signaling" },
            { id: "T1127", name: "Trusted Developer Utilities" },
            { id: "T1535", name: "Unused/Unsupported Cloud" },
            { id: "T1550", name: "Use Alternate Auth Material" },
            { id: "T1078", name: "Valid Accounts" },
            { id: "T1497", name: "Virtualization/Sandbox Evasion" },
            { id: "T1600", name: "Weaken Encryption" },
            { id: "T1220", name: "XSL Script Processing" },
        ]
    },
    {
        id: "TA0006", name: "Credential Access", nameZh: "凭证访问",
        techniques: [
            { id: "T1557", name: "Adversary-in-the-Middle" },
            { id: "T1110", name: "Brute Force" },
            { id: "T1555", name: "Credentials from Pwd Stores" },
            { id: "T1212", name: "Exploitation for Cred Access" },
            { id: "T1187", name: "Forced Authentication" },
            { id: "T1606", name: "Forge Web Credentials" },
            { id: "T1056", name: "Input Capture" },
            { id: "T1556", name: "Modify Auth Process" },
            { id: "T1111", name: "Multi-Factor Auth Intercept" },
            { id: "T1621", name: "Multi-Factor Auth Req Gen" },
            { id: "T1040", name: "Network Sniffing" },
            { id: "T1003", name: "OS Credential Dumping" },
            { id: "T1528", name: "Steal Application Access Token" },
            { id: "T1649", name: "Steal/Forge Auth Certificates" },
            { id: "T1558", name: "Steal/Forge Kerberos Tickets" },
            { id: "T1539", name: "Steal Web Session Cookie" },
            { id: "T1552", name: "Unsecured Credentials" },
        ]
    },
    {
        id: "TA0007", name: "Discovery", nameZh: "发现",
        techniques: [
            { id: "T1087", name: "Account Discovery" },
            { id: "T1010", name: "Application Window Discovery" },
            { id: "T1217", name: "Browser Information Discovery" },
            { id: "T1580", name: "Cloud Infrastructure Discovery" },
            { id: "T1538", name: "Cloud Service Dashboard" },
            { id: "T1526", name: "Cloud Service Discovery" },
            { id: "T1613", name: "Container/Resource Discovery" },
            { id: "T1622", name: "Debugger Evasion" },
            { id: "T1482", name: "Domain Trust Discovery" },
            { id: "T1083", name: "File and Directory Discovery" },
            { id: "T1615", name: "Group Policy Discovery" },
            { id: "T1654", name: "Log Enumeration" },
            { id: "T1046", name: "Network Service Discovery" },
            { id: "T1135", name: "Network Share Discovery" },
            { id: "T1040", name: "Network Sniffing" },
            { id: "T1201", name: "Password Policy Discovery" },
            { id: "T1120", name: "Peripheral Device Discovery" },
            { id: "T1069", name: "Permission Groups Discovery" },
            { id: "T1057", name: "Process Discovery" },
            { id: "T1012", name: "Query Registry" },
            { id: "T1018", name: "Remote System Discovery" },
            { id: "T1518", name: "Software Discovery" },
            { id: "T1082", name: "System Information Discovery" },
            { id: "T1016", name: "System Network Config Discovery" },
            { id: "T1049", name: "System Network Connections Discovery" },
            { id: "T1033", name: "System Owner/User Discovery" },
            { id: "T1007", name: "System Service Discovery" },
            { id: "T1124", name: "System Time Discovery" },
            { id: "T1497", name: "Virtualization/Sandbox Evasion" },
        ]
    },
    {
        id: "TA0008", name: "Lateral Movement", nameZh: "横向移动",
        techniques: [
            { id: "T1210", name: "Exploitation of Remote Services" },
            { id: "T1534", name: "Internal Spearphishing" },
            { id: "T1570", name: "Lateral Tool Transfer" },
            { id: "T1563", name: "Remote Service Session Hijack" },
            { id: "T1021", name: "Remote Services" },
            { id: "T1091", name: "Replication Through Media" },
            { id: "T1072", name: "Software Deployment Tools" },
            { id: "T1080", name: "Taint Shared Content" },
            { id: "T1550", name: "Use Alternate Auth Material" },
        ]
    },
    {
        id: "TA0009", name: "Collection", nameZh: "收集",
        techniques: [
            { id: "T1557", name: "Adversary-in-the-Middle" },
            { id: "T1560", name: "Archive Collected Data" },
            { id: "T1123", name: "Audio Capture" },
            { id: "T1119", name: "Automated Collection" },
            { id: "T1185", name: "Browser Session Hijacking" },
            { id: "T1115", name: "Clipboard Data" },
            { id: "T1530", name: "Data from Cloud Storage" },
            { id: "T1602", name: "Data from Config Repository" },
            { id: "T1213", name: "Data from Info Repositories" },
            { id: "T1005", name: "Data from Local System" },
            { id: "T1039", name: "Data from Network Shared Drive" },
            { id: "T1025", name: "Data from Removable Media" },
            { id: "T1074", name: "Data Staged" },
            { id: "T1114", name: "Email Collection" },
            { id: "T1056", name: "Input Capture" },
            { id: "T1113", name: "Screen Capture" },
            { id: "T1125", name: "Video Capture" },
        ]
    },
    {
        id: "TA0011", name: "Command and Control", nameZh: "命令与控制",
        techniques: [
            { id: "T1071", name: "Application Layer Protocol" },
            { id: "T1092", name: "Communication Through Media" },
            { id: "T1132", name: "Data Encoding" },
            { id: "T1001", name: "Data Obfuscation" },
            { id: "T1568", name: "Dynamic Resolution" },
            { id: "T1573", name: "Encrypted Channel" },
            { id: "T1008", name: "Fallback Channels" },
            { id: "T1105", name: "Ingress Tool Transfer" },
            { id: "T1104", name: "Multi-Stage Channels" },
            { id: "T1095", name: "Non-Application Layer Protocol" },
            { id: "T1571", name: "Non-Standard Port" },
            { id: "T1572", name: "Protocol Tunneling" },
            { id: "T1090", name: "Proxy" },
            { id: "T1219", name: "Remote Access Software" },
            { id: "T1205", name: "Traffic Signaling" },
            { id: "T1102", name: "Web Service" },
        ]
    },
    {
        id: "TA0010", name: "Exfiltration", nameZh: "数据渗出",
        techniques: [
            { id: "T1020", name: "Automated Exfiltration" },
            { id: "T1030", name: "Data Transfer Size Limits" },
            { id: "T1048", name: "Exfiltration Over Alt Protocol" },
            { id: "T1041", name: "Exfiltration Over C2 Channel" },
            { id: "T1011", name: "Exfiltration Over Other Medium" },
            { id: "T1052", name: "Exfiltration Over Physical" },
            { id: "T1567", name: "Exfiltration Over Web Service" },
            { id: "T1029", name: "Scheduled Transfer" },
            { id: "T1537", name: "Transfer Data to Cloud Account" },
        ]
    },
    {
        id: "TA0040", name: "Impact", nameZh: "影响",
        techniques: [
            { id: "T1531", name: "Account Access Removal" },
            { id: "T1485", name: "Data Destruction" },
            { id: "T1486", name: "Data Encrypted for Impact" },
            { id: "T1565", name: "Data Manipulation" },
            { id: "T1491", name: "Defacement" },
            { id: "T1561", name: "Disk Wipe" },
            { id: "T1499", name: "Endpoint Denial of Service" },
            { id: "T1495", name: "Firmware Corruption" },
            { id: "T1490", name: "Inhibit System Recovery" },
            { id: "T1498", name: "Network Denial of Service" },
            { id: "T1496", name: "Resource Hijacking" },
            { id: "T1489", name: "Service Stop" },
            { id: "T1529", name: "System Shutdown/Reboot" },
        ]
    },
];


/**
 * 渲染 MITRE ATT&CK 矩阵
 * - 未触发战术默认折叠，点击展开
 * - 未触发战术只显示ID，展开后显示完整信息
 * - 支持横向滚动
 * @param {string} containerId - 容器元素ID
 * @param {Array} triggered - 触发的 [{tactic_id, tactic_name, technique_id, technique_name}]
 */
function renderMitreMatrix(containerId, triggered = []) {
    const container = document.getElementById(containerId);
    if (!container) return;

    // 构建触发集合
    const triggeredTactics = new Set();
    const triggeredTechniques = new Set();
    (triggered || []).forEach(t => {
        if (t.tactic_id) triggeredTactics.add(t.tactic_id);
        if (t.technique_id) triggeredTechniques.add(t.technique_id);
        // 也支持不带.的格式 T1059004 → T1059.004
        if (t.technique_id && t.technique_id.includes('.')) {
            triggeredTechniques.add(t.technique_id.split('.')[0]);
        }
    });

    // 也从报告文本中提取
    const reportEl = document.getElementById('reportContent');
    if (reportEl) {
        const text = reportEl.textContent || '';
        (text.match(/T\d{4}(?:\.\d{3})?/g) || []).forEach(m => triggeredTechniques.add(m.split('.')[0]));
        (text.match(/TA\d{4}/g) || []).forEach(m => triggeredTactics.add(m));
    }

    let html = '<div class="mitre-header">';
    html += '<h3>🎯 MITRE ATT&CK Enterprise Matrix <span class="mitre-version">v18.1</span></h3>';
    html += `<div class="mitre-legend">
    <span class="legend-item"><span class="legend-dot normal"></span>未触发(点击展开)</span>
    <span class="legend-item"><span class="legend-dot triggered"></span>已触发</span>
    <span class="mitre-stats">${triggeredTactics.size} 战术 / ${triggeredTechniques.size} 技术 触发</span>
  </div>`;
    html += '</div>';

    html += '<div class="mitre-grid">';

    // 统计触发和未触发战术
    let triggeredCount = 0;
    let untriggeredCount = 0;
    MITRE_TACTICS.forEach(tactic => {
        if (triggeredTactics.has(tactic.id)) triggeredCount++;
        else untriggeredCount++;
    });

    // 保持原始战术排序，不改变位置
    const sortedTactics = MITRE_TACTICS;

    sortedTactics.forEach(tactic => {
        const isTriggered = triggeredTactics.has(tactic.id);
        const tacticClass = isTriggered ? 'mitre-tactic triggered' : 'mitre-tactic collapsed';
        const expandClass = isTriggered ? 'expanded' : '';

        html += `<div class="${tacticClass}" data-tactic-id="${tactic.id}">`;
        html += `<div class="tactic-header" onclick="toggleTactic(this)" title="${isTriggered ? '点击折叠' : '点击展开'}">`;
        html += `<div class="tactic-id">${tactic.id}</div>`;
        // 无论是触发还是未触发，都生成完整的名称，由外层容器的 collapsed 状态通过 CSS 来控制显示/隐藏
        html += `<div class="tactic-name">${tactic.name}</div>`;
        if (tactic.nameZh) {
            html += `<div class="tactic-name-zh">${tactic.nameZh}</div>`;
        }
        html += `<div class="expand-icon">${isTriggered ? '▼' : '▶'}</div>`;
        html += `</div>`;

        html += `<div class="technique-list ${expandClass}">`;
        tactic.techniques.forEach(tech => {
            const techTriggered = triggeredTechniques.has(tech.id);
            const techClass = techTriggered ? 'technique triggered' : 'technique';
            html += `<div class="${techClass}" title="${tech.id}: ${tech.name}">`;
            html += `<span class="tech-id">${tech.id}</span>`;
            // 触发或展开状态显示名称
            if (techTriggered || isTriggered) {
                html += `<span class="tech-name">${tech.name}</span>`;
            }
            html += `</div>`;
        });
        html += `</div></div>`;
    });

    html += '</div>';
    container.innerHTML = html;
}

/**
 * 点击战术头部切换展开/折叠状态
 */
function toggleTactic(headerEl) {
    const tacticEl = headerEl.parentElement;
    const isCollapsed = tacticEl.classList.contains('collapsed');

    if (!isCollapsed) {
        // 变为折叠状态
        tacticEl.classList.add('collapsed');
        const listEl = tacticEl.querySelector('.technique-list');
        if (listEl) listEl.classList.remove('expanded');
        const iconEl = tacticEl.querySelector('.expand-icon');
        if (iconEl) iconEl.textContent = '▶';
    } else {
        // 变为展开状态
        tacticEl.classList.remove('collapsed');
        const listEl = tacticEl.querySelector('.technique-list');
        if (listEl) listEl.classList.add('expanded');
        const iconEl = tacticEl.querySelector('.expand-icon');
        if (iconEl) iconEl.textContent = '▼';
    }
}
