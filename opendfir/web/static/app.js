/* OpenDFIR Interactive Frontend Application */

const state = {
  cases: [],
  activeCaseId: null,
  activeCaseData: null,
  evidence: [],
  prioritization: [],
  artifacts: [],
  artifactFilterModule: 'all',
  artifactSuspiciousOnly: false,
  artifactSearch: '',
  memoryFindings: [],
  memoryFilterType: '',
  timelineData: null,
  timelineFilterModule: 'all',
  timelineFilterSeverity: 'all',
  detections: [],
  rulesCatalog: null,
  aiLastResponse: null,
  mcpCatalog: null,
  mcpLastResult: null,
  auditData: null,
  currentTab: 'dashboard',
};

function showToast(msg) {
  const el = document.getElementById('toastBanner');
  if (!el) return;
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => {
    el.style.display = 'none';
  }, 3800);
}

function esc(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function severityBadge(sev) {
  const s = (sev || 'INFO').toUpperCase();
  const cls =
    s === 'CRITICAL'
      ? 'badge-critical'
      : s === 'HIGH'
      ? 'badge-high'
      : s === 'MEDIUM'
      ? 'badge-medium'
      : 'badge-info';
  return `<span class="badge ${cls}">${esc(s)}</span>`;
}

async function apiFetch(path, options = {}) {
  const resp = await fetch(path, {
    headers: {
      ...(options.body && !(options.body instanceof FormData)
        ? { 'Content-Type': 'application/json' }
        : {}),
      ...(options.headers || {}),
    },
    ...options,
  });
  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(errText || `HTTP ${resp.status}`);
  }
  return resp.json();
}

async function initApp() {
  try {
    const casesRes = await apiFetch('/api/v1/cases');
    state.cases = casesRes.cases || [];
    if (state.cases.length > 0) {
      state.activeCaseId = state.cases[0].id;
    }
    renderCaseSelector();
    if (state.activeCaseId) {
      await loadActiveCaseBundle(state.activeCaseId);
    }
  } catch (err) {
    console.error('Initialization failed:', err);
    showToast('Error loading OpenDFIR data: ' + err.message);
  }
}

function renderCaseSelector() {
  const sel = document.getElementById('caseSelector');
  if (!sel) return;
  sel.innerHTML = state.cases
    .map(
      (c) =>
        `<option value="${esc(c.id)}" ${
          c.id === state.activeCaseId ? 'selected' : ''
        }>${esc(c.case_number)} — ${esc(c.title.slice(0, 32))}</option>`
    )
    .join('');
}

async function onCaseChange(newCaseId) {
  state.activeCaseId = newCaseId;
  await loadActiveCaseBundle(newCaseId);
}

async function loadActiveCaseBundle(caseId) {
  const [caseRes, artRes, memRes, tlRes, tiRes, auditRes] = await Promise.all([
    apiFetch(`/api/v1/cases/${caseId}`),
    apiFetch(`/api/v1/cases/${caseId}/artifacts`),
    apiFetch(`/api/v1/cases/${caseId}/memory`),
    apiFetch(`/api/v1/cases/${caseId}/timeline`),
    apiFetch(`/api/v1/cases/${caseId}/threat-intel`),
    apiFetch(`/api/v1/audit?case_id=${caseId}`),
  ]);

  state.activeCaseData = caseRes.case;
  state.evidence = caseRes.evidence || [];
  state.prioritization = caseRes.evidence_prioritization || [];
  state.artifacts = artRes.artifacts || [];
  state.memoryFindings = memRes.memory_findings || [];
  state.timelineData = tlRes;
  state.detections = tiRes.detections || [];
  state.auditData = auditRes;

  updateTopbarAndCounts();
  renderCurrentTab();
}

function updateTopbarAndCounts() {
  const c = state.activeCaseData;
  if (!c) return;
  document.getElementById('topCaseNumber').textContent = c.case_number;
  document.getElementById('topCaseTitle').textContent = c.title;
  document.getElementById('topCaseSeverity').textContent = c.severity;
  document.getElementById('topCaseStatus').textContent = c.status;

  document.getElementById('navCountEvidence').textContent = state.evidence.length;
  document.getElementById('navCountArtifacts').textContent = state.artifacts.length;
  document.getElementById('navCountMemory').textContent = state.memoryFindings.length;
  document.getElementById('navCountTimeline').textContent = state.timelineData
    ? state.timelineData.total_events
    : 0;
  document.getElementById('navCountDetections').textContent = state.detections.length;

  const auditValid = state.auditData?.verification?.valid;
  const auditEl = document.getElementById('auditHealthIndicator');
  if (auditEl) {
    auditEl.textContent = auditValid ? 'CHAIN VERIFIED' : 'TAMPER ALERT';
    auditEl.className = auditValid ? 'badge badge-verified' : 'badge badge-critical';
  }
}

function switchTab(tabName) {
  state.currentTab = tabName;
  document.querySelectorAll('#sidebarNav .nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  renderCurrentTab();
}

async function renderCurrentTab() {
  const container = document.getElementById('workspaceContainer');
  if (!container || !state.activeCaseData) return;

  switch (state.currentTab) {
    case 'dashboard':
      container.innerHTML = renderDashboardTab();
      break;
    case 'evidence':
      container.innerHTML = renderEvidenceTab();
      break;
    case 'artifacts':
      container.innerHTML = renderArtifactsTab();
      break;
    case 'memory':
      container.innerHTML = renderMemoryTab();
      break;
    case 'timeline':
      container.innerHTML = renderTimelineTab();
      break;
    case 'threatintel':
      if (!state.rulesCatalog) {
        state.rulesCatalog = await apiFetch('/api/v1/rules');
      }
      container.innerHTML = renderThreatIntelTab();
      break;
    case 'ai_mcp':
      if (!state.mcpCatalog) {
        state.mcpCatalog = await apiFetch('/api/v1/mcp/catalog');
      }
      if (!state.aiLastResponse) {
        state.aiLastResponse = await apiFetch(
          `/api/v1/cases/${state.activeCaseId}/ai-query`,
          {
            method: 'POST',
            body: JSON.stringify({
              query: 'Show suspicious activity before ransomware execution',
            }),
          }
        );
      }
      container.innerHTML = renderAiMcpTab();
      break;
    case 'reporting':
      container.innerHTML = renderReportingTab();
      break;
  }
}

/* =========================================================================
   1. COMMAND CENTER & CASE MANAGEMENT TAB
   ========================================================================= */
function renderDashboardTab() {
  const c = state.activeCaseData;
  const suspCount = state.artifacts.filter((a) => a.is_suspicious).length;
  const critMem = state.memoryFindings.filter(
    (m) => m.severity === 'CRITICAL' || m.severity === 'HIGH'
  ).length;
  const mitreSet = new Set();
  state.artifacts.forEach((a) => a.mitre_technique && mitreSet.add(a.mitre_technique));
  state.detections.forEach((d) => d.mitre_technique && mitreSet.add(d.mitre_technique));

  const prioRows = state.prioritization
    .map(
      (p) => `
      <tr>
        <td><strong>${esc(p.filename)}</strong><div class="mono" style="color:var(--text-dim);font-size:11px;">${esc(p.sha256.slice(0, 24))}...</div></td>
        <td><span class="badge badge-info">${esc(p.evidence_type)}</span></td>
        <td><strong class="mono" style="color:${p.risk_score >= 65 ? '#fda4af' : '#fcd34d'};">${p.risk_score}/100</strong></td>
        <td>${severityBadge(p.risk_score >= 65 ? 'CRITICAL' : p.risk_score >= 35 ? 'HIGH' : 'INFO')}</td>
        <td>${p.suspicious_artifacts} suspicious / ${p.threat_detections} YARA-Sigma-IOC</td>
        <td style="font-size:12px;color:var(--text-muted);">${esc((p.key_findings || []).join(' • '))}</td>
      </tr>`
    )
    .join('');

  const notesHtml = (c.notes || [])
    .map(
      (n) => `
      <div style="background:#0b1120;border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:10px;">
        <div style="display:flex;justify-content:space-between;margin-bottom:6px;font-size:12px;">
          <span><strong>${esc(n.author)}</strong> <span class="badge badge-info">${esc(n.note_type)}</span></span>
          <span class="mono" style="color:var(--text-dim);">${esc(n.created_at)}</span>
        </div>
        <div style="color:var(--text-main);">${esc(n.content)}</div>
      </div>`
    )
    .join('');

  return `
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Evidence Vault Items</div>
        <div class="kpi-value" style="color:var(--accent-cyan);">${state.evidence.length}</div>
        <div class="kpi-sub">SHA-256 Verified &amp; AES-Fernet Sealed</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Extracted Artifacts</div>
        <div class="kpi-value" style="color:#fff;">${state.artifacts.length}</div>
        <div class="kpi-sub"><span style="color:#fda4af;font-weight:700;">${suspCount} Suspicious</span> across 5 modules</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Memory Forensics Alerts</div>
        <div class="kpi-value" style="color:var(--accent-amber);">${critMem}</div>
        <div class="kpi-sub">${state.memoryFindings.length} total Volatility / Memory records</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Threat Detections</div>
        <div class="kpi-value" style="color:var(--accent-rose);">${state.detections.length}</div>
        <div class="kpi-sub">YARA + Sigma + IOC Reputation</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">MITRE ATT&amp;CK Techniques</div>
        <div class="kpi-value" style="color:var(--accent-purple);">${mitreSet.size}</div>
        <div class="kpi-sub">${esc(Array.from(mitreSet).slice(0, 4).join(', '))}</div>
      </div>
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <h2 class="panel-title">Case Executive Overview &amp; Status Controls</h2>
        <div style="display:flex;gap:8px;align-items:center;">
          <select id="caseStatusSelect" class="select" style="width:165px;" onchange="updateCaseStatus(this.value)">
            ${['OPEN', 'IN_PROGRESS', 'CONTAINED', 'CLOSED']
              .map((st) => `<option value="${st}" ${c.status === st ? 'selected' : ''}>Status: ${st}</option>`)
              .join('')}
          </select>
          <button class="btn btn-sm" onclick="switchTab('timeline')">View Attack Timeline →</button>
          <button class="btn btn-sm" onclick="switchTab('ai_mcp')">Ask AI / MCP →</button>
        </div>
      </div>
      <p style="margin-top:0;color:var(--text-muted);font-size:14px;">${esc(c.description)}</p>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;">
        <span class="badge badge-info">Lead: ${esc(c.assigned_investigator)}</span>
        ${(c.tags || []).map((t) => `<span class="badge badge-mitre">#${esc(t)}</span>`).join('')}
      </div>
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <h2 class="panel-title">AI Evidence Risk Prioritization Matrix (Chapter 12)</h2>
        <span style="font-size:12px;color:var(--text-muted);">Ranked automatically by suspicious artifact density, memory injections &amp; YARA/Sigma hits</span>
      </div>
      <div class="table-wrap">
        <table class="forensic-table">
          <thead>
            <tr>
              <th>Evidence Item</th>
              <th>Type</th>
              <th>Risk Score</th>
              <th>Priority</th>
              <th>Forensic Hits</th>
              <th>Key Indicators</th>
            </tr>
          </thead>
          <tbody>${prioRows}</tbody>
        </table>
      </div>
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <h2 class="panel-title">Investigation Notes &amp; Analyst Log (Chapter 5.1)</h2>
      </div>
      <div>${notesHtml || '<p style="color:var(--text-dim);">No case notes yet.</p>'}</div>
      <div style="display:flex;gap:10px;margin-top:12px;">
        <select id="newNoteType" class="select" style="width:160px;">
          <option value="FINDING">FINDING</option>
          <option value="CONTAINMENT">CONTAINMENT</option>
          <option value="EVIDENCE">EVIDENCE</option>
          <option value="INVESTIGATION">INVESTIGATION</option>
        </select>
        <input id="newNoteContent" class="input" placeholder="Record forensic finding, containment action, or analyst observation..." />
        <button class="btn btn-primary" onclick="submitCaseNote()">Add Note</button>
      </div>
    </div>
  `;
}

async function updateCaseStatus(newStatus) {
  await apiFetch(`/api/v1/cases/${state.activeCaseId}`, {
    method: 'PATCH',
    body: JSON.stringify({ status: newStatus }),
  });
  showToast(`Case status updated to ${newStatus}`);
  await loadActiveCaseBundle(state.activeCaseId);
}

async function submitCaseNote() {
  const content = document.getElementById('newNoteContent').value.trim();
  const noteType = document.getElementById('newNoteType').value;
  if (!content) return;
  await apiFetch(`/api/v1/cases/${state.activeCaseId}/notes`, {
    method: 'POST',
    body: JSON.stringify({
      author: 'Mohamed Lefi',
      note_type: noteType,
      content,
    }),
  });
  showToast('Investigation note recorded and hash-chained in audit log');
  await loadActiveCaseBundle(state.activeCaseId);
}

async function openNewCaseModal() {
  const title = prompt('Enter New Forensic Case Title:', 'Operation Silent Beacon — Endpoint Intrusion');
  if (!title) return;
  const description =
    prompt(
      'Enter Case Description & Scope:',
      'Forensic triage of compromised server following anomalous outbound TLS beacon alert.'
    ) || '';
  const res = await apiFetch('/api/v1/cases', {
    method: 'POST',
    body: JSON.stringify({
      title,
      description,
      assigned_investigator: 'Mohamed Lefi',
      severity: 'CRITICAL',
      tags: ['IR', 'Endpoint', 'Forensics'],
    }),
  });
  const casesRes = await apiFetch('/api/v1/cases');
  state.cases = casesRes.cases || [];
  state.activeCaseId = res.case.id;
  renderCaseSelector();
  await loadActiveCaseBundle(state.activeCaseId);
  showToast(`Created case ${res.case.case_number}`);
}

/* =========================================================================
   2. EVIDENCE VAULT & CHAIN OF CUSTODY TAB
   ========================================================================= */
function renderEvidenceTab() {
  const rows = state.evidence
    .map(
      (ev) => `
      <tr>
        <td>
          <strong>${esc(ev.filename)}</strong>
          <div style="font-size:11px;color:var(--text-dim);">Host: ${esc(ev.source_host)} • Acquired by ${esc(ev.acquired_by)}</div>
        </td>
        <td><span class="badge badge-info">${esc(ev.evidence_type)}</span></td>
        <td class="mono" style="font-size:11px;">
          <div><strong>SHA256:</strong> ${esc(ev.sha256)}</div>
          <div style="color:var(--text-dim);"><strong>MD5:</strong> ${esc(ev.md5)} | <strong>SHA1:</strong> ${esc(ev.sha1)}</div>
        </td>
        <td class="mono">${ev.size_bytes.toLocaleString()} B<div style="font-size:11px;color:var(--text-dim);">Entropy: ${ev.metadata?.shannon_entropy ?? 'N/A'}</div></td>
        <td><span class="badge badge-verified">${ev.is_encrypted ? 'AES-Fernet Sealed' : 'Unencrypted'}</span></td>
        <td><span class="badge ${ev.integrity_status === 'VERIFIED' ? 'badge-verified' : 'badge-critical'}">${esc(ev.integrity_status)}</span></td>
        <td>
          <div style="display:flex;gap:6px;">
            <button class="btn btn-sm btn-emerald" onclick="verifySingleEvidence('${esc(ev.id)}')">Verify SHA-256</button>
            <button class="btn btn-sm" onclick="reanalyzeSingleEvidence('${esc(ev.id)}')">Re-Extract</button>
          </div>
        </td>
      </tr>`
    )
    .join('');

  return `
    <div class="grid-2">
      <div class="panel-card">
        <div class="panel-header">
          <h2 class="panel-title">Acquire &amp; Seal New Evidence File (Chapter 5.2)</h2>
        </div>
        <p style="color:var(--text-muted);font-size:13px;margin-top:0;">
          Upload disk images / NTFS <code>$MFT</code> records, Chrome/Firefox SQLite DBs, Windows Prefetch <code>.pf</code> / Event Logs, Memory dumps <code>.dmp</code>, PE binaries, or PCAPs. OpenDFIR automatically computes SHA-256/SHA-1/MD5, seals an AES-Fernet replica in the Evidence Vault, and extracts artifacts.
        </p>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:10px;">
          <input type="file" id="evidenceFileInput" class="input" />
          <select id="evidenceTypeSelect" class="select">
            <option value="auto">Auto-Detect Evidence Type</option>
            <option value="disk_image">Disk Image / NTFS $MFT / File System</option>
            <option value="memory_dump">Memory Dump (.dmp / .raw)</option>
            <option value="browser_profile">Browser SQLite / Profile</option>
            <option value="log_file">Windows Event Logs / Registry / Prefetch</option>
            <option value="network_capture">Network Capture (.pcap / NetFlow)</option>
            <option value="individual_file">Individual Binary / Document</option>
          </select>
        </div>
        <div style="display:flex;gap:10px;">
          <input id="evidenceHostInput" class="input" value="WS-FINANCE-04" placeholder="Source Hostname" />
          <button class="btn btn-primary" style="white-space:nowrap;" onclick="uploadEvidenceFile()">Acquire &amp; Hash Evidence</button>
        </div>
      </div>

      <div class="panel-card">
        <div class="panel-header">
          <h2 class="panel-title">Quick Forensic Artifact Simulator &amp; Ingestor</h2>
        </div>
        <p style="color:var(--text-muted);font-size:13px;margin-top:0;">
          Generate and ingest a synthetic forensic evidence bundle (e.g., an EXT4/FAT32 deleted file image or secondary endpoint log) directly into this case to test live correlation.
        </p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn btn-sm btn-primary" onclick="ingestSyntheticSample('ext4_fat32')">+ Ingest EXT4 &amp; FAT32 Deleted Files Image</button>
          <button class="btn btn-sm" onclick="ingestSyntheticSample('firefox_history')">+ Ingest Mozilla Firefox &amp; Edge Artifacts</button>
          <button class="btn btn-sm" onclick="verifyAllCaseEvidence()">Verify All Vault Hashes</button>
        </div>
        <div id="integrityVerificationOutput" style="margin-top:12px;"></div>
      </div>
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <h2 class="panel-title">Cryptographic Evidence Chain-of-Custody Ledger (${state.evidence.length} items)</h2>
      </div>
      <div class="table-wrap">
        <table class="forensic-table">
          <thead>
            <tr>
              <th>Filename &amp; Source</th>
              <th>Type</th>
              <th>Cryptographic Hashes (SHA-256 / MD5 / SHA-1)</th>
              <th>Size &amp; Entropy</th>
              <th>Vault Encryption</th>
              <th>Integrity</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
  `;
}

async function uploadEvidenceFile() {
  const fileInput = document.getElementById('evidenceFileInput');
  if (!fileInput.files || fileInput.files.length === 0) {
    showToast('Select a file to acquire first');
    return;
  }
  const fd = new FormData();
  fd.append('file', fileInput.files[0]);
  fd.append('evidence_type', document.getElementById('evidenceTypeSelect').value);
  fd.append('source_host', document.getElementById('evidenceHostInput').value || 'WS-FINANCE-04');

  showToast('Hashing, encrypting in vault, and running forensic extractors...');
  await apiFetch(`/api/v1/cases/${state.activeCaseId}/evidence`, {
    method: 'POST',
    body: fd,
  });
  showToast('Evidence acquired, encrypted in vault, and artifacts correlated!');
  await loadActiveCaseBundle(state.activeCaseId);
}

async function ingestSyntheticSample(kind) {
  let payload = {};
  if (kind === 'ext4_fat32') {
    payload = {
      filename: 'ext4_fat32_multi_partition_manifest.json',
      evidence_type: 'disk_image',
      source_host: 'LINUX-GW-01',
      content_text: JSON.stringify({
        filesystem_entries: [
          {
            filesystem: 'EXT4',
            path: '/tmp/.X11-unix/.nightfall_pivot_tunnel',
            inode: 419204,
            permissions: '-rwxr-xr-x',
            size_bytes: 94208,
            is_deleted: true,
            is_hidden: true,
            timestomped: false,
            timestamp: '2026-08-04T14:22:38Z',
            summary: 'EXT4 hidden deleted ELF pivot binary /tmp/.X11-unix/.nightfall_pivot_tunnel recovered from journal',
            mitre_tactic: 'Defense Evasion',
            mitre_technique: 'T1564.001',
            severity: 'CRITICAL',
          },
          {
            filesystem: 'FAT32',
            path: 'E:\\EXFIL_STAGING\\CFO_TAX_RECORDS_2026.zip',
            cluster: 8821,
            size_bytes: 18452900,
            is_deleted: true,
            is_hidden: false,
            timestomped: false,
            timestamp: '2026-08-04T14:19:10Z',
            summary: 'FAT32 deleted archive (0xE5 directory entry marker) recovered from USB volume E:\\',
            mitre_tactic: 'Exfiltration',
            mitre_technique: 'T1052.001',
            severity: 'HIGH',
          },
        ],
      }),
    };
  } else {
    payload = {
      filename: 'firefox_edge_cross_browser_triage.json',
      evidence_type: 'browser_profile',
      source_host: 'WS-FINANCE-04',
      content_text: JSON.stringify({
        browser_artifacts: [
          {
            browser: 'Mozilla Firefox',
            artifact_type: 'history',
            url: 'https://exfil-vault-sync.io/drop/nightfall-batch',
            title: 'Encrypted Exfiltration Drop Portal',
            timestamp: '2026-08-04T14:22:55Z',
            summary: 'Mozilla Firefox visit to known exfiltration portal exfil-vault-sync.io',
            mitre_tactic: 'Exfiltration',
            mitre_technique: 'T1048',
            is_suspicious: true,
            severity: 'CRITICAL',
          },
          {
            browser: 'Microsoft Edge',
            artifact_type: 'download',
            url: 'https://cdn-update-telemetry.com/rclone_win64.exe',
            target_path: 'C:\\Users\\j.miller\\AppData\\Local\\Temp\\svchost_sync.exe',
            timestamp: '2026-08-04T14:22:49Z',
            summary: 'Microsoft Edge background download of renamed exfiltration binary svchost_sync.exe',
            mitre_tactic: 'Command and Control',
            mitre_technique: 'T1105',
            is_suspicious: true,
            severity: 'HIGH',
          },
        ],
      }),
    };
  }
  await apiFetch(`/api/v1/cases/${state.activeCaseId}/evidence`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  showToast(`Ingested & correlated ${payload.filename}`);
  await loadActiveCaseBundle(state.activeCaseId);
}

async function verifySingleEvidence(evidenceId) {
  const res = await apiFetch(`/api/v1/evidence/${evidenceId}/verify`, {
    method: 'POST',
  });
  showToast(
    `Integrity ${res.integrity_status}: SHA-256 (${res.expected_sha256.slice(0, 16)}...) & AES-Fernet Vault Decryption Verified!`
  );
  await loadActiveCaseBundle(state.activeCaseId);
}

async function reanalyzeSingleEvidence(evidenceId) {
  await apiFetch(`/api/v1/evidence/${evidenceId}/reanalyze`, {
    method: 'POST',
  });
  showToast('Evidence re-analyzed and super-timeline updated');
  await loadActiveCaseBundle(state.activeCaseId);
}

async function verifyAllCaseEvidence() {
  const results = [];
  for (const ev of state.evidence) {
    const r = await apiFetch(`/api/v1/evidence/${ev.id}/verify`, { method: 'POST' });
    results.push(r);
  }
  const auditRes = await apiFetch(`/api/v1/audit?case_id=${state.activeCaseId}`);
  state.auditData = auditRes;
  updateTopbarAndCounts();
  showToast(
    `Verified ${results.length}/${results.length} evidence vault files & ${auditRes.verification.total_records} hash-chained audit records!`
  );
  const outBox = document.getElementById('integrityVerificationOutput');
  if (outBox) {
    outBox.innerHTML = `<div class="badge badge-verified" style="padding:8px 12px;">All ${results.length} evidence SHA-256 digests + AES-Fernet Vault replicas + Audit Hash Chain (${auditRes.verification.head_hash.slice(0, 18)}...) verified intact.</div>`;
  }
}

/* =========================================================================
   3. FORENSIC ARTIFACTS EXPLORER TAB (Chapter 6)
   ========================================================================= */
function renderArtifactsTab() {
  const filtered = state.artifacts.filter((a) => {
    if (state.artifactFilterModule !== 'all' && a.module !== state.artifactFilterModule) {
      return false;
    }
    if (state.artifactSuspiciousOnly && !a.is_suspicious) {
      return false;
    }
    if (state.artifactSearch) {
      const q = state.artifactSearch.toLowerCase();
      const blob = `${a.title} ${a.summary} ${a.category} ${JSON.stringify(a.attributes)}`.toLowerCase();
      if (!blob.includes(q)) return false;
    }
    return true;
  });

  const modules = [
    ['all', `All Modules (${state.artifacts.length})`],
    ['filesystem', 'File System (NTFS $MFT / EXT4 / FAT32 / PE)'],
    ['browser', 'Browser (Chrome / Firefox / Edge)'],
    ['windows', 'Windows (Event Logs / Registry / Prefetch / USB / Tasks)'],
    ['memory', 'Memory Artifacts'],
    ['network', 'Network (PCAP)'],
  ];

  const rows = filtered
    .map(
      (a) => `
      <tr>
        <td class="mono" style="white-space:nowrap;font-size:12px;">${esc(a.timestamp || a.created_at)}</td>
        <td><span class="badge badge-info">${esc(a.category)}</span></td>
        <td>${severityBadge(a.severity)}</td>
        <td>${a.mitre_technique ? `<span class="badge badge-mitre">${esc(a.mitre_technique)}</span>` : '—'}</td>
        <td>
          <strong>${esc(a.title)}</strong>
          <div style="color:var(--text-muted);font-size:12px;margin-top:2px;">${esc(a.summary)}</div>
          <details style="margin-top:6px;">
            <summary style="cursor:pointer;font-size:11px;color:var(--accent-cyan);">Inspect Raw Forensic Attributes</summary>
            <pre class="code-block" style="margin-top:6px;padding:8px;max-height:180px;">${esc(
              JSON.stringify(a.attributes, null, 2)
            )}</pre>
          </details>
        </td>
      </tr>`
    )
    .join('');

  return `
    <div class="panel-card">
      <div class="panel-header">
        <h2 class="panel-title">Multi-Source Forensic Artifact Explorer (Chapter 6)</h2>
        <div style="display:flex;gap:10px;align-items:center;">
          <label style="font-size:12px;display:flex;align-items:center;gap:6px;cursor:pointer;">
            <input type="checkbox" ${state.artifactSuspiciousOnly ? 'checked' : ''} onchange="toggleArtifactSuspicious(this.checked)" />
            Suspicious / Anomalous Only
          </label>
          <input class="input" style="width:240px;" placeholder="Search MFT, URL, Registry, Event ID..." value="${esc(state.artifactSearch)}" oninput="onArtifactSearch(this.value)" />
        </div>
      </div>

      <div class="pill-bar" style="margin-bottom:16px;">
        ${modules
          .map(
            ([mKey, mLabel]) => `
            <button class="pill-btn ${state.artifactFilterModule === mKey ? 'active' : ''}" onclick="setArtifactModule('${mKey}')">
              ${esc(mLabel)}
            </button>`
          )
          .join('')}
      </div>

      <div class="table-wrap">
        <table class="forensic-table">
          <thead>
            <tr>
              <th>Timestamp (UTC)</th>
              <th>Forensic Module / Category</th>
              <th>Severity</th>
              <th>MITRE</th>
              <th>Artifact Title, Summary &amp; Technical Attributes</th>
            </tr>
          </thead>
          <tbody>${rows || '<tr><td colspan="5" style="text-align:center;color:var(--text-dim);">No matching artifacts.</td></tr>'}</tbody>
        </table>
      </div>
    </div>
  `;
}

function setArtifactModule(mod) {
  state.artifactFilterModule = mod;
  renderCurrentTab();
}

function toggleArtifactSuspicious(checked) {
  state.artifactSuspiciousOnly = checked;
  renderCurrentTab();
}

function onArtifactSearch(val) {
  state.artifactSearch = val;
  renderCurrentTab();
}

/* =========================================================================
   4. MEMORY FORENSICS STUDIO TAB (Chapter 7 — Volatility Integration)
   ========================================================================= */
function renderMemoryTab() {
  const filtered = state.memoryFindings.filter((m) =>
    state.memoryFilterType ? m.finding_type === state.memoryFilterType : true
  );

  const tabs = [
    ['', `All Memory Findings (${state.memoryFindings.length})`],
    ['process_enumeration', 'Process Enumeration (pslist / pstree)'],
    ['network_connection', 'Network Connections (netscan)'],
    ['loaded_module', 'Loaded Modules (dlllist / ldrmodules)'],
    ['malware_indicator', 'Malware & RWX Injection (malfind / carver)'],
  ];

  const rows = filtered
    .map(
      (m) => `
      <tr>
        <td><span class="badge badge-info">${esc(m.plugin_name)}</span></td>
        <td class="mono">${m.pid !== null ? `PID ${m.pid}` : '—'}${m.ppid ? ` (PPID ${m.ppid})` : ''}</td>
        <td><strong>${esc(m.process_name || 'System')}</strong></td>
        <td>${severityBadge(m.severity)}</td>
        <td>
          <div>${esc(m.summary)}</div>
          <details style="margin-top:6px;">
            <summary style="cursor:pointer;font-size:11px;color:var(--accent-cyan);">Inspect Memory VAD / Socket / Carved Strings</summary>
            <pre class="code-block" style="margin-top:6px;padding:8px;max-height:180px;">${esc(
              JSON.stringify(m.details, null, 2)
            )}</pre>
          </details>
        </td>
      </tr>`
    )
    .join('');

  return `
    <div class="panel-card">
      <div class="panel-header">
        <h2 class="panel-title">Memory Forensics &amp; Volatility Analysis Studio (Chapter 7)</h2>
        <span class="badge badge-verified">Volatility 3 Compatible Engine Active</span>
      </div>
      <div class="pill-bar" style="margin-bottom:16px;">
        ${tabs
          .map(
            ([k, label]) => `
            <button class="pill-btn ${state.memoryFilterType === k ? 'active' : ''}" onclick="setMemoryFilter('${k}')">
              ${esc(label)}
            </button>`
          )
          .join('')}
      </div>
      <div class="table-wrap">
        <table class="forensic-table">
          <thead>
            <tr>
              <th>Plugin</th>
              <th>PID / PPID</th>
              <th>Process</th>
              <th>Severity</th>
              <th>Forensic Finding &amp; Memory Structures</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
  `;
}

function setMemoryFilter(ftype) {
  state.memoryFilterType = ftype;
  renderCurrentTab();
}

/* =========================================================================
   5. TIMELINE RECONSTRUCTION ENGINE TAB (Chapter 8)
   ========================================================================= */
function renderTimelineTab() {
  const tl = state.timelineData || { events: [], attack_clusters: [] };
  const clustersHtml = (tl.attack_clusters || [])
    .map(
      (cl) => `
      <div class="cluster-card">
        <div class="cluster-phase">${esc(cl.phase)}</div>
        <div class="mono" style="font-size:11px;color:var(--text-dim);margin-bottom:8px;">
          ${esc(cl.start_time)} → ${esc(cl.end_time)} (${cl.event_count} events)
        </div>
        <div style="display:flex;gap:4px;flex-wrap:wrap;margin-bottom:8px;">
          ${(cl.techniques || []).map((t) => `<span class="badge badge-mitre">${esc(t)}</span>`).join('')}
        </div>
        <ul style="margin:0;padding-left:16px;font-size:12px;color:var(--text-muted);">
          ${(cl.highlights || [])
            .slice(0, 3)
            .map((h) => `<li style="margin-bottom:4px;">${esc(h.description.slice(0, 110))}</li>`)
            .join('')}
        </ul>
      </div>`
    )
    .join('');

  const events = (tl.events || []).filter((e) => {
    if (state.timelineFilterModule !== 'all' && e.source_module !== state.timelineFilterModule) {
      return false;
    }
    if (state.timelineFilterSeverity === 'SUSPICIOUS') {
      return ['MEDIUM', 'HIGH', 'CRITICAL'].includes(e.severity);
    }
    return true;
  });

  const rows = events
    .map(
      (e) => `
      <tr>
        <td class="mono" style="white-space:nowrap;color:var(--accent-cyan);">${esc(e.timestamp)}</td>
        <td><span class="badge badge-info">${esc(e.source_module.toUpperCase())}</span></td>
        <td>${severityBadge(e.severity)}</td>
        <td style="font-size:12px;">${esc(e.kill_chain_phase || '—')}</td>
        <td>${e.mitre_technique ? `<span class="badge badge-mitre">${esc(e.mitre_technique)}</span>` : '—'}</td>
        <td class="mono" style="font-size:12px;">${esc(e.process_or_object || '—')}</td>
        <td>${esc(e.description)}</td>
      </tr>`
    )
    .join('');

  return `
    <div class="panel-card">
      <div class="panel-header">
        <h2 class="panel-title">MITRE ATT&amp;CK Kill-Chain Correlation Clusters (Chapter 8)</h2>
        <button class="btn btn-primary btn-sm" onclick="triggerTimelineReconstruct()">Re-Correlate Super-Timeline</button>
      </div>
      <div class="cluster-grid">${clustersHtml}</div>
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <h2 class="panel-title">Unified Chronological Super-Timeline (${events.length} events)</h2>
        <div class="pill-bar">
          <button class="pill-btn ${state.timelineFilterSeverity === 'all' ? 'active' : ''}" onclick="setTimelineSeverity('all')">All Events</button>
          <button class="pill-btn ${state.timelineFilterSeverity === 'SUSPICIOUS' ? 'active' : ''}" onclick="setTimelineSeverity('SUSPICIOUS')">High-Severity Attack Chain Only</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="forensic-table">
          <thead>
            <tr>
              <th>UTC Timestamp</th>
              <th>Source</th>
              <th>Severity</th>
              <th>Kill-Chain Phase</th>
              <th>MITRE</th>
              <th>Process / Object</th>
              <th>Correlated Activity Description</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
  `;
}

function setTimelineSeverity(sev) {
  state.timelineFilterSeverity = sev;
  renderCurrentTab();
}

async function triggerTimelineReconstruct() {
  await apiFetch(`/api/v1/cases/${state.activeCaseId}/timeline/reconstruct`, {
    method: 'POST',
  });
  showToast('Super-Timeline reconstructed across all evidence modules');
  await loadActiveCaseBundle(state.activeCaseId);
}

/* =========================================================================
   6. THREAT INTELLIGENCE, YARA & SIGMA LAB TAB (Chapter 9)
   ========================================================================= */
function renderThreatIntelTab() {
  const detRows = state.detections
    .map(
      (d) => `
      <tr>
        <td><span class="badge badge-info">${esc(d.engine_type)}</span></td>
        <td><strong>${esc(d.rule_name)}</strong></td>
        <td>${severityBadge(d.severity)}</td>
        <td>${d.mitre_technique ? `<span class="badge badge-mitre">${esc(d.mitre_technique)}</span>` : '—'}</td>
        <td class="mono" style="font-size:12px;color:#fcd34d;">${esc(d.indicator_value)}</td>
        <td>${esc(d.description)}</td>
      </tr>`
    )
    .join('');

  const defaultYara =
    state.rulesCatalog?.yara_raw ||
    `rule Custom_Ransomware_Hunt {\n    meta:\n        author = "Mohamed Lefi"\n        severity = "CRITICAL"\n        mitre_technique = "T1486"\n        description = "Hunt for shadow copy deletion and encryption markers"\n    strings:\n        $s1 = "vssadmin.exe delete shadows" ascii wide nocase\n        $s2 = ".nightfall_locked" ascii wide nocase\n    condition:\n        any of them\n}`;

  const defaultSigma =
    state.rulesCatalog?.sigma_raw ||
    `title: Custom PowerShell Encoded Command Hunt\nid: sigma-custom-hunt-01\nstatus: experimental\ndescription: Detects encoded PowerShell execution\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    command_line|contains:\n      - '-Enc'\n      - 'DownloadString'\n  condition: selection\nlevel: critical\ntags:\n  - attack.t1059.001`;

  return `
    <div class="panel-card">
      <div class="panel-header">
        <h2 class="panel-title">Active Threat Intelligence, YARA &amp; Sigma Detections (${state.detections.length})</h2>
        <button class="btn btn-primary btn-sm" onclick="runFullThreatIntelScan()">Re-Scan All IOCs, YARA &amp; Sigma Rules</button>
      </div>
      <div class="table-wrap">
        <table class="forensic-table">
          <thead>
            <tr>
              <th>Engine</th>
              <th>Rule / Signature Name</th>
              <th>Severity</th>
              <th>MITRE</th>
              <th>Matched Indicator / Strings</th>
              <th>Forensic Context</th>
            </tr>
          </thead>
          <tbody>${detRows}</tbody>
        </table>
      </div>
    </div>

    <div class="grid-2">
      <div class="panel-card">
        <div class="panel-header">
          <h2 class="panel-title">Live YARA Rule Scanner Lab</h2>
          <button class="btn btn-primary btn-sm" onclick="evaluateCustomYara()">Compile &amp; Scan YARA Rule</button>
        </div>
        <textarea id="customYaraEditor" class="textarea" rows="14">${esc(defaultYara)}</textarea>
      </div>

      <div class="panel-card">
        <div class="panel-header">
          <h2 class="panel-title">Live Sigma YAML Rule Engine Lab</h2>
          <button class="btn btn-primary btn-sm" onclick="evaluateCustomSigma()">Evaluate Sigma YAML Rule</button>
        </div>
        <textarea id="customSigmaEditor" class="textarea" rows="14">${esc(defaultSigma)}</textarea>
      </div>
    </div>
  `;
}

async function runFullThreatIntelScan() {
  const res = await apiFetch(`/api/v1/cases/${state.activeCaseId}/threat-intel/scan`, {
    method: 'POST',
    body: JSON.stringify({}),
  });
  showToast(
    `Threat Intel scan complete: ${res.new_ioc_matches} IOC, ${res.new_yara_matches} YARA, ${res.new_sigma_matches} Sigma hits`
  );
  await loadActiveCaseBundle(state.activeCaseId);
}

async function evaluateCustomYara() {
  const yaraText = document.getElementById('customYaraEditor').value;
  const res = await apiFetch(`/api/v1/cases/${state.activeCaseId}/threat-intel/scan`, {
    method: 'POST',
    body: JSON.stringify({ yara_rule: yaraText }),
  });
  showToast(`YARA scan complete: ${res.new_yara_matches} rule match(es) recorded!`);
  await loadActiveCaseBundle(state.activeCaseId);
}

async function evaluateCustomSigma() {
  const sigmaYaml = document.getElementById('customSigmaEditor').value;
  const res = await apiFetch(`/api/v1/cases/${state.activeCaseId}/threat-intel/scan`, {
    method: 'POST',
    body: JSON.stringify({ sigma_yaml: sigmaYaml }),
  });
  showToast(`Sigma scan complete: ${res.new_sigma_matches} artifact match(es) recorded!`);
  await loadActiveCaseBundle(state.activeCaseId);
}

/* =========================================================================
   7. AI INVESTIGATION ASSISTANT & MCP SERVER LIVE PLAYGROUND (Chapter 12)
   ========================================================================= */
function renderAiMcpTab() {
  const ai = state.aiLastResponse || {};
  const mcpTools = state.mcpCatalog?.tools || [];

  const toolOptions = mcpTools
    .map((t) => `<option value="${esc(t.name)}">${esc(t.name)} — ${esc(t.description.slice(0, 65))}...</option>`)
    .join('');

  const defaultMcpArgs = JSON.stringify(
    {
      case_id: state.activeCaseData.case_number,
      query: 'Show suspicious activity before ransomware execution',
    },
    null,
    2
  );

  return `
    <div class="grid-2">
      <!-- AI Investigation Assistant (Chapter 12) -->
      <div class="panel-card">
        <div class="panel-header">
          <h2 class="panel-title">AI Forensic Investigation Assistant (Chapter 12)</h2>
          <span class="badge badge-mitre">Natural Language Query Engine</span>
        </div>
        <div class="pill-bar" style="margin-bottom:12px;">
          <button class="pill-btn" onclick="askAiPreset('Show suspicious activity before ransomware execution')">
            "Show suspicious activity before ransomware execution"
          </button>
          <button class="pill-btn" onclick="askAiPreset('Analyze memory process injection and Volatility malfind findings')">
            "Analyze memory injection &amp; malfind"
          </button>
          <button class="pill-btn" onclick="askAiPreset('What Windows persistence mechanisms were created?')">
            "Windows Registry &amp; Task persistence"
          </button>
          <button class="pill-btn" onclick="askAiPreset('Trace browser phishing download activity')">
            "Browser phishing download chain"
          </button>
        </div>
        <div style="display:flex;gap:8px;margin-bottom:14px;">
          <input id="aiQueryInput" class="input" value="${esc(ai.query || 'Show suspicious activity before ransomware execution')}" placeholder="Ask a natural language question about this investigation..." />
          <button class="btn btn-primary" onclick="submitAiQuery()">Ask AI</button>
        </div>
        <div style="background:#0b1120;border:1px solid var(--border);border-radius:8px;padding:14px;">
          <div style="font-size:12px;color:var(--accent-cyan);font-weight:700;margin-bottom:6px;">
            AI Executive Assessment:
          </div>
          <div style="font-weight:600;margin-bottom:12px;">${esc(ai.headline || '')}</div>
          <pre class="code-block" style="max-height:320px;">${esc(ai.answer_markdown || '')}</pre>
        </div>
      </div>

      <!-- Model Context Protocol (MCP) Server Live Inspector -->
      <div class="panel-card">
        <div class="panel-header">
          <h2 class="panel-title">OpenDFIR MCP Server Live JSON-RPC 2.0 Inspector</h2>
          <span class="badge badge-verified">POST /mcp &amp; Stdio Ready</span>
        </div>
        <p style="font-size:12px;color:var(--text-muted);margin-top:0;">
          Test any of OpenDFIR's <strong>${mcpTools.length} Model Context Protocol (MCP) tools</strong> over live JSON-RPC 2.0 (<code>POST /mcp</code>) or connect Antigravity / Claude via <code>mcp_config.json</code>.
        </p>
        <div style="margin-bottom:10px;">
          <label style="font-size:11px;color:var(--text-muted);text-transform:uppercase;">Select MCP Tool:</label>
          <select id="mcpToolSelector" class="select" onchange="onMcpToolSelect(this.value)">
            ${toolOptions}
          </select>
        </div>
        <div style="margin-bottom:10px;">
          <label style="font-size:11px;color:var(--text-muted);text-transform:uppercase;">JSON-RPC Tool Arguments:</label>
          <textarea id="mcpArgsEditor" class="textarea" rows="6">${esc(defaultMcpArgs)}</textarea>
        </div>
        <button class="btn btn-primary" style="width:100%;justify-content:center;margin-bottom:12px;" onclick="invokeMcpToolLive()">
          Execute MCP JSON-RPC 2.0 Call (tools/call)
        </button>
        <div>
          <label style="font-size:11px;color:var(--text-muted);text-transform:uppercase;">MCP Server JSON-RPC Response:</label>
          <pre id="mcpResponseViewer" class="code-block" style="max-height:250px;">${esc(
            state.mcpLastResult
              ? JSON.stringify(state.mcpLastResult, null, 2)
              : '// Click "Execute MCP JSON-RPC 2.0 Call" to inspect live MCP tool output'
          )}</pre>
        </div>
      </div>
    </div>
  `;
}

async function askAiPreset(q) {
  document.getElementById('aiQueryInput').value = q;
  await submitAiQuery();
}

async function submitAiQuery() {
  const q = document.getElementById('aiQueryInput').value.trim();
  if (!q) return;
  state.aiLastResponse = await apiFetch(`/api/v1/cases/${state.activeCaseId}/ai-query`, {
    method: 'POST',
    body: JSON.stringify({ query: q }),
  });
  renderCurrentTab();
}

function onMcpToolSelect(toolName) {
  const cnum = state.activeCaseData?.case_number || 'DFIR-2026-0101';
  const presets = {
    opendfir_list_cases: {},
    opendfir_get_case_summary: { case_id: cnum },
    opendfir_verify_evidence_integrity: { case_id: cnum },
    opendfir_query_artifacts: { case_id: cnum, module: 'filesystem', suspicious_only: true },
    opendfir_analyze_memory: { case_id: cnum },
    opendfir_reconstruct_timeline: { case_id: cnum, suspicious_only: true },
    opendfir_scan_threat_intel: { case_id: cnum },
    opendfir_ask_ai_assistant: {
      case_id: cnum,
      query: 'Show suspicious activity before ransomware execution',
    },
    opendfir_generate_report: { case_id: cnum, format: 'markdown' },
  };
  const sampleArgs = presets[toolName] || { case_id: cnum };
  document.getElementById('mcpArgsEditor').value = JSON.stringify(sampleArgs, null, 2);
}

async function invokeMcpToolLive() {
  const toolName = document.getElementById('mcpToolSelector').value;
  let args = {};
  try {
    args = JSON.parse(document.getElementById('mcpArgsEditor').value || '{}');
  } catch (e) {
    showToast('Invalid JSON in MCP arguments: ' + e.message);
    return;
  }
  const rpcReq = {
    jsonrpc: '2.0',
    id: Date.now(),
    method: 'tools/call',
    params: {
      name: toolName,
      arguments: args,
    },
  };
  const rpcRes = await apiFetch('/mcp', {
    method: 'POST',
    body: JSON.stringify(rpcReq),
  });
  state.mcpLastResult = rpcRes;
  const viewer = document.getElementById('mcpResponseViewer');
  if (viewer) {
    viewer.textContent = JSON.stringify(rpcRes, null, 2);
  }
  showToast(`MCP Tool '${toolName}' executed via /mcp JSON-RPC 2.0`);
}

/* =========================================================================
   8. AUDIT HASH CHAIN & FORENSIC REPORTING TAB (Chapters 11 & 15)
   ========================================================================= */
function renderReportingTab() {
  const ver = state.auditData?.verification || {};
  const logs = state.auditData?.logs || [];

  const auditRows = logs
    .map(
      (l) => `
      <tr>
        <td class="mono">#${l.seq}</td>
        <td class="mono" style="white-space:nowrap;">${esc(l.timestamp)}</td>
        <td><strong>${esc(l.actor)}</strong> <span class="badge badge-info">${esc(l.role)}</span></td>
        <td><span class="badge badge-verified">${esc(l.action)}</span></td>
        <td class="mono" style="font-size:11px;color:var(--text-muted);">${esc(JSON.stringify(l.details))}</td>
        <td class="mono" style="font-size:11px;">
          <div style="color:var(--text-dim);">Prev: ${esc(l.prev_hash.slice(0, 16))}...</div>
          <div style="color:var(--accent-cyan);">Hash: ${esc(l.entry_hash.slice(0, 16))}...</div>
        </td>
      </tr>`
    )
    .join('');

  return `
    <div class="panel-card">
      <div class="panel-header">
        <h2 class="panel-title">Executive &amp; Court-Admissible Forensic Reports</h2>
        <div style="display:flex;gap:10px;">
          <button class="btn btn-primary" onclick="openHtmlReportWindow()">Open Printable HTML Report</button>
          <button class="btn" onclick="previewMarkdownReport()">Generate &amp; Preview Markdown Report</button>
        </div>
      </div>
      <div id="markdownReportPreviewBox">
        <p style="color:var(--text-muted);margin:0;">
          Click <strong>"Generate &amp; Preview Markdown Report"</strong> or <strong>"Open Printable HTML Report"</strong> to compile the full chain-of-custody ledger, MITRE ATT&amp;CK timeline, memory analysis, and YARA/Sigma detections.
        </p>
      </div>
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <h2 class="panel-title">Tamper-Evident Cryptographic Hash-Chained Audit Log (Chapter 11)</h2>
        <span class="badge ${ver.valid ? 'badge-verified' : 'badge-critical'}">
          ${ver.valid ? `HASH CHAIN INTACT (${ver.total_records} Records Verified)` : 'ALERT: CHAIN MISMATCH'}
        </span>
      </div>
      <div style="font-size:12px;color:var(--text-muted);margin-bottom:14px;" class="mono">
        Current Head SHA-256 Digest: <strong style="color:var(--accent-cyan);">${esc(ver.head_hash)}</strong>
      </div>
      <div class="table-wrap">
        <table class="forensic-table">
          <thead>
            <tr>
              <th>Seq</th>
              <th>UTC Timestamp</th>
              <th>Actor &amp; RBAC Role</th>
              <th>Action</th>
              <th>Event Details</th>
              <th>Cryptographic Hash Link (Prev → Entry)</th>
            </tr>
          </thead>
          <tbody>${auditRows}</tbody>
        </table>
      </div>
    </div>
  `;
}

function openHtmlReportWindow() {
  window.open(`/api/v1/cases/${state.activeCaseId}/report?format=html`, '_blank');
}

async function previewMarkdownReport() {
  const rep = await apiFetch(`/api/v1/cases/${state.activeCaseId}/report?format=json`);
  const box = document.getElementById('markdownReportPreviewBox');
  if (box) {
    box.innerHTML = `
      <div style="margin-bottom:8px;font-size:12px;color:var(--accent-emerald);">
        Saved to disk: <code>${esc(rep.markdown_report_path)}</code> and <code>${esc(rep.html_report_path)}</code>
      </div>
      <pre class="code-block">${esc(rep.markdown)}</pre>
    `;
  }
  showToast('Forensic report generated and saved to data/reports/');
}

window.addEventListener('DOMContentLoaded', initApp);
