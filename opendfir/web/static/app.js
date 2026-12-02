/* ==========================================================================
   OpenDFIR — Enterprise Frontend Controller
   ========================================================================== */

const VALID_TABS = [
  'dashboard',
  'cases',
  'evidence',
  'artifacts',
  'memory',
  'timeline',
  'threatintel',
  'ai_mcp',
  'reporting',
];

const TAB_LABELS = {
  dashboard: 'Command Center',
  cases: 'Incident Queue',
  evidence: 'Evidence Vault',
  artifacts: 'Forensic Artifacts',
  memory: 'Memory Forensics',
  timeline: 'Super-Timeline',
  threatintel: 'Threat Intel & Rules',
  ai_mcp: 'AI Assistant & MCP',
  reporting: 'Audit & Reporting',
};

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
  timelineSearch: '',
  detections: [],
  detectionFilterEngine: 'all',
  rulesCatalog: null,
  aiLastResponse: null,
  mcpCatalog: null,
  mcpLastResult: null,
  auditData: null,
  healthData: null,
  usersData: [],
  rbacMatrix: {},
  currentUser: loadSavedUser(),
  authToken: localStorage.getItem('opendfir_auth_token') || null,
  casesFilterStatus: 'all',
  casesFilterSeverity: 'all',
  casesSearch: '',
  sortState: {
    prio: { key: 'risk_score', dir: 'desc' },
    cases: { key: 'created_at', dir: 'desc' },
    evidence: { key: 'acquired_at', dir: 'desc' },
    detections: { key: 'severity', dir: 'desc' },
  },
  isLoading: true,
  loadError: null,
  currentTab: 'dashboard',
};

function loadSavedUser() {
  try {
    const raw = localStorage.getItem('opendfir_user');
    if (raw) return JSON.parse(raw);
  } catch (_) {
    /* ignore storage parse errors */
  }
  return {
    username: 'mlefi',
    full_name: 'Mohamed Lefi',
    role: 'ADMIN',
  };
}

/* ==========================================================================
   UTILITIES & ACCESSIBILITY HELPERS
   ========================================================================== */
function showToast(msg) {
  const banner = document.getElementById('toastBanner');
  const msgEl = document.getElementById('toastMessage');
  if (!banner || !msgEl) return;
  msgEl.textContent = msg;
  banner.style.display = 'flex';
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => {
    banner.style.display = 'none';
  }, 4200);
}

function esc(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function severityRank(sev) {
  const s = (sev || 'INFO').toUpperCase();
  if (s === 'CRITICAL') return 4;
  if (s === 'HIGH') return 3;
  if (s === 'MEDIUM') return 2;
  if (s === 'LOW') return 1;
  return 0;
}

function severityBadge(sev) {
  const s = (sev || 'INFO').toUpperCase();
  let cls = 'badge-info';
  if (s === 'CRITICAL') cls = 'badge-critical';
  else if (s === 'HIGH') cls = 'badge-high';
  else if (s === 'MEDIUM') cls = 'badge-medium';
  else if (s === 'VERIFIED' || s === 'CONTAINED') cls = 'badge-verified';
  return `<span class="badge ${cls}">${esc(s)}</span>`;
}

function formatNumber(n) {
  return new Intl.NumberFormat('en-US').format(Number(n || 0));
}

function getInitials(name) {
  return String(name || 'ML')
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0].toUpperCase())
    .join('');
}

function renderEmptyState(title, desc, actionHtml = '') {
  return `
    <div class="empty-state">
      <div class="empty-state-icon" aria-hidden="true">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
          <circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>
        </svg>
      </div>
      <div class="empty-state-title">${esc(title)}</div>
      <div class="empty-state-desc">${esc(desc)}</div>
      ${actionHtml}
    </div>
  `;
}

function renderLoadingSkeleton() {
  return `
    <div class="skeleton-grid" aria-busy="true" aria-label="Loading investigation workspace">
      ${Array(5)
        .fill(0)
        .map(
          () => `
        <div class="skeleton-card">
          <div class="skeleton-line" style="width:55%;margin-bottom:10px;"></div>
          <div class="skeleton-line" style="width:40%;height:24px;margin-bottom:8px;"></div>
          <div class="skeleton-line" style="width:80%;height:10px;"></div>
        </div>`
        )
        .join('')}
    </div>
    <div class="panel-card">
      <div class="skeleton-line" style="width:30%;height:16px;margin-bottom:14px;"></div>
      <div class="skeleton-line" style="width:92%;margin-bottom:8px;"></div>
      <div class="skeleton-line" style="width:76%;"></div>
    </div>
  `;
}

function renderErrorState(message) {
  return `
    <div class="error-banner" role="alert">
      <div>
        <strong style="color:var(--sev-critical-text);">Failed to synchronize investigation data</strong>
        <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;">${esc(message)}</div>
      </div>
      <button type="button" class="btn btn-primary btn-sm" onclick="retryLoadActiveCase()">Retry Sync</button>
    </div>
  `;
}

function sortItems(items, tableKey, getterMap) {
  const sortCfg = state.sortState[tableKey];
  if (!sortCfg) return items;
  const { key, dir } = sortCfg;
  const getter = getterMap[key] || ((row) => row[key]);
  const mult = dir === 'asc' ? 1 : -1;
  return [...items].sort((a, b) => {
    const va = getter(a);
    const vb = getter(b);
    if (typeof va === 'number' && typeof vb === 'number') {
      return (va - vb) * mult;
    }
    return String(va ?? '').localeCompare(String(vb ?? '')) * mult;
  });
}

function toggleSort(tableKey, colKey) {
  const cur = state.sortState[tableKey];
  if (cur && cur.key === colKey) {
    cur.dir = cur.dir === 'asc' ? 'desc' : 'asc';
  } else {
    state.sortState[tableKey] = { key: colKey, dir: 'desc' };
  }
  renderCurrentTab();
}

function renderSortTh(tableKey, colKey, label) {
  const cur = state.sortState[tableKey];
  const isSorted = cur && cur.key === colKey;
  const arrow = isSorted ? (cur.dir === 'asc' ? '↑' : '↓') : '↕';
  const ariaSort = isSorted ? (cur.dir === 'asc' ? 'ascending' : 'descending') : 'none';
  return `
    <th aria-sort="${ariaSort}">
      <button type="button" class="sort-btn ${isSorted ? 'is-sorted' : ''}" onclick="toggleSort('${tableKey}', '${colKey}')">
        <span>${esc(label)}</span>
        <span aria-hidden="true">${arrow}</span>
      </button>
    </th>
  `;
}

/* ==========================================================================
   MODAL, SIDEBAR & KEYBOARD CONTROLS
   ========================================================================== */
function openModal(title, bodyHtml) {
  const backdrop = document.getElementById('globalModalBackdrop');
  const titleEl = document.getElementById('modalTitle');
  const bodyEl = document.getElementById('modalBody');
  if (!backdrop || !titleEl || !bodyEl) return;
  titleEl.textContent = title;
  bodyEl.innerHTML = bodyHtml;
  backdrop.style.display = 'flex';
  const closeBtn = backdrop.querySelector('.modal-close-btn');
  if (closeBtn) closeBtn.focus();
}

function closeModal() {
  const backdrop = document.getElementById('globalModalBackdrop');
  if (backdrop) backdrop.style.display = 'none';
}

function closeModalOnBackdrop(e) {
  if (e.target && e.target.id === 'globalModalBackdrop') {
    closeModal();
  }
}

function toggleSidebarCollapse() {
  const shell = document.getElementById('appShell');
  const btn = document.getElementById('sidebarCollapseBtn');
  if (!shell) return;
  const collapsed = shell.classList.toggle('sidebar-collapsed');
  localStorage.setItem('opendfir_sidebar_collapsed', collapsed ? '1' : '0');
  if (btn) {
    btn.setAttribute('aria-expanded', String(!collapsed));
    btn.setAttribute('title', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
  }
}

function openMobileSidebar() {
  document.getElementById('appSidebar')?.classList.add('mobile-open');
  document.getElementById('sidebarBackdrop')?.classList.add('mobile-open');
}

function closeMobileSidebar() {
  document.getElementById('appSidebar')?.classList.remove('mobile-open');
  document.getElementById('sidebarBackdrop')?.classList.remove('mobile-open');
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    closeModal();
    closeMobileSidebar();
    return;
  }
  const tag = (document.activeElement?.tagName || '').toLowerCase();
  if (e.key === '/' && !['input', 'textarea', 'select'].includes(tag)) {
    const searchEl = document.getElementById('globalSearchInput');
    if (searchEl) {
      e.preventDefault();
      searchEl.focus();
    }
  }
});

function onGlobalSearchKey(e) {
  if (e.key === 'Enter') {
    const val = e.target.value.trim();
    state.artifactSearch = val;
    switchTab('artifacts');
  }
}

/* ==========================================================================
   NETWORK & INITIALIZATION
   ========================================================================== */
async function apiFetch(path, options = {}) {
  const headers = {
    ...(options.body && !(options.body instanceof FormData)
      ? { 'Content-Type': 'application/json' }
      : {}),
    ...(state.currentUser?.full_name
      ? { 'X-Investigator': state.currentUser.full_name }
      : {}),
    ...(state.authToken ? { Authorization: `Bearer ${state.authToken}` } : {}),
    ...(options.headers || {}),
  };

  const resp = await fetch(path, {
    ...options,
    headers,
  });

  if (!resp.ok) {
    let errMsg = `HTTP ${resp.status}`;
    try {
      const errJson = await resp.json();
      errMsg = errJson.error || errMsg;
    } catch (_) {
      const errText = await resp.text();
      if (errText) errMsg = errText;
    }
    throw new Error(errMsg);
  }
  return resp.json();
}

function syncUrlState() {
  const params = new URLSearchParams(window.location.search);
  if (state.currentTab) params.set('tab', state.currentTab);
  if (state.activeCaseId) params.set('case', state.activeCaseId);
  const nextUrl = `${window.location.pathname}?${params.toString()}`;
  window.history.replaceState(null, '', nextUrl);
}

async function initApp() {
  if (localStorage.getItem('opendfir_sidebar_collapsed') === '1') {
    document.getElementById('appShell')?.classList.add('sidebar-collapsed');
    document.getElementById('sidebarCollapseBtn')?.setAttribute('aria-expanded', 'false');
  }
  updateInvestigatorFooter();

  const params = new URLSearchParams(window.location.search);
  const urlTab = params.get('tab');
  const urlCase = params.get('case');
  if (urlTab && VALID_TABS.includes(urlTab)) {
    state.currentTab = urlTab;
  }

  state.isLoading = true;
  renderCurrentTab();

  try {
    const [casesRes, healthRes, usersRes] = await Promise.all([
      apiFetch('/api/v1/cases'),
      apiFetch('/api/v1/health'),
      apiFetch('/api/v1/users').catch(() => ({ users: [], rbac_matrix: {} })),
    ]);

    state.cases = casesRes.cases || [];
    state.healthData = healthRes;
    state.usersData = usersRes.users || [];
    state.rbacMatrix = usersRes.rbac_matrix || {};

    updateHealthPill();

    if (urlCase && state.cases.some((c) => c.id === urlCase || c.case_number === urlCase)) {
      const match = state.cases.find((c) => c.id === urlCase || c.case_number === urlCase);
      state.activeCaseId = match.id;
    } else if (state.cases.length > 0) {
      state.activeCaseId = state.cases[0].id;
    }

    renderCaseSelector();
    updateNavActiveState();

    if (state.activeCaseId) {
      await loadActiveCaseBundle(state.activeCaseId);
    } else {
      state.isLoading = false;
      renderCurrentTab();
    }
  } catch (err) {
    console.error('OpenDFIR init failed:', err);
    state.isLoading = false;
    state.loadError = err.message;
    renderCurrentTab();
    showToast('Failed to load initial case data: ' + err.message);
  }
}

function updateInvestigatorFooter() {
  const u = state.currentUser || { full_name: 'Mohamed Lefi', role: 'ADMIN' };
  const avatarEl = document.getElementById('activeInvestigatorAvatar');
  const nameEl = document.getElementById('activeInvestigatorLabel');
  const roleEl = document.getElementById('activeRoleBadge');
  if (avatarEl) avatarEl.textContent = getInitials(u.full_name);
  if (nameEl) nameEl.textContent = u.full_name;
  if (roleEl) roleEl.textContent = u.role || 'ANALYST';
}

function updateHealthPill() {
  const h = state.healthData;
  if (!h) return;
  const dot = document.getElementById('topbarHealthDot');
  const lbl = document.getElementById('topbarHealthLabel');
  const mcpCount = document.getElementById('navCountMcp');
  const valid = h.security?.audit_chain_valid !== false;
  if (dot) dot.classList.toggle('is-error', !valid);
  if (lbl) lbl.textContent = h.status === 'OPERATIONAL' ? 'Operational' : h.status;
  if (mcpCount && h.mcp_server?.tools_count) {
    mcpCount.textContent = `${h.mcp_server.tools_count} MCP`;
  }
}

function renderCaseSelector() {
  const sel = document.getElementById('caseSelector');
  if (!sel) return;
  if (state.cases.length === 0) {
    sel.innerHTML = '<option value="">No active cases</option>';
    return;
  }
  sel.innerHTML = state.cases
    .map(
      (c) =>
        `<option value="${esc(c.id)}" ${
          c.id === state.activeCaseId ? 'selected' : ''
        }>${esc(c.case_number)} — ${esc(c.title)}</option>`
    )
    .join('');
}

async function onCaseChange(newCaseId) {
  if (!newCaseId) return;
  state.activeCaseId = newCaseId;
  state.aiLastResponse = null;
  syncUrlState();
  await loadActiveCaseBundle(newCaseId);
}

async function retryLoadActiveCase() {
  if (state.activeCaseId) {
    await loadActiveCaseBundle(state.activeCaseId);
  } else {
    await initApp();
  }
}

async function loadActiveCaseBundle(caseId) {
  state.isLoading = true;
  state.loadError = null;
  renderCurrentTab();

  try {
    const [caseRes, artRes, memRes, tlRes, tiRes, auditRes, healthRes, casesRes] =
      await Promise.all([
        apiFetch(`/api/v1/cases/${caseId}`),
        apiFetch(`/api/v1/cases/${caseId}/artifacts`),
        apiFetch(`/api/v1/cases/${caseId}/memory`),
        apiFetch(`/api/v1/cases/${caseId}/timeline`),
        apiFetch(`/api/v1/cases/${caseId}/threat-intel`),
        apiFetch(`/api/v1/audit?case_id=${caseId}`),
        apiFetch('/api/v1/health'),
        apiFetch('/api/v1/cases'),
      ]);

    state.cases = casesRes.cases || state.cases;
    state.activeCaseData = caseRes.case;
    state.evidence = caseRes.evidence || [];
    state.prioritization = caseRes.evidence_prioritization || [];
    state.artifacts = artRes.artifacts || [];
    state.memoryFindings = memRes.memory_findings || [];
    state.timelineData = tlRes;
    state.detections = tiRes.detections || [];
    state.auditData = auditRes;
    state.healthData = healthRes;
    state.isLoading = false;

    renderCaseSelector();
    updateTopbarAndCounts();
    updateHealthPill();
    await renderCurrentTab();
  } catch (err) {
    console.error('Error loading bundle:', err);
    state.isLoading = false;
    state.loadError = err.message;
    renderCurrentTab();
    showToast('Error syncing case evidence: ' + err.message);
  }
}

function updateTopbarAndCounts() {
  const c = state.activeCaseData;
  if (!c) return;

  document.getElementById('topCaseNumber').textContent = c.case_number;
  document.getElementById('topCaseTitle').textContent = c.title;

  const sevEl = document.getElementById('topCaseSeverity');
  sevEl.textContent = c.severity;
  sevEl.className = `badge ${
    c.severity === 'CRITICAL'
      ? 'badge-critical'
      : c.severity === 'HIGH'
      ? 'badge-high'
      : c.severity === 'MEDIUM'
      ? 'badge-medium'
      : 'badge-info'
  }`;

  const statusEl = document.getElementById('topCaseStatus');
  statusEl.textContent = c.status;
  statusEl.className = `badge ${
    c.status === 'CONTAINED' || c.status === 'CLOSED'
      ? 'badge-verified'
      : c.status === 'IN_PROGRESS'
      ? 'badge-info'
      : 'badge-medium'
  }`;

  const bc = document.getElementById('topSectionBreadcrumb');
  if (bc) bc.textContent = TAB_LABELS[state.currentTab] || 'Command Center';

  document.getElementById('navCountCases').textContent = state.cases.length;
  document.getElementById('navCountEvidence').textContent = state.evidence.length;
  document.getElementById('navCountArtifacts').textContent = state.artifacts.length;
  document.getElementById('navCountMemory').textContent = state.memoryFindings.length;
  document.getElementById('navCountTimeline').textContent = state.timelineData
    ? state.timelineData.total_events
    : 0;
  document.getElementById('navCountDetections').textContent = state.detections.length;

  const auditValid = state.auditData?.verification?.valid;
  const auditEl = document.getElementById('auditHealthIndicator');
  const auditDot = document.getElementById('auditStatusDot');
  if (auditEl) {
    auditEl.textContent = auditValid ? 'VERIFIED' : 'TAMPER ALERT';
    auditEl.className = auditValid ? 'badge badge-verified' : 'badge badge-critical';
  }
  if (auditDot) {
    auditDot.classList.toggle('is-error', !auditValid);
  }
}

function updateNavActiveState() {
  document.querySelectorAll('#sidebarNav .nav-item').forEach((btn) => {
    const isActive = btn.dataset.tab === state.currentTab;
    btn.classList.toggle('active', isActive);
    if (isActive) {
      btn.setAttribute('aria-current', 'page');
    } else {
      btn.removeAttribute('aria-current');
    }
  });
  const bc = document.getElementById('topSectionBreadcrumb');
  if (bc) bc.textContent = TAB_LABELS[state.currentTab] || 'Command Center';
}

function switchTab(tabName) {
  if (!VALID_TABS.includes(tabName)) return;
  state.currentTab = tabName;
  updateNavActiveState();
  syncUrlState();
  closeMobileSidebar();
  renderCurrentTab();
}

async function renderCurrentTab() {
  const container = document.getElementById('workspaceContainer');
  if (!container) return;

  if (state.isLoading && !state.activeCaseData) {
    container.innerHTML = renderLoadingSkeleton();
    return;
  }

  if (state.loadError && !state.activeCaseData) {
    container.innerHTML = renderErrorState(state.loadError);
    return;
  }

  if (state.currentTab === 'cases') {
    container.innerHTML = renderCasesTab();
    return;
  }

  if (!state.activeCaseData) {
    container.innerHTML = renderEmptyState(
      'No Forensic Case Selected',
      'Create a new investigation case to begin ingesting and correlating digital evidence.',
      '<button type="button" class="btn btn-primary btn-sm" onclick="openNewCaseModal()">Create First Case</button>'
    );
    return;
  }

  try {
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
  } catch (err) {
    container.innerHTML = renderErrorState(err.message);
  }
}

/* ==========================================================================
   1. COMMAND CENTER & OVERVIEW
   ========================================================================== */
function renderWorkflowStepper() {
  const hasEvidence = state.evidence.length > 0;
  const hasArtifacts = state.artifacts.length > 0;
  const hasAnalysis = state.memoryFindings.length > 0 || state.detections.length > 0;
  const hasTimeline = (state.timelineData?.total_events || 0) > 0;
  const hasReport = (state.auditData?.logs || []).some(
    (l) => l.action === 'FORENSIC_REPORT_GENERATED'
  );

  const steps = [
    {
      num: '1',
      title: 'Evidence Vault',
      meta: `${state.evidence.length} sealed`,
      done: hasEvidence,
      active: !hasEvidence,
      tab: 'evidence',
    },
    {
      num: '2',
      title: 'Artifact Extraction',
      meta: `${state.artifacts.length} traces`,
      done: hasArtifacts,
      active: hasEvidence && !hasArtifacts,
      tab: 'artifacts',
    },
    {
      num: '3',
      title: 'Memory & Threat Rules',
      meta: `${state.detections.length} rule hits`,
      done: hasAnalysis,
      active: hasArtifacts && !hasAnalysis,
      tab: 'threatintel',
    },
    {
      num: '4',
      title: 'Timeline Correlation',
      meta: `${state.timelineData?.total_events || 0} events`,
      done: hasTimeline,
      active: hasAnalysis && !hasTimeline,
      tab: 'timeline',
    },
    {
      num: '5',
      title: 'Custody & Reporting',
      meta: hasReport ? 'Report compiled' : 'Ready to export',
      done: hasReport,
      active: hasTimeline && !hasReport,
      tab: 'reporting',
    },
  ];

  return `
    <div class="workflow-stepper" role="region" aria-label="Investigation workflow progress">
      ${steps
        .map(
          (s) => `
        <button
          type="button"
          class="workflow-step ${s.done ? 'is-complete' : s.active ? 'is-active' : ''}"
          onclick="switchTab('${s.tab}')"
        >
          <div class="workflow-step-badge">${s.done ? '✓' : s.num}</div>
          <div class="workflow-step-info">
            <div class="workflow-step-title">${esc(s.title)}</div>
            <div class="workflow-step-meta">${esc(s.meta)}</div>
          </div>
        </button>`
        )
        .join('')}
    </div>
  `;
}

function renderSeverityDistributionCard() {
  const items = [...state.detections, ...state.artifacts];
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, INFO: 0 };
  items.forEach((it) => {
    const s = (it.severity || 'INFO').toUpperCase();
    if (s in counts) counts[s] += 1;
    else counts.INFO += 1;
  });
  const total = Object.values(counts).reduce((a, b) => a + b, 0) || 1;

  const segments = [
    { key: 'CRITICAL', color: '#e11d48', val: counts.CRITICAL },
    { key: 'HIGH', color: '#ea580c', val: counts.HIGH },
    { key: 'MEDIUM', color: '#d97706', val: counts.MEDIUM },
    { key: 'INFO', color: '#3b82f6', val: counts.INFO },
  ];

  let offset = 0;
  const rects = segments
    .filter((s) => s.val > 0)
    .map((s) => {
      const pct = (s.val / total) * 100;
      const r = `<rect x="${offset.toFixed(2)}%" y="0" width="${pct.toFixed(2)}%" height="16" fill="${s.color}" />`;
      offset += pct;
      return r;
    })
    .join('');

  const engines = { YARA: 0, SIGMA: 0, IOC_DOMAIN: 0, IOC_IP: 0 };
  state.detections.forEach((d) => {
    if (d.engine_type in engines) engines[d.engine_type] += 1;
  });
  const maxEng = Math.max(1, ...Object.values(engines));

  return `
    <div class="panel-card" style="margin-bottom:0;">
      <div class="panel-header">
        <div>
          <div class="panel-title">Severity &amp; Detection Telemetry</div>
          <div class="panel-subtitle">Combined artifact and detection severity distribution (${items.length} records)</div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="switchTab('threatintel')">Inspect Rules</button>
      </div>

      <svg class="stacked-bar-svg" viewBox="0 0 400 16" preserveAspectRatio="none" role="img" aria-label="Severity distribution chart">
        ${rects || '<rect x="0" y="0" width="100%" height="16" fill="#1c2230" />'}
      </svg>

      <div class="sev-legend-grid">
        ${segments
          .map(
            (s) => `
          <div class="sev-legend-item">
            <div class="sev-legend-label">
              <span class="sev-dot" style="background:${s.color};"></span>
              <span>${s.key}</span>
            </div>
            <div class="sev-legend-val">${s.val}</div>
          </div>`
          )
          .join('')}
      </div>

      <div style="margin-top:14px;padding-top:12px;border-top:1px solid var(--border-subtle);">
        <div class="field-label" style="margin-bottom:8px;">Detection Engine Hits</div>
        <div class="bar-chart-list">
          ${Object.entries(engines)
            .map(([eng, cnt]) => {
              const pct = Math.round((cnt / maxEng) * 100);
              const cls =
                eng === 'YARA'
                  ? 'bar-chart-fill--critical'
                  : eng === 'SIGMA'
                  ? 'bar-chart-fill--high'
                  : 'bar-chart-fill--purple';
              return `
                <div class="bar-chart-row">
                  <span class="bar-chart-label mono">${esc(eng)}</span>
                  <div class="bar-chart-track"><div class="bar-chart-fill ${cls}" style="width:${pct}%"></div></div>
                  <span class="bar-chart-count">${cnt}</span>
                </div>`;
            })
            .join('')}
        </div>
      </div>
    </div>
  `;
}

function renderArtifactAndActivityCard() {
  const modCounts = { windows: 0, memory: 0, browser: 0, filesystem: 0, network: 0 };
  state.artifacts.forEach((a) => {
    if (a.module in modCounts) modCounts[a.module] += 1;
  });
  const maxMod = Math.max(1, ...Object.values(modCounts));
  const recentLogs = (state.auditData?.logs || []).slice(0, 4);

  return `
    <div class="panel-card" style="margin-bottom:0;">
      <div class="panel-header">
        <div>
          <div class="panel-title">Extractor Telemetry &amp; Recent Custody Events</div>
          <div class="panel-subtitle">Artifact volume per analysis module and latest hash-chained audit logs</div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="switchTab('reporting')">Full Ledger</button>
      </div>

      <div class="bar-chart-list">
        ${Object.entries(modCounts)
          .map(([mod, cnt]) => {
            const pct = Math.round((cnt / maxMod) * 100);
            return `
              <div class="bar-chart-row">
                <span class="bar-chart-label" style="text-transform:capitalize;">${esc(mod)}</span>
                <div class="bar-chart-track"><div class="bar-chart-fill" style="width:${pct}%"></div></div>
                <span class="bar-chart-count">${cnt}</span>
              </div>`;
          })
          .join('')}
      </div>

      <div style="margin-top:14px;padding-top:12px;border-top:1px solid var(--border-subtle);">
        <div class="field-label" style="margin-bottom:8px;">Recent Audit Trail</div>
        <div class="activity-feed">
          ${
            recentLogs.length
              ? recentLogs
                  .map(
                    (l) => `
                  <div class="activity-item">
                    <div class="activity-main">
                      <div class="activity-title">
                        <span class="badge badge-verified">${esc(l.action)}</span>
                        <span style="font-weight:600;color:var(--text-primary);">${esc(l.actor)}</span>
                      </div>
                      <div class="activity-meta mono tabular">#${l.seq} &bull; ${esc(l.timestamp)}</div>
                    </div>
                    <span class="mono" style="font-size:10.5px;color:var(--accent-blue);">${esc(l.entry_hash.slice(0, 10))}…</span>
                  </div>`
                  )
                  .join('')
              : '<div style="font-size:12px;color:var(--text-muted);">No audit entries recorded for this case yet.</div>'
          }
        </div>
      </div>
    </div>
  `;
}

function renderDashboardTab() {
  const c = state.activeCaseData;
  const suspCount = state.artifacts.filter((a) => a.is_suspicious).length;
  const critMem = state.memoryFindings.filter(
    (m) => m.severity === 'CRITICAL' || m.severity === 'HIGH'
  ).length;
  const mitreSet = new Set();
  state.artifacts.forEach((a) => a.mitre_technique && mitreSet.add(a.mitre_technique));
  state.detections.forEach((d) => d.mitre_technique && mitreSet.add(d.mitre_technique));

  const sortedPrio = sortItems(state.prioritization, 'prio', {
    filename: (p) => p.filename,
    evidence_type: (p) => p.evidence_type,
    risk_score: (p) => Number(p.risk_score || 0),
    suspicious_artifacts: (p) => Number(p.suspicious_artifacts || 0),
  });

  const prioRows = sortedPrio
    .map(
      (p) => `
      <tr>
        <td>
          <div style="font-weight:600;color:var(--text-primary);">${esc(p.filename)}</div>
          <div class="mono tabular" style="color:var(--text-muted);font-size:11px;">SHA256: ${esc(p.sha256.slice(0, 20))}…</div>
        </td>
        <td><span class="badge badge-case">${esc(p.evidence_type)}</span></td>
        <td>
          <div class="risk-meter">
            <div class="risk-meter-track">
              <div class="risk-meter-fill" style="width:${p.risk_score}%;background:${
                p.risk_score >= 65 ? 'var(--sev-critical-text)' : p.risk_score >= 35 ? 'var(--sev-high-text)' : 'var(--accent-blue)'
              };"></div>
            </div>
            <strong class="mono tabular" style="color:${
              p.risk_score >= 65 ? 'var(--sev-critical-text)' : p.risk_score >= 35 ? 'var(--sev-high-text)' : 'var(--text-primary)'
            };">${p.risk_score}</strong>
          </div>
        </td>
        <td>${severityBadge(p.risk_score >= 65 ? 'CRITICAL' : p.risk_score >= 35 ? 'HIGH' : 'INFO')}</td>
        <td class="mono tabular" style="font-size:11.5px;">${p.suspicious_artifacts} susp / ${p.threat_detections} hits</td>
        <td style="font-size:12px;color:var(--text-secondary);">${esc((p.key_findings || []).join(' • ') || 'Standard baseline')}</td>
      </tr>`
    )
    .join('');

  const notesHtml = (c.notes || [])
    .map(
      (n) => `
      <div class="note-card">
        <div class="note-card-header">
          <div style="display:flex;align-items:center;gap:6px;">
            <strong style="color:var(--text-primary);font-size:12px;">${esc(n.author)}</strong>
            <span class="badge badge-case">${esc(n.note_type)}</span>
          </div>
          <span class="mono tabular" style="color:var(--text-muted);font-size:11px;">${esc(n.created_at)}</span>
        </div>
        <div style="color:var(--text-secondary);font-size:12.5px;line-height:1.5;">${esc(n.content)}</div>
      </div>`
    )
    .join('');

  return `
    ${renderWorkflowStepper()}

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Evidence Ingested</div>
        <div class="kpi-value-row">
          <div class="kpi-value">${state.evidence.length}</div>
          <span class="badge badge-verified">AES SEALED</span>
        </div>
        <div class="kpi-sub">Cryptographic vault preservation</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Extracted Artifacts</div>
        <div class="kpi-value-row">
          <div class="kpi-value">${state.artifacts.length}</div>
          <span class="badge badge-high">${suspCount} SUSP</span>
        </div>
        <div class="kpi-sub">MFT, Browser, Logs, Prefetch, PCAP</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Memory Indicators</div>
        <div class="kpi-value-row">
          <div class="kpi-value kpi-value--high">${critMem}</div>
          <span class="badge badge-info">${state.memoryFindings.length} TOTAL</span>
        </div>
        <div class="kpi-sub">RWX injections, C2 sockets, DLLs</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Threat Detections</div>
        <div class="kpi-value-row">
          <div class="kpi-value kpi-value--critical">${state.detections.length}</div>
          <span class="badge badge-critical">RULES HIT</span>
        </div>
        <div class="kpi-sub">Correlated YARA, Sigma &amp; IOC Feed</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">MITRE ATT&amp;CK Scope</div>
        <div class="kpi-value-row">
          <div class="kpi-value kpi-value--mitre">${mitreSet.size}</div>
          <span class="badge badge-mitre">TECHNIQUES</span>
        </div>
        <div class="kpi-sub">${esc(Array.from(mitreSet).slice(0, 3).join(', ') || 'No mapped techniques')}</div>
      </div>
    </div>

    <div class="grid-2" style="margin-bottom:16px;">
      ${renderSeverityDistributionCard()}
      ${renderArtifactAndActivityCard()}
    </div>

    <!-- Case Context Banner -->
    <div class="panel-card">
      <div class="panel-header">
        <div class="panel-title">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
          <span>Incident Context &amp; Operational Status</span>
        </div>
        <div class="filter-toolbar">
          <select id="caseStatusSelect" class="select" style="width:170px;font-size:12px;" aria-label="Case status" onchange="updateCaseStatus(this.value)">
            ${['OPEN', 'IN_PROGRESS', 'CONTAINED', 'CLOSED']
              .map((st) => `<option value="${st}" ${c.status === st ? 'selected' : ''}>Status: ${st}</option>`)
              .join('')}
          </select>
          <button type="button" class="btn btn-secondary btn-sm" onclick="switchTab('timeline')">View Timeline</button>
          <button type="button" class="btn btn-secondary btn-sm" onclick="switchTab('ai_mcp')">Ask AI Analyst</button>
        </div>
      </div>
      <p style="margin:0 0 10px;color:var(--text-secondary);font-size:13px;line-height:1.55;">${esc(c.description || 'No incident description provided.')}</p>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
        <span class="badge badge-info">Lead: ${esc(c.assigned_investigator)}</span>
        ${(c.tags || []).map((t) => `<span class="badge badge-mitre">#${esc(t)}</span>`).join('')}
      </div>
    </div>

    <!-- Risk Prioritization Matrix -->
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Forensic Risk Prioritization Matrix</div>
          <div class="panel-subtitle">Automated scoring computed from artifact anomalies, RWX memory allocations, and YARA signatures</div>
        </div>
      </div>
      ${
        prioRows
          ? `<div class="table-wrap">
              <table class="forensic-table">
                <thead>
                  <tr>
                    ${renderSortTh('prio', 'filename', 'Evidence Target')}
                    ${renderSortTh('prio', 'evidence_type', 'Format')}
                    ${renderSortTh('prio', 'risk_score', 'Risk Score')}
                    <th>Priority Tier</th>
                    ${renderSortTh('prio', 'suspicious_artifacts', 'Detection Density')}
                    <th>Key Forensic Indicators</th>
                  </tr>
                </thead>
                <tbody>${prioRows}</tbody>
              </table>
            </div>`
          : renderEmptyState(
              'No Evidence Prioritized Yet',
              'Ingest forensic evidence in the Evidence Vault to compute automated risk scores.',
              '<button type="button" class="btn btn-primary btn-sm" onclick="switchTab(\'evidence\')">Go to Evidence Vault</button>'
            )
      }
    </div>

    <!-- Analyst Notes Section -->
    <div class="panel-card">
      <div class="panel-header">
        <div class="panel-title">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>
          <span>Investigator Activity Log &amp; Case Notes</span>
        </div>
      </div>
      <div>${notesHtml || '<div style="color:var(--text-muted);font-size:12.5px;padding:6px 0;">No analyst notes logged for this incident yet.</div>'}</div>
      <div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap;">
        <select id="newNoteType" class="select" style="width:150px;" aria-label="Note category">
          <option value="FINDING">FINDING</option>
          <option value="CONTAINMENT">CONTAINMENT</option>
          <option value="EVIDENCE">EVIDENCE</option>
          <option value="INVESTIGATION">INVESTIGATION</option>
        </select>
        <input id="newNoteContent" class="input" style="flex:1;min-width:240px;" aria-label="New investigator note" placeholder="Document containment actions, malware findings, or next steps…" />
        <button type="button" id="appendNoteBtn" class="btn btn-primary" onclick="submitCaseNote()">Append Note</button>
      </div>
    </div>
  `;
}

async function updateCaseStatus(newStatus) {
  try {
    await apiFetch(`/api/v1/cases/${state.activeCaseId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: newStatus }),
    });
    showToast(`Case status updated to ${newStatus}`);
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Failed to update status: ' + err.message);
  }
}

async function submitCaseNote() {
  const input = document.getElementById('newNoteContent');
  const btn = document.getElementById('appendNoteBtn');
  const content = input?.value.trim();
  const noteType = document.getElementById('newNoteType')?.value || 'FINDING';
  if (!content) {
    showToast('Enter a note before appending');
    return;
  }
  if (btn) btn.disabled = true;
  try {
    await apiFetch(`/api/v1/cases/${state.activeCaseId}/notes`, {
      method: 'POST',
      body: JSON.stringify({
        author: state.currentUser?.full_name || 'Mohamed Lefi',
        note_type: noteType,
        content,
      }),
    });
    showToast('Analyst finding logged and hash-chained in audit ledger');
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Failed to append note: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ==========================================================================
   INCIDENT QUEUE (ALL CASES MANAGEMENT)
   ========================================================================== */
function getFilteredCases() {
  const filtered = state.cases.filter((c) => {
    if (state.casesFilterStatus !== 'all' && c.status !== state.casesFilterStatus) return false;
    if (state.casesFilterSeverity !== 'all' && c.severity !== state.casesFilterSeverity) return false;
    if (state.casesSearch) {
      const q = state.casesSearch.toLowerCase();
      const blob = `${c.case_number} ${c.title} ${c.assigned_investigator} ${(c.tags || []).join(' ')}`.toLowerCase();
      if (!blob.includes(q)) return false;
    }
    return true;
  });
  return sortItems(filtered, 'cases', {
    case_number: (c) => c.case_number,
    severity: (c) => severityRank(c.severity),
    status: (c) => c.status,
    evidence_count: (c) => Number(c.evidence_count || 0),
    detection_count: (c) => Number(c.detection_count || 0),
    created_at: (c) => c.created_at,
  });
}

function renderCasesRowsHtml() {
  const items = getFilteredCases();
  if (!items.length) {
    return `<tr><td colspan="7">${renderEmptyState('No Matching Incidents', 'Adjust status, severity, or search filters to view cases.')}</td></tr>`;
  }
  return items
    .map(
      (c) => `
      <tr>
        <td class="mono tabular" style="white-space:nowrap;">
          <strong style="color:var(--accent-blue);">${esc(c.case_number)}</strong>
        </td>
        <td>
          <div style="font-weight:600;color:var(--text-primary);">${esc(c.title)}</div>
          <div style="font-size:11.5px;color:var(--text-muted);">Lead: ${esc(c.assigned_investigator)} &bull; <span class="mono tabular">${esc(c.created_at)}</span></div>
        </td>
        <td>${severityBadge(c.severity)}</td>
        <td><span class="badge ${c.status === 'CONTAINED' || c.status === 'CLOSED' ? 'badge-verified' : 'badge-info'}">${esc(c.status)}</span></td>
        <td class="mono tabular">${c.evidence_count || 0} items</td>
        <td class="mono tabular">${c.detection_count || 0} hits / ${c.artifact_count || 0} traces</td>
        <td>
          <button
            type="button"
            class="btn ${c.id === state.activeCaseId ? 'btn-secondary' : 'btn-primary'} btn-sm"
            onclick="selectCaseFromQueue('${esc(c.id)}')"
          >
            ${c.id === state.activeCaseId ? 'Active' : 'Open Case'}
          </button>
        </td>
      </tr>`
    )
    .join('');
}

function renderCasesTab() {
  return `
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Incident Management Queue (<span id="casesResultCount" class="tabular">${getFilteredCases().length}</span>)</div>
          <div class="panel-subtitle">Filter, sort, and triage all digital forensics investigations</div>
        </div>
        <div class="filter-toolbar">
          <select class="select" style="width:145px;" aria-label="Filter by status" onchange="setCasesFilter('status', this.value)">
            <option value="all" ${state.casesFilterStatus === 'all' ? 'selected' : ''}>All Statuses</option>
            <option value="OPEN" ${state.casesFilterStatus === 'OPEN' ? 'selected' : ''}>OPEN</option>
            <option value="IN_PROGRESS" ${state.casesFilterStatus === 'IN_PROGRESS' ? 'selected' : ''}>IN_PROGRESS</option>
            <option value="CONTAINED" ${state.casesFilterStatus === 'CONTAINED' ? 'selected' : ''}>CONTAINED</option>
            <option value="CLOSED" ${state.casesFilterStatus === 'CLOSED' ? 'selected' : ''}>CLOSED</option>
          </select>
          <select class="select" style="width:140px;" aria-label="Filter by severity" onchange="setCasesFilter('severity', this.value)">
            <option value="all" ${state.casesFilterSeverity === 'all' ? 'selected' : ''}>All Severities</option>
            <option value="CRITICAL" ${state.casesFilterSeverity === 'CRITICAL' ? 'selected' : ''}>CRITICAL</option>
            <option value="HIGH" ${state.casesFilterSeverity === 'HIGH' ? 'selected' : ''}>HIGH</option>
            <option value="MEDIUM" ${state.casesFilterSeverity === 'MEDIUM' ? 'selected' : ''}>MEDIUM</option>
            <option value="LOW" ${state.casesFilterSeverity === 'LOW' ? 'selected' : ''}>LOW</option>
          </select>
          <input
            type="search"
            class="input"
            style="width:210px;"
            aria-label="Search incidents"
            placeholder="Search case #, title, lead…"
            value="${esc(state.casesSearch)}"
            oninput="onCasesSearch(this.value)"
          />
          <button type="button" class="btn btn-primary btn-sm" onclick="openNewCaseModal()">+ New Case</button>
        </div>
      </div>

      <div class="table-wrap">
        <table class="forensic-table">
          <thead>
            <tr>
              ${renderSortTh('cases', 'case_number', 'Case #')}
              <th>Incident Title &amp; Lead</th>
              ${renderSortTh('cases', 'severity', 'Severity')}
              ${renderSortTh('cases', 'status', 'Status')}
              ${renderSortTh('cases', 'evidence_count', 'Evidence')}
              ${renderSortTh('cases', 'detection_count', 'Telemetry')}
              <th>Action</th>
            </tr>
          </thead>
          <tbody id="casesTableBody">${renderCasesRowsHtml()}</tbody>
        </table>
      </div>
    </div>
  `;
}

function setCasesFilter(kind, value) {
  if (kind === 'status') state.casesFilterStatus = value;
  if (kind === 'severity') state.casesFilterSeverity = value;
  renderCurrentTab();
}

function onCasesSearch(val) {
  state.casesSearch = val;
  const tbody = document.getElementById('casesTableBody');
  const cnt = document.getElementById('casesResultCount');
  if (tbody) tbody.innerHTML = renderCasesRowsHtml();
  if (cnt) cnt.textContent = getFilteredCases().length;
}

async function selectCaseFromQueue(caseId) {
  state.activeCaseId = caseId;
  state.currentTab = 'dashboard';
  updateNavActiveState();
  syncUrlState();
  await loadActiveCaseBundle(caseId);
}

function openNewCaseModal() {
  const modalHtml = `
    <div style="display:flex;flex-direction:column;gap:12px;">
      <div>
        <label class="field-label" for="modalCaseTitle">Case Title</label>
        <input id="modalCaseTitle" class="input" placeholder="e.g. Operation Silent Beacon — Endpoint Intrusion…" value="Operation Silent Beacon — Endpoint Intrusion" />
      </div>
      <div>
        <label class="field-label" for="modalCaseDesc">Incident Scope &amp; Background</label>
        <textarea id="modalCaseDesc" class="textarea" rows="4" placeholder="Describe initial alert, hostnames, impacted scope…">Forensic triage of compromised server following anomalous outbound TLS beacon alert.</textarea>
      </div>
      <div class="grid-2" style="gap:10px;">
        <div>
          <label class="field-label" for="modalCaseLead">Lead Investigator</label>
          <input id="modalCaseLead" class="input" value="${esc(state.currentUser?.full_name || 'Mohamed Lefi')}" />
        </div>
        <div>
          <label class="field-label" for="modalCaseSev">Severity Level</label>
          <select id="modalCaseSev" class="select">
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
        </div>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:8px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">Cancel</button>
        <button type="button" id="createCaseSubmitBtn" class="btn btn-primary" onclick="createCaseFromModal()">Initialize Forensic Case</button>
      </div>
    </div>
  `;
  openModal('Create New Forensic Investigation Case', modalHtml);
}

async function createCaseFromModal() {
  const title = document.getElementById('modalCaseTitle')?.value.trim();
  const description = document.getElementById('modalCaseDesc')?.value.trim();
  const assigned_investigator = document.getElementById('modalCaseLead')?.value.trim();
  const severity = document.getElementById('modalCaseSev')?.value || 'HIGH';
  const btn = document.getElementById('createCaseSubmitBtn');
  if (!title) {
    showToast('Case title is required');
    return;
  }
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch('/api/v1/cases', {
      method: 'POST',
      body: JSON.stringify({
        title,
        description,
        assigned_investigator: assigned_investigator || state.currentUser?.full_name || 'Mohamed Lefi',
        severity,
        tags: ['DFIR', 'SOC', 'IncidentResponse'],
      }),
    });
    closeModal();
    state.activeCaseId = res.case.id;
    syncUrlState();
    await loadActiveCaseBundle(state.activeCaseId);
    showToast(`Created case ${res.case.case_number}`);
  } catch (err) {
    showToast('Failed to create case: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ==========================================================================
   2. EVIDENCE VAULT & CUSTODY
   ========================================================================== */
function renderEvidenceTab() {
  const sortedEv = sortItems(state.evidence, 'evidence', {
    filename: (e) => e.filename,
    evidence_type: (e) => e.evidence_type,
    size_bytes: (e) => Number(e.size_bytes || 0),
    integrity_status: (e) => e.integrity_status,
    acquired_at: (e) => e.acquired_at,
  });

  const rows = sortedEv
    .map(
      (ev) => `
      <tr>
        <td>
          <div style="font-weight:600;color:var(--text-primary);">${esc(ev.filename)}</div>
          <div style="font-size:11px;color:var(--text-muted);">Host: <code>${esc(ev.source_host)}</code> &bull; Acquired by ${esc(ev.acquired_by)}</div>
        </td>
        <td><span class="badge badge-case">${esc(ev.evidence_type)}</span></td>
        <td class="mono tabular" style="font-size:11px;">
          <div><strong style="color:var(--text-secondary);">SHA256:</strong> ${esc(ev.sha256)}</div>
          <div style="color:var(--text-muted);"><strong>MD5:</strong> ${esc(ev.md5)} &bull; <strong>SHA1:</strong> ${esc(ev.sha1.slice(0, 16))}…</div>
        </td>
        <td class="mono tabular" style="font-size:11.5px;">
          <div>${formatNumber(ev.size_bytes)} B</div>
          <div style="color:var(--text-muted);font-size:10.5px;">Entropy: ${ev.metadata?.shannon_entropy ?? 'N/A'}</div>
        </td>
        <td><span class="badge badge-verified">${ev.is_encrypted ? 'AES-Fernet' : 'Unencrypted'}</span></td>
        <td><span class="badge ${ev.integrity_status === 'VERIFIED' ? 'badge-verified' : 'badge-critical'}">${esc(ev.integrity_status)}</span></td>
        <td>
          <div style="display:flex;gap:4px;">
            <button type="button" class="btn btn-secondary btn-sm" onclick="verifySingleEvidence('${esc(ev.id)}')">Verify</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="reanalyzeSingleEvidence('${esc(ev.id)}')">Re-Extract</button>
          </div>
        </td>
      </tr>`
    )
    .join('');

  return `
    <div class="grid-2" style="margin-bottom:16px;">
      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
            <span>Acquire &amp; Seal Evidence</span>
          </div>
        </div>
        <p style="color:var(--text-secondary);font-size:12.5px;margin:0 0 12px;">
          Ingest disk images, NTFS <code>$MFT</code> records, Browser SQLite databases, Prefetch <code>.pf</code>, Memory dumps, or PCAP captures. Automatic SHA-256 hashing and AES-Fernet sealing.
        </p>
        <div class="grid-2" style="gap:8px;margin-bottom:8px;">
          <input type="file" id="evidenceFileInput" class="input" aria-label="Select evidence file" style="padding:4px 8px;" />
          <select id="evidenceTypeSelect" class="select" aria-label="Evidence format">
            <option value="auto">Auto-Detect Type</option>
            <option value="disk_image">Disk Image / NTFS $MFT</option>
            <option value="memory_dump">Memory Dump (.dmp / .raw)</option>
            <option value="browser_profile">Browser Profile (SQLite)</option>
            <option value="log_file">Windows Logs / Registry / Prefetch</option>
            <option value="network_capture">Network Capture (.pcap)</option>
            <option value="individual_file">Individual Binary</option>
          </select>
        </div>
        <div style="display:flex;gap:8px;">
          <input id="evidenceHostInput" class="input" value="WS-FINANCE-04" aria-label="Origin hostname" placeholder="Origin hostname…" />
          <button type="button" id="uploadEvidenceBtn" class="btn btn-primary" onclick="uploadEvidenceFile()">Acquire &amp; Seal</button>
        </div>
      </div>

      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
            <span>Forensic Evidence Injector &amp; Verification</span>
          </div>
        </div>
        <p style="color:var(--text-secondary);font-size:12.5px;margin:0 0 12px;">
          Simulate multi-host lateral artifacts or secondary endpoint extractions to test live cross-evidence correlation across the kill chain.
        </p>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <button type="button" class="btn btn-secondary btn-sm" onclick="ingestSyntheticSample('ext4_fat32')">+ Ingest EXT4 &amp; FAT32 Volume</button>
          <button type="button" class="btn btn-secondary btn-sm" onclick="ingestSyntheticSample('firefox_history')">+ Ingest Edge &amp; Firefox Profile</button>
          <button type="button" class="btn btn-secondary btn-sm" onclick="verifyAllCaseEvidence()">Verify All Vault Hashes</button>
        </div>
        <div id="integrityVerificationOutput" style="margin-top:10px;"></div>
      </div>
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Cryptographic Chain-of-Custody Ledger (<span class="tabular">${state.evidence.length}</span> items)</div>
          <div class="panel-subtitle">ISO/IEC 27037 compliant forensic acquisition log with mathematical hash-chain verification</div>
        </div>
      </div>
      ${
        rows
          ? `<div class="table-wrap">
              <table class="forensic-table">
                <thead>
                  <tr>
                    ${renderSortTh('evidence', 'filename', 'Target & Origin')}
                    ${renderSortTh('evidence', 'evidence_type', 'Format')}
                    <th>Cryptographic Hashes</th>
                    ${renderSortTh('evidence', 'size_bytes', 'Size & Entropy')}
                    <th>Vault Storage</th>
                    ${renderSortTh('evidence', 'integrity_status', 'Integrity')}
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>${rows}</tbody>
              </table>
            </div>`
          : renderEmptyState(
              'Evidence Vault is Empty',
              'Upload a forensic artifact above or inject a multi-host sample to start chain-of-custody tracking.'
            )
      }
    </div>
  `;
}

async function uploadEvidenceFile() {
  const fileInput = document.getElementById('evidenceFileInput');
  const btn = document.getElementById('uploadEvidenceBtn');
  if (!fileInput?.files || fileInput.files.length === 0) {
    showToast('Select an evidence file first');
    return;
  }
  const fd = new FormData();
  fd.append('file', fileInput.files[0]);
  fd.append('evidence_type', document.getElementById('evidenceTypeSelect').value);
  fd.append('source_host', document.getElementById('evidenceHostInput').value || 'WS-FINANCE-04');

  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Sealing…';
  }
  showToast('Hashing, encrypting, and running forensic extractors…');
  try {
    await apiFetch(`/api/v1/cases/${state.activeCaseId}/evidence`, {
      method: 'POST',
      body: fd,
    });
    showToast('Evidence acquired, sealed in vault, and correlated');
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Evidence ingestion failed: ' + err.message);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Acquire & Seal';
    }
  }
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
  try {
    await apiFetch(`/api/v1/cases/${state.activeCaseId}/evidence`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    showToast(`Ingested sample ${payload.filename}`);
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Sample ingestion failed: ' + err.message);
  }
}

async function verifySingleEvidence(evidenceId) {
  try {
    const res = await apiFetch(`/api/v1/evidence/${evidenceId}/verify`, { method: 'POST' });
    showToast(`Integrity ${res.integrity_status}: SHA-256 and AES-Fernet Vault copy verified intact`);
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Verification failed: ' + err.message);
  }
}

async function reanalyzeSingleEvidence(evidenceId) {
  try {
    await apiFetch(`/api/v1/evidence/${evidenceId}/reanalyze`, { method: 'POST' });
    showToast('Evidence re-extracted and timeline reconstructed');
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Re-extraction failed: ' + err.message);
  }
}

async function verifyAllCaseEvidence() {
  const btn = document.getElementById('topbarVerifyBtn');
  if (btn) btn.disabled = true;
  try {
    const results = [];
    for (const ev of state.evidence) {
      const r = await apiFetch(`/api/v1/evidence/${ev.id}/verify`, { method: 'POST' });
      results.push(r);
    }
    const auditRes = await apiFetch(`/api/v1/audit?case_id=${state.activeCaseId}`);
    state.auditData = auditRes;
    updateTopbarAndCounts();
    showToast(`Verified ${results.length}/${results.length} evidence items & audit chain head hash`);
    const outBox = document.getElementById('integrityVerificationOutput');
    if (outBox) {
      outBox.innerHTML = `<span class="badge badge-verified" style="padding:4px 8px;">All ${results.length} items &amp; audit chain (${esc(auditRes.verification.head_hash.slice(0, 16))}…) verified</span>`;
    }
  } catch (err) {
    showToast('Batch verification failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ==========================================================================
   3. ARTIFACTS EXPLORER
   ========================================================================== */
function getFilteredArtifacts() {
  return state.artifacts.filter((a) => {
    if (state.artifactFilterModule !== 'all' && a.module !== state.artifactFilterModule) {
      return false;
    }
    if (state.artifactSuspiciousOnly && !a.is_suspicious) {
      return false;
    }
    if (state.artifactSearch) {
      const q = state.artifactSearch.toLowerCase();
      const blob = `${a.title} ${a.summary} ${a.category} ${a.mitre_technique || ''} ${JSON.stringify(a.attributes)}`.toLowerCase();
      if (!blob.includes(q)) return false;
    }
    return true;
  });
}

function renderArtifactRowsHtml() {
  const filtered = getFilteredArtifacts();
  if (!filtered.length) {
    return '<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:24px;">No matching artifacts found. Adjust module filter or search query.</td></tr>';
  }
  return filtered
    .map(
      (a) => `
      <tr>
        <td class="mono tabular" style="white-space:nowrap;font-size:11px;color:var(--text-muted);">${esc(a.timestamp || a.created_at)}</td>
        <td><span class="badge badge-case">${esc(a.category)}</span></td>
        <td>${severityBadge(a.severity)}</td>
        <td>${a.mitre_technique ? `<span class="badge badge-mitre">${esc(a.mitre_technique)}</span>` : '<span style="color:var(--text-muted);">&mdash;</span>'}</td>
        <td>
          <div style="font-weight:600;color:var(--text-primary);">${esc(a.title)}</div>
          <div style="color:var(--text-secondary);font-size:12px;margin-top:2px;">${esc(a.summary)}</div>
          <details style="margin-top:4px;">
            <summary style="cursor:pointer;font-size:11px;color:var(--accent-blue);">Inspect Technical Attributes</summary>
            <pre class="code-block" style="margin-top:6px;max-height:160px;">${esc(JSON.stringify(a.attributes, null, 2))}</pre>
          </details>
        </td>
      </tr>`
    )
    .join('');
}

function renderArtifactsTab() {
  const modules = [
    ['all', `All (${state.artifacts.length})`],
    ['filesystem', 'File System (NTFS $MFT / PE)'],
    ['browser', 'Browser (Chrome / Edge / Firefox)'],
    ['windows', 'Windows (Registry / Logs / Prefetch)'],
    ['memory', 'Memory Artifacts'],
    ['network', 'Network (PCAP)'],
  ];

  const filteredCount = getFilteredArtifacts().length;

  return `
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="m21.44 11.05-9.19 9.19a6 6 0 0 1-8.49-8.49l8.57-8.57A4 4 0 1 1 18 8.84l-8.59 8.57a2 2 0 0 1-2.83-2.83l8.49-8.48"/></svg>
            <span>Forensic Artifacts Inspector (<span id="artifactsResultCount" class="tabular">${filteredCount}</span>)</span>
          </div>
          <div class="panel-subtitle">Extracted forensic traces classified across 5 analysis engines</div>
        </div>
        <div class="filter-toolbar">
          <label style="font-size:11.5px;display:flex;align-items:center;gap:6px;cursor:pointer;color:var(--text-secondary);">
            <input type="checkbox" ${state.artifactSuspiciousOnly ? 'checked' : ''} onchange="toggleArtifactSuspicious(this.checked)" />
            Suspicious Indicators Only
          </label>
          <input
            type="search"
            id="artifactSearchInput"
            class="input"
            style="width:240px;font-size:12px;"
            aria-label="Search artifacts"
            placeholder="Search filename, URL, hash, Event ID…"
            value="${esc(state.artifactSearch)}"
            oninput="onArtifactSearch(this.value)"
          />
        </div>
      </div>

      <div class="pill-bar" style="margin-bottom:14px;">
        ${modules
          .map(
            ([mKey, mLabel]) => `
            <button type="button" class="pill-btn ${state.artifactFilterModule === mKey ? 'active' : ''}" onclick="setArtifactModule('${mKey}')">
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
              <th>Category</th>
              <th>Severity</th>
              <th>MITRE Technique</th>
              <th>Artifact Title &amp; Technical Attributes</th>
            </tr>
          </thead>
          <tbody id="artifactsTableBody">${renderArtifactRowsHtml()}</tbody>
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
  const tbody = document.getElementById('artifactsTableBody');
  const cnt = document.getElementById('artifactsResultCount');
  if (tbody) tbody.innerHTML = renderArtifactRowsHtml();
  if (cnt) cnt.textContent = getFilteredArtifacts().length;
}

/* ==========================================================================
   4. MEMORY FORENSICS (Volatility 3 Integration)
   ========================================================================== */
function renderMemoryTab() {
  const filtered = state.memoryFindings.filter((m) =>
    state.memoryFilterType ? m.finding_type === state.memoryFilterType : true
  );

  const tabs = [
    ['', `All Findings (${state.memoryFindings.length})`],
    ['process_enumeration', 'Process Tree (pslist / pstree)'],
    ['network_connection', 'Active Sockets (netscan)'],
    ['loaded_module', 'Loaded DLLs (ldrmodules)'],
    ['malware_indicator', 'RWX Injection (malfind)'],
  ];

  const rows = filtered
    .map(
      (m) => `
      <tr>
        <td><span class="badge badge-case">${esc(m.plugin_name)}</span></td>
        <td class="mono tabular" style="font-size:11.5px;">${m.pid !== null ? `PID ${m.pid}` : '&mdash;'}${m.ppid ? ` <span style="color:var(--text-muted);">(PPID ${m.ppid})</span>` : ''}</td>
        <td><strong style="color:var(--text-primary);">${esc(m.process_name || 'System')}</strong></td>
        <td>${severityBadge(m.severity)}</td>
        <td>
          <div style="color:var(--text-secondary);font-size:12px;">${esc(m.summary)}</div>
          <details style="margin-top:4px;">
            <summary style="cursor:pointer;font-size:11px;color:var(--accent-blue);">Inspect Memory VAD / Protection Details</summary>
            <pre class="code-block" style="margin-top:6px;max-height:160px;">${esc(JSON.stringify(m.details, null, 2))}</pre>
          </details>
        </td>
      </tr>`
    )
    .join('');

  return `
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="2" y="8" width="20" height="8" rx="2"/><path d="M6 19v-3"/><path d="M10 19v-3"/><path d="M14 19v-3"/><path d="M18 19v-3"/></svg>
            <span>Volatile Memory Analysis Studio</span>
          </div>
          <div class="panel-subtitle">Integrated Volatility 3 plugins &amp; physical memory inspection</div>
        </div>
        <span class="badge badge-verified">VOLATILITY COMPATIBLE</span>
      </div>

      <div class="pill-bar" style="margin-bottom:14px;">
        ${tabs
          .map(
            ([k, label]) => `
            <button type="button" class="pill-btn ${state.memoryFilterType === k ? 'active' : ''}" onclick="setMemoryFilter('${k}')">
              ${esc(label)}
            </button>`
          )
          .join('')}
      </div>

      ${
        rows
          ? `<div class="table-wrap">
              <table class="forensic-table">
                <thead>
                  <tr>
                    <th>Plugin</th>
                    <th>PID / PPID</th>
                    <th>Process Context</th>
                    <th>Severity</th>
                    <th>Forensic Findings &amp; Memory Allocation Details</th>
                  </tr>
                </thead>
                <tbody>${rows}</tbody>
              </table>
            </div>`
          : renderEmptyState(
              'No Memory Findings',
              'Ingest a physical memory dump (.dmp / .raw) in the Evidence Vault to populate Volatility plugin findings.',
              '<button type="button" class="btn btn-primary btn-sm" onclick="switchTab(\'evidence\')">Go to Evidence Vault</button>'
            )
      }
    </div>
  `;
}

function setMemoryFilter(ftype) {
  state.memoryFilterType = ftype;
  renderCurrentTab();
}

/* ==========================================================================
   5. SUPER-TIMELINE RECONSTRUCTION
   ========================================================================== */
function getFilteredTimelineEvents() {
  const tl = state.timelineData || { events: [] };
  return (tl.events || []).filter((e) => {
    if (state.timelineFilterModule !== 'all' && e.source_module !== state.timelineFilterModule) {
      return false;
    }
    if (state.timelineFilterSeverity === 'SUSPICIOUS') {
      if (!['MEDIUM', 'HIGH', 'CRITICAL'].includes(e.severity)) return false;
    }
    if (state.timelineSearch) {
      const q = state.timelineSearch.toLowerCase();
      const blob = `${e.timestamp} ${e.source_module} ${e.kill_chain_phase || ''} ${e.mitre_technique || ''} ${e.process_or_object || ''} ${e.description}`.toLowerCase();
      if (!blob.includes(q)) return false;
    }
    return true;
  });
}

function renderTimelineRowsHtml() {
  const events = getFilteredTimelineEvents();
  if (!events.length) {
    return '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:24px;">No timeline events match the active filters.</td></tr>';
  }
  return events
    .map(
      (e) => `
      <tr>
        <td class="mono tabular" style="white-space:nowrap;font-size:11.5px;color:var(--accent-blue);">${esc(e.timestamp)}</td>
        <td><span class="badge badge-case">${esc(e.source_module)}</span></td>
        <td>${severityBadge(e.severity)}</td>
        <td style="font-size:11.5px;color:var(--text-secondary);">${esc(e.kill_chain_phase || '—')}</td>
        <td>${e.mitre_technique ? `<span class="badge badge-mitre">${esc(e.mitre_technique)}</span>` : '<span style="color:var(--text-muted);">&mdash;</span>'}</td>
        <td class="mono" style="font-size:11px;color:var(--text-primary);">${esc(e.process_or_object || '—')}</td>
        <td style="font-size:12px;color:var(--text-secondary);">${esc(e.description)}</td>
      </tr>`
    )
    .join('');
}

function renderTimelineTab() {
  const tl = state.timelineData || { events: [], attack_clusters: [] };
  const clustersHtml = (tl.attack_clusters || [])
    .map(
      (cl) => `
      <div class="cluster-card">
        <div class="cluster-phase">${esc(cl.phase)}</div>
        <div class="cluster-time">
          ${esc(cl.start_time.slice(11, 19))} &rarr; ${esc(cl.end_time.slice(11, 19))} UTC &bull; ${cl.event_count} events
        </div>
        <div style="display:flex;gap:4px;flex-wrap:wrap;margin-bottom:8px;">
          ${(cl.techniques || []).map((t) => `<span class="badge badge-mitre">${esc(t)}</span>`).join('')}
        </div>
        <ul style="margin:0;padding-left:14px;font-size:11.5px;color:var(--text-secondary);line-height:1.45;">
          ${(cl.highlights || [])
            .slice(0, 3)
            .map((h) => `<li style="margin-bottom:3px;">${esc(h.description.slice(0, 100))}</li>`)
            .join('')}
        </ul>
      </div>`
    )
    .join('');

  const filteredEvents = getFilteredTimelineEvents();
  const sourceMods = ['all', 'filesystem', 'windows', 'memory', 'browser', 'network'];

  return `
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
            <span>MITRE ATT&amp;CK Kill-Chain Phase Clusters</span>
          </div>
          <div class="panel-subtitle">Temporal correlation of high-severity events mapped to adversary tactics</div>
        </div>
        <button type="button" id="recorrelateTimelineBtn" class="btn btn-primary btn-sm" onclick="triggerTimelineReconstruct()">Re-Correlate Timeline</button>
      </div>
      ${
        clustersHtml
          ? `<div class="cluster-grid">${clustersHtml}</div>`
          : renderEmptyState('No Attack Clusters Identified', 'Run timeline correlation after evidence extraction to group adversary phases.')
      }
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Chronological Unified Super-Timeline (<span id="timelineResultCount" class="tabular">${filteredEvents.length}</span> events)</div>
          <div class="panel-subtitle">Normalized ISO-8601 UTC chronological progression across all sources</div>
        </div>
        <div class="filter-toolbar">
          <div class="pill-bar">
            <button type="button" class="pill-btn ${state.timelineFilterSeverity === 'all' ? 'active' : ''}" onclick="setTimelineSeverity('all')">All Events</button>
            <button type="button" class="pill-btn ${state.timelineFilterSeverity === 'SUSPICIOUS' ? 'active' : ''}" onclick="setTimelineSeverity('SUSPICIOUS')">Attack Chain Only</button>
          </div>
          <input
            type="search"
            class="input"
            style="width:210px;"
            aria-label="Filter timeline events"
            placeholder="Filter process, MITRE, phase…"
            value="${esc(state.timelineSearch)}"
            oninput="onTimelineSearch(this.value)"
          />
        </div>
      </div>

      <div class="pill-bar" style="margin-bottom:12px;">
        ${sourceMods
          .map(
            (m) => `
          <button type="button" class="pill-btn ${state.timelineFilterModule === m ? 'active' : ''}" onclick="setTimelineModule('${m}')">
            ${m === 'all' ? 'All Sources' : esc(m.charAt(0).toUpperCase() + m.slice(1))}
          </button>`
          )
          .join('')}
      </div>

      <div class="table-wrap">
        <table class="forensic-table">
          <thead>
            <tr>
              <th>Timestamp (UTC)</th>
              <th>Source</th>
              <th>Severity</th>
              <th>Adversary Phase</th>
              <th>MITRE</th>
              <th>Process / Target</th>
              <th>Event Narrative</th>
            </tr>
          </thead>
          <tbody id="timelineTableBody">${renderTimelineRowsHtml()}</tbody>
        </table>
      </div>
    </div>
  `;
}

function setTimelineSeverity(sev) {
  state.timelineFilterSeverity = sev;
  renderCurrentTab();
}

function setTimelineModule(mod) {
  state.timelineFilterModule = mod;
  renderCurrentTab();
}

function onTimelineSearch(val) {
  state.timelineSearch = val;
  const tbody = document.getElementById('timelineTableBody');
  const cnt = document.getElementById('timelineResultCount');
  if (tbody) tbody.innerHTML = renderTimelineRowsHtml();
  if (cnt) cnt.textContent = getFilteredTimelineEvents().length;
}

async function triggerTimelineReconstruct() {
  const btn = document.getElementById('recorrelateTimelineBtn');
  if (btn) btn.disabled = true;
  try {
    await apiFetch(`/api/v1/cases/${state.activeCaseId}/timeline/reconstruct`, {
      method: 'POST',
    });
    showToast('Super-Timeline successfully re-correlated');
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Timeline correlation failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ==========================================================================
   6. THREAT INTELLIGENCE (YARA & SIGMA)
   ========================================================================== */
function renderThreatIntelTab() {
  const filteredDets = state.detections.filter((d) =>
    state.detectionFilterEngine === 'all' ? true : d.engine_type === state.detectionFilterEngine
  );

  const sortedDets = sortItems(filteredDets, 'detections', {
    engine_type: (d) => d.engine_type,
    rule_name: (d) => d.rule_name,
    severity: (d) => severityRank(d.severity),
  });

  const detRows = sortedDets
    .map(
      (d) => `
      <tr>
        <td><span class="badge badge-case">${esc(d.engine_type)}</span></td>
        <td><strong style="color:var(--text-primary);">${esc(d.rule_name)}</strong></td>
        <td>${severityBadge(d.severity)}</td>
        <td>${d.mitre_technique ? `<span class="badge badge-mitre">${esc(d.mitre_technique)}</span>` : '<span style="color:var(--text-muted);">&mdash;</span>'}</td>
        <td class="mono" style="font-size:11px;color:var(--sev-high-text);">${esc(d.indicator_value)}</td>
        <td style="font-size:12px;color:var(--text-secondary);">${esc(d.description)}</td>
      </tr>`
    )
    .join('');

  const engines = [
    ['all', `All (${state.detections.length})`],
    ['YARA', 'YARA'],
    ['SIGMA', 'Sigma'],
    ['IOC_DOMAIN', 'IOC Domains'],
    ['IOC_IP', 'IOC IPs'],
  ];

  const defaultYara =
    state.rulesCatalog?.yara_raw ||
    `rule Custom_Ransomware_Hunt {\n    meta:\n        author = "Mohamed Lefi"\n        severity = "CRITICAL"\n        mitre_technique = "T1486"\n        description = "Hunt for shadow copy deletion and encryption markers"\n    strings:\n        $s1 = "vssadmin.exe delete shadows" ascii wide nocase\n        $s2 = ".nightfall_locked" ascii wide nocase\n    condition:\n        any of them\n}`;

  const defaultSigma =
    state.rulesCatalog?.sigma_raw ||
    `title: Custom PowerShell Encoded Command Hunt\nid: sigma-custom-hunt-01\nstatus: experimental\ndescription: Detects encoded PowerShell execution\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    command_line|contains:\n      - '-Enc'\n      - 'DownloadString'\n  condition: selection\nlevel: critical\ntags:\n  - attack.t1059.001`;

  return `
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
            <span>Active Threat Detections (<span class="tabular">${filteredDets.length}</span>)</span>
          </div>
          <div class="panel-subtitle">Rule matches against file system streams, physical memory, and Windows events</div>
        </div>
        <button type="button" id="rescanThreatIntelBtn" class="btn btn-primary btn-sm" onclick="runFullThreatIntelScan()">Re-Scan Threat Rules</button>
      </div>

      <div class="pill-bar" style="margin-bottom:12px;">
        ${engines
          .map(
            ([k, lbl]) => `
          <button type="button" class="pill-btn ${state.detectionFilterEngine === k ? 'active' : ''}" onclick="setDetectionEngine('${k}')">
            ${esc(lbl)}
          </button>`
          )
          .join('')}
      </div>

      ${
        detRows
          ? `<div class="table-wrap">
              <table class="forensic-table">
                <thead>
                  <tr>
                    ${renderSortTh('detections', 'engine_type', 'Engine')}
                    ${renderSortTh('detections', 'rule_name', 'Rule / Signature')}
                    ${renderSortTh('detections', 'severity', 'Severity')}
                    <th>MITRE</th>
                    <th>Matched Tokens / Hashes</th>
                    <th>Forensic Findings Context</th>
                  </tr>
                </thead>
                <tbody>${detRows}</tbody>
              </table>
            </div>`
          : renderEmptyState('No Threat Detections Recorded', 'Run a YARA, Sigma, and IOC feed scan against ingested evidence.')
      }
    </div>

    <div class="grid-2">
      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">YARA Rule Compiler &amp; Scanner</div>
          <button type="button" class="btn btn-primary btn-sm" onclick="evaluateCustomYara()">Scan YARA</button>
        </div>
        <textarea id="customYaraEditor" class="textarea" rows="12" aria-label="Custom YARA rule editor">${esc(defaultYara)}</textarea>
      </div>

      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Sigma YAML Rule Engine</div>
          <button type="button" class="btn btn-primary btn-sm" onclick="evaluateCustomSigma()">Evaluate Sigma</button>
        </div>
        <textarea id="customSigmaEditor" class="textarea" rows="12" aria-label="Custom Sigma YAML editor">${esc(defaultSigma)}</textarea>
      </div>
    </div>
  `;
}

function setDetectionEngine(eng) {
  state.detectionFilterEngine = eng;
  renderCurrentTab();
}

async function runFullThreatIntelScan() {
  const btn = document.getElementById('rescanThreatIntelBtn');
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch(`/api/v1/cases/${state.activeCaseId}/threat-intel/scan`, {
      method: 'POST',
      body: JSON.stringify({}),
    });
    showToast(
      `Threat Intel scan finished: ${res.new_ioc_matches} IOC, ${res.new_yara_matches} YARA, ${res.new_sigma_matches} Sigma hits`
    );
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Threat intel scan failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function evaluateCustomYara() {
  const yaraText = document.getElementById('customYaraEditor')?.value || '';
  try {
    const res = await apiFetch(`/api/v1/cases/${state.activeCaseId}/threat-intel/scan`, {
      method: 'POST',
      body: JSON.stringify({ yara_rule: yaraText }),
    });
    showToast(`YARA scan executed: ${res.new_yara_matches} rule match(es) recorded`);
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('YARA evaluation failed: ' + err.message);
  }
}

async function evaluateCustomSigma() {
  const sigmaYaml = document.getElementById('customSigmaEditor')?.value || '';
  try {
    const res = await apiFetch(`/api/v1/cases/${state.activeCaseId}/threat-intel/scan`, {
      method: 'POST',
      body: JSON.stringify({ sigma_yaml: sigmaYaml }),
    });
    showToast(`Sigma scan executed: ${res.new_sigma_matches} match(es) recorded`);
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Sigma evaluation failed: ' + err.message);
  }
}

/* ==========================================================================
   7. AI ASSISTANT & MCP PLAYGROUND
   ========================================================================== */
function renderAiMcpTab() {
  const ai = state.aiLastResponse || {};
  const mcpTools = state.mcpCatalog?.tools || [];

  const toolOptions = mcpTools
    .map((t) => `<option value="${esc(t.name)}">${esc(t.name)} — ${esc(t.description.slice(0, 55))}…</option>`)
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
      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div>
            <div class="panel-title">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 2a4 4 0 0 0-4 4v1H6a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-2V6a4 4 0 0 0-4-4z"/><circle cx="9" cy="13" r="1"/><circle cx="15" cy="13" r="1"/></svg>
              <span>AI Investigation Assistant</span>
            </div>
            <div class="panel-subtitle">Natural language query engine grounded on evidence graph</div>
          </div>
          <span class="badge badge-mitre">NL REASONING</span>
        </div>

        <div class="pill-bar" style="margin-bottom:10px;">
          <button type="button" class="pill-btn" onclick="askAiPreset('Show suspicious activity before ransomware execution')">
            Pre-ransomware activity
          </button>
          <button type="button" class="pill-btn" onclick="askAiPreset('Analyze memory process injection and Volatility malfind findings')">
            Memory injection
          </button>
          <button type="button" class="pill-btn" onclick="askAiPreset('What Windows persistence mechanisms were created?')">
            Persistence mechanisms
          </button>
        </div>

        <div style="display:flex;gap:6px;margin-bottom:12px;">
          <input id="aiQueryInput" class="input" aria-label="Ask AI investigation assistant" value="${esc(ai.query || 'Show suspicious activity before ransomware execution')}" placeholder="Ask a question about this incident…" />
          <button type="button" id="submitAiBtn" class="btn btn-primary" onclick="submitAiQuery()">Query AI</button>
        </div>

        <div style="background:var(--bg-panel);border:1px solid var(--border-subtle);border-radius:var(--radius-md);padding:14px;">
          <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.05em;color:var(--accent-blue);font-weight:700;margin-bottom:4px;">
            Synthesized Executive Assessment
          </div>
          <div style="font-weight:600;font-size:13px;color:var(--text-primary);margin-bottom:10px;line-height:1.4;">${esc(ai.headline || '')}</div>
          <pre class="code-block" style="max-height:280px;font-size:11.5px;">${esc(ai.answer_markdown || '')}</pre>
        </div>
      </div>

      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div>
            <div class="panel-title">Model Context Protocol (MCP) Live Inspector</div>
            <div class="panel-subtitle">${mcpTools.length} standard tools exposed over Stdio &amp; Streamable HTTP (/mcp)</div>
          </div>
          <span class="badge badge-verified">JSON-RPC 2.0</span>
        </div>

        <div style="margin-bottom:8px;">
          <label class="field-label" for="mcpToolSelector">Select MCP Tool</label>
          <select id="mcpToolSelector" class="select" onchange="onMcpToolSelect(this.value)">
            ${toolOptions}
          </select>
        </div>

        <div style="margin-bottom:8px;">
          <label class="field-label" for="mcpArgsEditor">JSON-RPC Tool Arguments</label>
          <textarea id="mcpArgsEditor" class="textarea" rows="5">${esc(defaultMcpArgs)}</textarea>
        </div>

        <button type="button" id="invokeMcpBtn" class="btn btn-primary" style="width:100%;margin-bottom:10px;" onclick="invokeMcpToolLive()">
          Execute MCP tools/call
        </button>

        <div>
          <label class="field-label" for="mcpResponseViewer">MCP Server Response</label>
          <pre id="mcpResponseViewer" class="code-block" style="max-height:210px;">${esc(
            state.mcpLastResult
              ? JSON.stringify(state.mcpLastResult, null, 2)
              : '// Ready. Click "Execute MCP tools/call" to test tool execution.'
          )}</pre>
        </div>
      </div>
    </div>
  `;
}

async function askAiPreset(q) {
  const input = document.getElementById('aiQueryInput');
  if (input) input.value = q;
  await submitAiQuery();
}

async function submitAiQuery() {
  const q = document.getElementById('aiQueryInput')?.value.trim();
  const btn = document.getElementById('submitAiBtn');
  if (!q) return;
  if (btn) btn.disabled = true;
  try {
    state.aiLastResponse = await apiFetch(`/api/v1/cases/${state.activeCaseId}/ai-query`, {
      method: 'POST',
      body: JSON.stringify({ query: q }),
    });
    renderCurrentTab();
  } catch (err) {
    showToast('AI query failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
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
  const editor = document.getElementById('mcpArgsEditor');
  if (editor) editor.value = JSON.stringify(sampleArgs, null, 2);
}

async function invokeMcpToolLive() {
  const toolName = document.getElementById('mcpToolSelector')?.value;
  const btn = document.getElementById('invokeMcpBtn');
  let args = {};
  try {
    args = JSON.parse(document.getElementById('mcpArgsEditor')?.value || '{}');
  } catch (e) {
    showToast('Invalid JSON in tool arguments: ' + e.message);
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
  if (btn) btn.disabled = true;
  try {
    const rpcRes = await apiFetch('/mcp', {
      method: 'POST',
      body: JSON.stringify(rpcReq),
    });
    state.mcpLastResult = rpcRes;
    const viewer = document.getElementById('mcpResponseViewer');
    if (viewer) viewer.textContent = JSON.stringify(rpcRes, null, 2);
    showToast(`Executed MCP tool '${toolName}' via JSON-RPC`);
  } catch (err) {
    showToast('MCP call failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ==========================================================================
   8. AUDIT LEDGER & REPORTING
   ========================================================================== */
function renderReportingTab() {
  const ver = state.auditData?.verification || {};
  const logs = state.auditData?.logs || [];

  const auditRows = logs
    .map(
      (l) => `
      <tr>
        <td class="mono tabular" style="color:var(--text-muted);">#${l.seq}</td>
        <td class="mono tabular" style="white-space:nowrap;font-size:11px;">${esc(l.timestamp)}</td>
        <td>
          <div style="font-weight:600;color:var(--text-primary);">${esc(l.actor)}</div>
          <span class="badge badge-case" style="font-size:9px;">${esc(l.role)}</span>
        </td>
        <td><span class="badge badge-verified">${esc(l.action)}</span></td>
        <td class="mono" style="font-size:11px;color:var(--text-secondary);">${esc(JSON.stringify(l.details))}</td>
        <td class="mono tabular" style="font-size:10.5px;">
          <div style="color:var(--text-muted);">Prev: ${esc(l.prev_hash.slice(0, 14))}…</div>
          <div style="color:var(--accent-blue);">Hash: ${esc(l.entry_hash.slice(0, 14))}…</div>
        </td>
      </tr>`
    )
    .join('');

  return `
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
            <span>Forensic Investigation Reports</span>
          </div>
          <div class="panel-subtitle">Court-admissible reports with evidence hashes, MITRE kill-chain mapping, and chain of custody</div>
        </div>
        <div style="display:flex;gap:6px;">
          <button type="button" class="btn btn-primary btn-sm" onclick="openHtmlReportWindow()">Printable HTML Report</button>
          <button type="button" id="genMdReportBtn" class="btn btn-secondary btn-sm" onclick="previewMarkdownReport()">Generate Markdown</button>
        </div>
      </div>
      <div id="markdownReportPreviewBox" style="color:var(--text-muted);font-size:12.5px;">
        Click <strong>"Generate Markdown"</strong> to preview the raw forensic report or <strong>"Printable HTML Report"</strong> to open the executive PDF/print layout.
      </div>
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            <span>Cryptographic Hash-Chained Audit Ledger</span>
          </div>
          <div class="panel-subtitle">Mathematical verification of evidence chain of custody (entry_hash = SHA256(prev_hash + entry))</div>
        </div>
        <span class="badge ${ver.valid ? 'badge-verified' : 'badge-critical'}">
          ${ver.valid ? `CHAIN VALID (${ver.total_records} RECORDS)` : 'ALERT: MISMATCH'}
        </span>
      </div>
      <div style="font-size:11.5px;color:var(--text-muted);margin-bottom:10px;word-break:break-all;" class="mono">
        Head Cryptographic Hash: <strong style="color:var(--accent-blue);">${esc(ver.head_hash || 'N/A')}</strong>
      </div>
      ${
        auditRows
          ? `<div class="table-wrap">
              <table class="forensic-table">
                <thead>
                  <tr>
                    <th>Seq</th>
                    <th>Timestamp (UTC)</th>
                    <th>Investigator</th>
                    <th>Action</th>
                    <th>Details</th>
                    <th>Hash Chain Link (Prev &rarr; Entry)</th>
                  </tr>
                </thead>
                <tbody>${auditRows}</tbody>
              </table>
            </div>`
          : renderEmptyState('No Audit Entries Found', 'Actions performed on this case will appear in the cryptographic audit ledger.')
      }
    </div>
  `;
}

function openHtmlReportWindow() {
  if (!state.activeCaseId) return;
  window.open(`/api/v1/cases/${state.activeCaseId}/report?format=html`, '_blank');
}

async function previewMarkdownReport() {
  const btn = document.getElementById('genMdReportBtn');
  if (btn) btn.disabled = true;
  try {
    const rep = await apiFetch(`/api/v1/cases/${state.activeCaseId}/report?format=json`);
    const box = document.getElementById('markdownReportPreviewBox');
    if (box) {
      box.innerHTML = `
        <div style="margin-bottom:8px;font-size:12px;color:var(--sev-verified-text);">
          Saved to: <code>${esc(rep.markdown_report_path)}</code>
        </div>
        <pre class="code-block">${esc(rep.markdown)}</pre>
      `;
    }
    showToast('Forensic report compiled');
  } catch (err) {
    showToast('Failed to compile report: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ==========================================================================
   9. SYSTEM HEALTH & INVESTIGATOR PROFILE MODALS
   ========================================================================== */
async function openSystemHealthModal() {
  try {
    state.healthData = await apiFetch('/api/v1/health');
    updateHealthPill();
  } catch (_) {
    /* use cached healthData */
  }
  const h = state.healthData || {};
  const sec = h.security || {};
  const mcp = h.mcp_server || {};
  const recentAudit = (state.auditData?.logs || []).slice(0, 5);

  const html = `
    <div style="display:flex;flex-direction:column;gap:12px;">
      <div class="grid-2" style="gap:10px;">
        <div class="note-card" style="margin:0;">
          <div class="field-label">Platform Status</div>
          <div style="display:flex;align-items:center;gap:8px;margin-top:4px;">
            <span class="badge ${h.status === 'OPERATIONAL' ? 'badge-verified' : 'badge-critical'}">${esc(h.status || 'UNKNOWN')}</span>
            <span class="mono" style="font-size:11.5px;">v${esc(h.version || '1.0.0')}</span>
          </div>
        </div>
        <div class="note-card" style="margin:0;">
          <div class="field-label">Custody Hash-Chain</div>
          <div style="display:flex;align-items:center;gap:8px;margin-top:4px;">
            <span class="badge ${sec.audit_chain_valid ? 'badge-verified' : 'badge-critical'}">${sec.audit_chain_valid ? 'VERIFIED' : 'INVALID'}</span>
            <span class="mono tabular" style="font-size:11.5px;">${sec.audit_total_records || 0} records</span>
          </div>
        </div>
      </div>

      <div class="note-card" style="margin:0;">
        <div class="field-label">Forensic Engines &amp; Vault</div>
        <div style="font-size:12px;color:var(--text-secondary);line-height:1.6;">
          <div><strong>Memory Engine:</strong> ${esc(h.volatility_engine || 'Built-in')}</div>
          <div><strong>Vault Encryption:</strong> ${esc(sec.vault_encryption || 'Fernet')}</div>
          <div><strong>MCP Server:</strong> ${mcp.tools_count || 0} tools, ${mcp.resources_count || 0} resources, ${mcp.prompts_count || 0} prompts</div>
          <div class="mono" style="font-size:11px;word-break:break-all;margin-top:4px;color:var(--accent-blue);">Head Hash: ${esc(sec.audit_head_hash || 'N/A')}</div>
        </div>
      </div>

      <div>
        <div class="field-label">Recent Case Audit Notifications</div>
        <div class="activity-feed">
          ${
            recentAudit.length
              ? recentAudit
                  .map(
                    (l) => `
                  <div class="activity-item">
                    <div class="activity-main">
                      <div class="activity-title">
                        <span class="badge badge-verified">${esc(l.action)}</span>
                        <span>${esc(l.actor)}</span>
                      </div>
                      <div class="activity-meta mono tabular">#${l.seq} &bull; ${esc(l.timestamp)}</div>
                    </div>
                  </div>`
                  )
                  .join('')
              : '<div style="font-size:12px;color:var(--text-muted);">No recent notifications.</div>'
          }
        </div>
      </div>
    </div>
  `;
  openModal('Platform Telemetry & Custody Status', html);
}

function openInvestigatorModal() {
  const userRows = (state.usersData || [])
    .map(
      (u) => `
      <div class="activity-item" style="align-items:center;">
        <div>
          <div style="font-weight:600;color:var(--text-primary);">${esc(u.full_name)} <span class="mono" style="color:var(--text-muted);font-size:11px;">(@${esc(u.username)})</span></div>
          <div style="font-size:11px;color:var(--text-muted);">${esc(u.email || '')} &bull; Role: <strong style="color:var(--accent-blue);">${esc(u.role)}</strong></div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="switchActiveInvestigator('${esc(u.username)}', '${esc(u.full_name)}', '${esc(u.role)}')">
          ${state.currentUser?.username === u.username ? 'Active' : 'Select'}
        </button>
      </div>`
    )
    .join('');

  const html = `
    <div style="display:flex;flex-direction:column;gap:14px;">
      <div>
        <div class="field-label">Available Forensic Analysts</div>
        <div class="activity-feed">
          ${userRows || '<div style="font-size:12px;color:var(--text-muted);">No user directory loaded.</div>'}
        </div>
      </div>

      <div style="border-top:1px solid var(--border-subtle);padding-top:12px;">
        <div class="field-label">Authenticate with JWT Token</div>
        <div class="grid-2" style="gap:8px;margin-bottom:8px;">
          <input id="loginUsernameInput" class="input" placeholder="Username (e.g. mlefi)" value="${esc(state.currentUser?.username || 'mlefi')}" autocomplete="username" />
          <input id="loginPasswordInput" type="password" class="input" placeholder="Password…" autocomplete="current-password" />
        </div>
        <div style="display:flex;justify-content:flex-end;gap:8px;">
          <button type="button" class="btn btn-secondary btn-sm" onclick="closeModal()">Close</button>
          <button type="button" id="loginSubmitBtn" class="btn btn-primary btn-sm" onclick="submitInvestigatorLogin()">Authenticate</button>
        </div>
      </div>
    </div>
  `;
  openModal('Investigator Identity & RBAC', html);
}

function switchActiveInvestigator(username, fullName, role) {
  state.currentUser = { username, full_name: fullName, role };
  state.authToken = null;
  localStorage.setItem('opendfir_user', JSON.stringify(state.currentUser));
  localStorage.removeItem('opendfir_auth_token');
  updateInvestigatorFooter();
  closeModal();
  showToast(`Active investigator set to ${fullName} (${role})`);
}

async function submitInvestigatorLogin() {
  const username = document.getElementById('loginUsernameInput')?.value.trim();
  const password = document.getElementById('loginPasswordInput')?.value || '';
  const btn = document.getElementById('loginSubmitBtn');
  if (!username || !password) {
    showToast('Username and password are required');
    return;
  }
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    state.authToken = res.access_token;
    state.currentUser = res.user;
    localStorage.setItem('opendfir_auth_token', res.access_token);
    localStorage.setItem('opendfir_user', JSON.stringify(res.user));
    updateInvestigatorFooter();
    closeModal();
    showToast(`Authenticated as ${res.user.full_name} (${res.user.role})`);
  } catch (err) {
    showToast('Authentication failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

window.addEventListener('DOMContentLoaded', initApp);
