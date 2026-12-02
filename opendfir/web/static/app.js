/* ==========================================================================
   OpenDFIR — Comfortable & Full-CRUD Frontend Controller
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
  dashboard: 'Overview',
  cases: 'All Cases',
  evidence: 'Evidence Vault',
  artifacts: 'Forensic Artifacts',
  memory: 'Memory Forensics',
  timeline: 'Super-Timeline',
  threatintel: 'Threat Rules & IOCs',
  ai_mcp: 'AI Assistant & MCP',
  reporting: 'Reports & Audit',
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
  artifactShowAll: false,
  memoryFindings: [],
  memoryFilterType: '',
  timelineData: null,
  timelineFilterModule: 'all',
  timelineFilterSeverity: 'all',
  timelineSearch: '',
  timelineShowAll: false,
  detections: [],
  detectionFilterEngine: 'all',
  rulesCatalog: null,
  aiLastResponse: null,
  mcpCatalog: null,
  mcpLastResult: null,
  auditData: null,
  auditGlobalData: null,
  auditScope: 'case',
  healthData: null,
  usersData: [],
  rbacMatrix: {},
  currentUser: loadSavedUser(),
  authToken: localStorage.getItem('opendfir_auth_token') || null,
  casesFilterStatus: 'all',
  casesFilterSeverity: 'all',
  casesSearch: '',
  pendingUploadFile: null,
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
    /* ignore */
  }
  return { username: 'med', full_name: 'Med', role: 'ADMIN' };
}

/* ==========================================================================
   UTILITIES & ACCESSIBILITY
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
  else if (s === 'VERIFIED' || s === 'CONTAINED' || s === 'CLOSED') cls = 'badge-verified';
  return `<span class="badge ${cls}">${esc(s)}</span>`;
}

function formatNumber(n) {
  return new Intl.NumberFormat('en-US').format(Number(n || 0));
}

function formatBytes(bytes) {
  const b = Number(bytes || 0);
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / (1024 * 1024)).toFixed(2)} MB`;
}

function getInitials(name) {
  return String(name || 'ME')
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
        <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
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
    <div class="skeleton-grid" aria-busy="true" aria-label="Loading workspace">
      ${Array(4)
        .fill(0)
        .map(
          () => `
        <div class="skeleton-card">
          <div class="skeleton-line" style="width:55%;margin-bottom:12px;"></div>
          <div class="skeleton-line" style="width:38%;height:26px;margin-bottom:10px;"></div>
          <div class="skeleton-line" style="width:78%;height:10px;"></div>
        </div>`
        )
        .join('')}
    </div>
    <div class="panel-card">
      <div class="skeleton-line" style="width:30%;height:16px;margin-bottom:16px;"></div>
      <div class="skeleton-line" style="width:92%;margin-bottom:10px;"></div>
      <div class="skeleton-line" style="width:74%;"></div>
    </div>
  `;
}

function renderErrorState(message) {
  return `
    <div class="error-banner" role="alert">
      <div>
        <strong style="color:var(--sev-critical-text);">Could not sync investigation data</strong>
        <div style="font-size:13px;color:var(--text-secondary);margin-top:2px;">${esc(message)}</div>
      </div>
      <button type="button" class="btn btn-primary btn-sm" onclick="retryLoadActiveCase()">Retry</button>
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
    if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * mult;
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

function trashSvg() {
  return '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>';
}

/* ==========================================================================
   MODAL, CONFIRMATION, SIDEBAR & KEYBOARD CONTROLS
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

function openConfirmModal({ title, message, confirmLabel, onConfirmFn }) {
  window.__pendingConfirmAction = onConfirmFn;
  openModal(
    title,
    `
    <div style="display:flex;flex-direction:column;gap:16px;">
      <p style="margin:0;color:var(--text-secondary);font-size:13.5px;line-height:1.55;">${esc(message)}</p>
      <div style="display:flex;justify-content:flex-end;gap:8px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">Cancel</button>
        <button type="button" id="confirmActionBtn" class="btn btn-danger" onclick="executePendingConfirm()">${esc(confirmLabel || 'Delete')}</button>
      </div>
    </div>
    `
  );
}

async function executePendingConfirm() {
  const btn = document.getElementById('confirmActionBtn');
  if (btn) btn.disabled = true;
  try {
    if (typeof window.__pendingConfirmAction === 'function') {
      await window.__pendingConfirmAction();
    }
    closeModal();
  } finally {
    window.__pendingConfirmAction = null;
    if (btn) btn.disabled = false;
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
    state.artifactSearch = e.target.value.trim();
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

  const resp = await fetch(path, { ...options, headers });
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
  else params.delete('case');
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
      updateTopbarAndCounts();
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
  const u = state.currentUser || { full_name: 'Med', role: 'ADMIN' };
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
  if (lbl) lbl.textContent = h.status === 'OPERATIONAL' ? 'Healthy' : h.status;
  if (mcpCount && h.mcp_server?.tools_count) {
    mcpCount.textContent = String(h.mcp_server.tools_count);
  }
}

function renderCaseSelector() {
  const sel = document.getElementById('caseSelector');
  if (!sel) return;
  if (state.cases.length === 0) {
    sel.innerHTML = '<option value="">No cases available</option>';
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
  state.pendingUploadFile = null;
  syncUrlState();
  await loadActiveCaseBundle(newCaseId);
}

async function retryLoadActiveCase() {
  if (state.activeCaseId) await loadActiveCaseBundle(state.activeCaseId);
  else await initApp();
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
    state.auditGlobalData = null;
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
  const caseNumEl = document.getElementById('topCaseNumber');
  const caseTitleEl = document.getElementById('topCaseTitle');
  if (c) {
    if (caseNumEl) caseNumEl.textContent = c.case_number;
    if (caseTitleEl) caseTitleEl.textContent = c.title;
  } else {
    if (caseNumEl) caseNumEl.textContent = 'NONE';
    if (caseTitleEl) caseTitleEl.textContent = 'No active investigation';
  }

  const titleEl = document.getElementById('topSectionTitle');
  if (titleEl) titleEl.textContent = TAB_LABELS[state.currentTab] || 'Overview';

  document.getElementById('navCountCases').textContent = state.cases.length;
  document.getElementById('navCountEvidence').textContent = state.evidence.length;
  document.getElementById('navCountArtifacts').textContent = state.artifacts.length;
  document.getElementById('navCountMemory').textContent = state.memoryFindings.length;
  document.getElementById('navCountTimeline').textContent = state.timelineData
    ? state.timelineData.total_events
    : 0;
  document.getElementById('navCountDetections').textContent = state.detections.length;

  const auditValid = state.auditData?.verification?.valid ?? state.healthData?.security?.audit_chain_valid ?? true;
  const auditEl = document.getElementById('auditHealthIndicator');
  const auditDot = document.getElementById('auditStatusDot');
  if (auditEl) {
    auditEl.textContent = auditValid ? 'VERIFIED' : 'TAMPER ALERT';
    auditEl.classList.toggle('is-error', !auditValid);
  }
  if (auditDot) {
    auditDot.classList.toggle('is-error', !auditValid);
  }
}

function updateNavActiveState() {
  document.querySelectorAll('#sidebarNav .nav-item').forEach((btn) => {
    const isActive = btn.dataset.tab === state.currentTab;
    btn.classList.toggle('active', isActive);
    if (isActive) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  });
  const titleEl = document.getElementById('topSectionTitle');
  if (titleEl) titleEl.textContent = TAB_LABELS[state.currentTab] || 'Overview';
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

  if (state.isLoading && !state.activeCaseData && state.currentTab !== 'cases') {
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
      'No Active Case Selected',
      'Create a new investigation case or select one from All Cases to begin.',
      '<button type="button" class="btn btn-primary btn-sm" onclick="openNewCaseModal()">+ Create New Case</button>'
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
        if (!state.rulesCatalog) state.rulesCatalog = await apiFetch('/api/v1/rules');
        container.innerHTML = renderThreatIntelTab();
        break;
      case 'ai_mcp':
        if (!state.mcpCatalog) state.mcpCatalog = await apiFetch('/api/v1/mcp/catalog');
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
        if (state.auditScope === 'all' && !state.auditGlobalData) {
          state.auditGlobalData = await apiFetch('/api/v1/audit');
        }
        container.innerHTML = renderReportingTab();
        break;
    }
  } catch (err) {
    container.innerHTML = renderErrorState(err.message);
  }
}

/* ==========================================================================
   1. OVERVIEW (CLEAN & COMFORTABLE)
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
    { num: '1', title: 'Evidence Vault', meta: `${state.evidence.length} sealed`, done: hasEvidence, active: !hasEvidence, tab: 'evidence' },
    { num: '2', title: 'Artifacts', meta: `${state.artifacts.length} extracted`, done: hasArtifacts, active: hasEvidence && !hasArtifacts, tab: 'artifacts' },
    { num: '3', title: 'Rules & Memory', meta: `${state.detections.length} rule hits`, done: hasAnalysis, active: hasArtifacts && !hasAnalysis, tab: 'threatintel' },
    { num: '4', title: 'Timeline', meta: `${state.timelineData?.total_events || 0} events`, done: hasTimeline, active: hasAnalysis && !hasTimeline, tab: 'timeline' },
    { num: '5', title: 'Report', meta: hasReport ? 'Compiled' : 'Ready', done: hasReport, active: hasTimeline && !hasReport, tab: 'reporting' },
  ];

  return `
    <div class="workflow-stepper" role="region" aria-label="Investigation progress">
      ${steps
        .map(
          (s) => `
        <button type="button" class="workflow-step ${s.done ? 'is-complete' : s.active ? 'is-active' : ''}" onclick="switchTab('${s.tab}')">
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
    { key: 'CRITICAL', color: 'var(--sev-critical-solid)', val: counts.CRITICAL },
    { key: 'HIGH', color: 'var(--sev-high-solid)', val: counts.HIGH },
    { key: 'MEDIUM', color: 'var(--sev-medium-solid)', val: counts.MEDIUM },
    { key: 'INFO', color: 'var(--sev-info-solid)', val: counts.INFO },
  ];

  let offset = 0;
  const rects = segments
    .filter((s) => s.val > 0)
    .map((s) => {
      const pct = (s.val / total) * 100;
      const r = `<rect x="${offset.toFixed(2)}%" y="0" width="${pct.toFixed(2)}%" height="14" fill="${s.color}" />`;
      offset += pct;
      return r;
    })
    .join('');

  return `
    <div class="panel-card" style="margin-bottom:0;">
      <div class="panel-header">
        <div>
          <div class="panel-title">Severity Breakdown</div>
          <div class="panel-subtitle">${items.length} total findings &amp; artifacts across this case</div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="switchTab('threatintel')">Threat Rules</button>
      </div>

      <svg class="stacked-bar-svg" viewBox="0 0 400 14" preserveAspectRatio="none" role="img" aria-label="Severity distribution chart">
        ${rects || '<rect x="0" y="0" width="100%" height="14" fill="var(--border-subtle)" />'}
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
    </div>
  `;
}

function renderArtifactSourcesCard() {
  const modCounts = { windows: 0, memory: 0, browser: 0, filesystem: 0, network: 0 };
  state.artifacts.forEach((a) => {
    if (a.module in modCounts) modCounts[a.module] += 1;
  });
  const maxMod = Math.max(1, ...Object.values(modCounts));

  return `
    <div class="panel-card" style="margin-bottom:0;">
      <div class="panel-header">
        <div>
          <div class="panel-title">Artifact Sources</div>
          <div class="panel-subtitle">Extracted records grouped by forensic analyzer</div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="switchTab('artifacts')">Inspect All</button>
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
          <div style="font-weight:600;">${esc(p.filename)}</div>
          <div class="mono tabular" style="color:var(--text-muted);font-size:11.5px;">${esc(p.sha256.slice(0, 18))}…</div>
        </td>
        <td style="color:var(--text-secondary);">${esc(p.evidence_type)}</td>
        <td>
          <div class="risk-meter">
            <div class="risk-meter-track">
              <div class="risk-meter-fill" style="width:${p.risk_score}%;background:${
                p.risk_score >= 65 ? 'var(--sev-critical-solid)' : p.risk_score >= 35 ? 'var(--sev-high-solid)' : 'var(--accent-blue)'
              };"></div>
            </div>
            <strong class="mono tabular">${p.risk_score}</strong>
          </div>
        </td>
        <td>${severityBadge(p.risk_score >= 65 ? 'CRITICAL' : p.risk_score >= 35 ? 'HIGH' : 'INFO')}</td>
        <td class="mono tabular" style="color:var(--text-secondary);">${p.suspicious_artifacts} susp / ${p.threat_detections} hits</td>
        <td style="color:var(--text-secondary);">${esc((p.key_findings || []).join(' • ') || 'Baseline')}</td>
      </tr>`
    )
    .join('');

  const notesHtml = (c.notes || [])
    .map(
      (n) => `
      <div class="note-card">
        <div class="note-card-header">
          <div style="display:flex;align-items:center;gap:8px;">
            <strong style="font-size:13px;">${esc(n.author)}</strong>
            <span class="badge badge-case">${esc(n.note_type)}</span>
            <span class="mono tabular" style="color:var(--text-muted);font-size:11.5px;">${esc(n.created_at)}</span>
          </div>
          <button
            type="button"
            class="icon-btn icon-btn--danger"
            onclick="confirmDeleteNote('${esc(n.id)}')"
            aria-label="Delete note"
            title="Remove note"
          >${trashSvg()}</button>
        </div>
        <div style="color:var(--text-secondary);font-size:13.5px;line-height:1.55;">${esc(n.content)}</div>
      </div>`
    )
    .join('');

  return `
    <!-- Case Hero Card -->
    <div class="case-hero-card">
      <div class="case-hero-top">
        <div style="min-width:0;flex:1;">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span class="mono-pill">${esc(c.case_number)}</span>
            ${severityBadge(c.severity)}
            ${severityBadge(c.status)}
          </div>
          <h2 class="case-hero-title">${esc(c.title)}</h2>
          <p class="case-hero-desc">${esc(c.description || 'No incident summary recorded.')}</p>
          <div class="case-hero-meta">
            <span>Lead: <strong style="color:var(--text-primary);">${esc(c.assigned_investigator)}</strong></span>
            <span>&bull;</span>
            <span>${mitreSet.size} MITRE ATT&amp;CK techniques</span>
            ${(c.tags || []).map((t) => `<span class="mono-pill">#${esc(t)}</span>`).join('')}
          </div>
        </div>

        <div class="case-hero-controls">
          <select id="caseStatusSelect" class="select" style="width:155px;" aria-label="Change case status" onchange="updateCaseStatus(this.value)">
            ${['OPEN', 'IN_PROGRESS', 'CONTAINED', 'CLOSED']
              .map((st) => `<option value="${st}" ${c.status === st ? 'selected' : ''}>${st}</option>`)
              .join('')}
          </select>
          <button type="button" class="btn btn-secondary btn-sm" onclick="openEditCaseModal('${esc(c.id)}')">Edit Case</button>
          <button type="button" class="btn btn-danger btn-sm" onclick="confirmDeleteCase('${esc(c.id)}')" title="Delete this case">
            ${trashSvg()}
            <span>Delete</span>
          </button>
        </div>
      </div>
    </div>

    ${renderWorkflowStepper()}

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Evidence Sealed</div>
        <div class="kpi-value-row">
          <div class="kpi-value">${state.evidence.length}</div>
          <span class="badge badge-verified">VAULT</span>
        </div>
        <div class="kpi-sub">SHA-256 &amp; AES-Fernet encrypted</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Suspicious Artifacts</div>
        <div class="kpi-value-row">
          <div class="kpi-value kpi-value--high">${suspCount}</div>
          <span class="mono-pill">${state.artifacts.length} total</span>
        </div>
        <div class="kpi-sub">${critMem} high/critical memory indicators</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Threat Detections</div>
        <div class="kpi-value-row">
          <div class="kpi-value kpi-value--critical">${state.detections.length}</div>
          <span class="badge badge-critical">RULES HIT</span>
        </div>
        <div class="kpi-sub">YARA, Sigma &amp; IOC matches</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Timeline Events</div>
        <div class="kpi-value-row">
          <div class="kpi-value">${state.timelineData?.total_events || 0}</div>
          <span class="mono-pill">${(state.timelineData?.attack_clusters || []).length} phases</span>
        </div>
        <div class="kpi-sub">Normalized UTC ISO-8601</div>
      </div>
    </div>

    <div class="grid-2" style="margin-bottom:20px;">
      ${renderSeverityDistributionCard()}
      ${renderArtifactSourcesCard()}
    </div>

    <!-- Risk Prioritization Matrix -->
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Evidence Risk Prioritization</div>
          <div class="panel-subtitle">Automated scoring computed from artifact anomalies, memory injections, and rule hits</div>
        </div>
      </div>
      ${
        prioRows
          ? `<div class="table-wrap">
              <table class="forensic-table">
                <thead>
                  <tr>
                    ${renderSortTh('prio', 'filename', 'Evidence File')}
                    ${renderSortTh('prio', 'evidence_type', 'Type')}
                    ${renderSortTh('prio', 'risk_score', 'Risk Score')}
                    <th>Priority</th>
                    ${renderSortTh('prio', 'suspicious_artifacts', 'Findings')}
                    <th>Key Indicators</th>
                  </tr>
                </thead>
                <tbody>${prioRows}</tbody>
              </table>
            </div>`
          : renderEmptyState(
              'No Evidence Prioritized Yet',
              'Upload or ingest evidence in the Evidence Vault to calculate risk scores.',
              '<button type="button" class="btn btn-primary btn-sm" onclick="switchTab(\'evidence\')">Go to Evidence Vault</button>'
            )
      }
    </div>

    <!-- Analyst Notes -->
    <div class="panel-card">
      <div class="panel-header">
        <div class="panel-title">Investigator Notes</div>
      </div>
      <div>${notesHtml || '<div style="color:var(--text-muted);font-size:13px;padding:6px 0;">No notes recorded for this case yet.</div>'}</div>
      <div style="display:flex;gap:10px;margin-top:14px;flex-wrap:wrap;">
        <select id="newNoteType" class="select" style="width:155px;" aria-label="Note category">
          <option value="FINDING">FINDING</option>
          <option value="CONTAINMENT">CONTAINMENT</option>
          <option value="EVIDENCE">EVIDENCE</option>
          <option value="INVESTIGATION">INVESTIGATION</option>
        </select>
        <input id="newNoteContent" class="input" style="flex:1;min-width:240px;" aria-label="New investigator note" placeholder="Write a containment update, finding, or next investigation step…" />
        <button type="button" id="appendNoteBtn" class="btn btn-primary" onclick="submitCaseNote()">Add Note</button>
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
    showToast('Enter a note first');
    return;
  }
  if (btn) btn.disabled = true;
  try {
    await apiFetch(`/api/v1/cases/${state.activeCaseId}/notes`, {
      method: 'POST',
      body: JSON.stringify({
        author: state.currentUser?.full_name || 'Med',
        note_type: noteType,
        content,
      }),
    });
    showToast('Note added and recorded in custody ledger');
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Failed to add note: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

function confirmDeleteNote(noteId) {
  openConfirmModal({
    title: 'Delete Case Note',
    message: 'Remove this note from the case? This deletion will be recorded in the custody audit ledger.',
    confirmLabel: 'Delete Note',
    onConfirmFn: async () => {
      await apiFetch(`/api/v1/cases/${state.activeCaseId}/notes/${noteId}`, { method: 'DELETE' });
      showToast('Note removed');
      await loadActiveCaseBundle(state.activeCaseId);
    },
  });
}

/* ==========================================================================
   2. ALL CASES (FULL CREATE / EDIT / DELETE)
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
    return `<tr><td colspan="7">${renderEmptyState('No Matching Cases', 'Create a new case or clear your filters.', '<button type="button" class="btn btn-primary btn-sm" onclick="openNewCaseModal()">+ New Case</button>')}</td></tr>`;
  }
  return items
    .map(
      (c) => `
      <tr>
        <td class="mono tabular" style="white-space:nowrap;"><strong>${esc(c.case_number)}</strong></td>
        <td>
          <div style="font-weight:600;">${esc(c.title)}</div>
          <div style="font-size:12px;color:var(--text-muted);">Lead: ${esc(c.assigned_investigator)} &bull; <span class="mono tabular">${esc(c.created_at)}</span></div>
        </td>
        <td>${severityBadge(c.severity)}</td>
        <td>${severityBadge(c.status)}</td>
        <td class="mono tabular">${c.evidence_count || 0} items</td>
        <td class="mono tabular">${c.detection_count || 0} hits / ${c.artifact_count || 0} traces</td>
        <td>
          <div style="display:flex;align-items:center;gap:6px;">
            <button type="button" class="btn ${c.id === state.activeCaseId ? 'btn-secondary' : 'btn-primary'} btn-sm" onclick="selectCaseFromQueue('${esc(c.id)}')">
              ${c.id === state.activeCaseId ? 'Active' : 'Open'}
            </button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="openEditCaseModal('${esc(c.id)}')">Edit</button>
            <button type="button" class="icon-btn icon-btn--danger" onclick="confirmDeleteCase('${esc(c.id)}')" aria-label="Delete case ${esc(c.case_number)}" title="Delete case">
              ${trashSvg()}
            </button>
          </div>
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
          <div class="panel-title">All Cases (<span id="casesResultCount" class="tabular">${getFilteredCases().length}</span>)</div>
          <div class="panel-subtitle">Create, open, edit, or delete forensic investigations</div>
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
            aria-label="Search cases"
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
              <th>Incident &amp; Lead</th>
              ${renderSortTh('cases', 'severity', 'Severity')}
              ${renderSortTh('cases', 'status', 'Status')}
              ${renderSortTh('cases', 'evidence_count', 'Evidence')}
              ${renderSortTh('cases', 'detection_count', 'Telemetry')}
              <th>Actions</th>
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
  openModal(
    'Create New Case',
    `
    <div style="display:flex;flex-direction:column;gap:14px;">
      <div>
        <label class="field-label" for="modalCaseTitle">Case Title</label>
        <input id="modalCaseTitle" class="input" placeholder="e.g. Compromised Finance Workstation…" />
      </div>
      <div>
        <label class="field-label" for="modalCaseDesc">Scope &amp; Description</label>
        <textarea id="modalCaseDesc" class="textarea" rows="3" placeholder="Describe the alert, affected hostnames, and investigation goals…"></textarea>
      </div>
      <div class="grid-2" style="gap:12px;">
        <div>
          <label class="field-label" for="modalCaseLead">Lead Investigator</label>
          <input id="modalCaseLead" class="input" value="${esc(state.currentUser?.full_name || 'Med')}" />
        </div>
        <div>
          <label class="field-label" for="modalCaseSev">Severity</label>
          <select id="modalCaseSev" class="select">
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH" selected>HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
        </div>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:4px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">Cancel</button>
        <button type="button" id="createCaseSubmitBtn" class="btn btn-primary" onclick="createCaseFromModal()">Create Case</button>
      </div>
    </div>
    `
  );
}

async function createCaseFromModal() {
  const title = document.getElementById('modalCaseTitle')?.value.trim();
  const description = document.getElementById('modalCaseDesc')?.value.trim();
  const assigned_investigator = document.getElementById('modalCaseLead')?.value.trim();
  const severity = document.getElementById('modalCaseSev')?.value || 'HIGH';
  const btn = document.getElementById('createCaseSubmitBtn');
  if (!title) {
    showToast('Please enter a case title');
    return;
  }
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch('/api/v1/cases', {
      method: 'POST',
      body: JSON.stringify({
        title,
        description,
        assigned_investigator: assigned_investigator || state.currentUser?.full_name || 'Med',
        severity,
        tags: ['DFIR', 'IncidentResponse'],
      }),
    });
    closeModal();
    state.activeCaseId = res.case.id;
    state.currentTab = 'dashboard';
    updateNavActiveState();
    syncUrlState();
    await loadActiveCaseBundle(state.activeCaseId);
    showToast(`Created case ${res.case.case_number}`);
  } catch (err) {
    showToast('Failed to create case: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

function openEditCaseModal(caseId) {
  const c = state.cases.find((x) => x.id === caseId) || state.activeCaseData;
  if (!c) return;
  openModal(
    `Edit Case ${c.case_number}`,
    `
    <div style="display:flex;flex-direction:column;gap:14px;">
      <div>
        <label class="field-label" for="editCaseTitle">Case Title</label>
        <input id="editCaseTitle" class="input" value="${esc(c.title)}" />
      </div>
      <div>
        <label class="field-label" for="editCaseDesc">Description</label>
        <textarea id="editCaseDesc" class="textarea" rows="3">${esc(c.description || '')}</textarea>
      </div>
      <div class="grid-2" style="gap:12px;">
        <div>
          <label class="field-label" for="editCaseLead">Lead Investigator</label>
          <input id="editCaseLead" class="input" value="${esc(c.assigned_investigator)}" />
        </div>
        <div>
          <label class="field-label" for="editCaseSev">Severity</label>
          <select id="editCaseSev" class="select">
            ${['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
              .map((sv) => `<option value="${sv}" ${c.severity === sv ? 'selected' : ''}>${sv}</option>`)
              .join('')}
          </select>
        </div>
      </div>
      <div>
        <label class="field-label" for="editCaseStatus">Status</label>
        <select id="editCaseStatus" class="select">
          ${['OPEN', 'IN_PROGRESS', 'CONTAINED', 'CLOSED']
            .map((st) => `<option value="${st}" ${c.status === st ? 'selected' : ''}>${st}</option>`)
            .join('')}
        </select>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:4px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">Cancel</button>
        <button type="button" id="saveEditCaseBtn" class="btn btn-primary" onclick="saveEditedCase('${esc(c.id)}')">Save Changes</button>
      </div>
    </div>
    `
  );
}

async function saveEditedCase(caseId) {
  const title = document.getElementById('editCaseTitle')?.value.trim();
  const description = document.getElementById('editCaseDesc')?.value.trim();
  const assigned_investigator = document.getElementById('editCaseLead')?.value.trim();
  const severity = document.getElementById('editCaseSev')?.value;
  const status = document.getElementById('editCaseStatus')?.value;
  const btn = document.getElementById('saveEditCaseBtn');
  if (!title) {
    showToast('Title cannot be empty');
    return;
  }
  if (btn) btn.disabled = true;
  try {
    await apiFetch(`/api/v1/cases/${caseId}`, {
      method: 'PATCH',
      body: JSON.stringify({ title, description, assigned_investigator, severity, status }),
    });
    closeModal();
    showToast('Case updated');
    if (caseId === state.activeCaseId) {
      await loadActiveCaseBundle(caseId);
    } else {
      const casesRes = await apiFetch('/api/v1/cases');
      state.cases = casesRes.cases || [];
      renderCaseSelector();
      renderCurrentTab();
    }
  } catch (err) {
    showToast('Update failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

function confirmDeleteCase(caseId) {
  const c = state.cases.find((x) => x.id === caseId) || state.activeCaseData;
  const label = c ? `${c.case_number} (${c.title})` : caseId;
  openConfirmModal({
    title: 'Delete Investigation Case',
    message: `Delete case "${label}"? This removes the case and its extracted artifacts, timeline, and detections from the workspace while logging the deletion in the immutable audit chain.`,
    confirmLabel: 'Delete Case',
    onConfirmFn: async () => {
      await apiFetch(`/api/v1/cases/${caseId}`, { method: 'DELETE' });
      const casesRes = await apiFetch('/api/v1/cases');
      state.cases = casesRes.cases || [];
      if (state.activeCaseId === caseId) {
        state.activeCaseId = state.cases.length ? state.cases[0].id : null;
        state.activeCaseData = null;
        state.evidence = [];
        state.artifacts = [];
        state.memoryFindings = [];
        state.detections = [];
        state.timelineData = null;
      }
      renderCaseSelector();
      syncUrlState();
      if (state.activeCaseId) {
        await loadActiveCaseBundle(state.activeCaseId);
      } else {
        updateTopbarAndCounts();
        renderCurrentTab();
      }
      showToast(`Deleted case ${c?.case_number || ''}`);
    },
  });
}

/* ==========================================================================
   3. EVIDENCE VAULT (DRAG & DROP + DELETE)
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
          <div style="font-weight:600;">${esc(ev.filename)}</div>
          <div style="font-size:12px;color:var(--text-muted);">Host: <code>${esc(ev.source_host)}</code> &bull; By ${esc(ev.acquired_by)}</div>
        </td>
        <td style="color:var(--text-secondary);">${esc(ev.evidence_type)}</td>
        <td class="mono tabular" style="font-size:11.5px;">
          <div>SHA256: ${esc(ev.sha256.slice(0, 14))}…</div>
          <div style="color:var(--text-muted);">MD5: ${esc(ev.md5.slice(0, 14))}…</div>
        </td>
        <td class="mono tabular" style="font-size:12px;">
          <div>${formatBytes(ev.size_bytes)}</div>
          <div style="color:var(--text-muted);font-size:11px;">Entropy: ${ev.metadata?.shannon_entropy ?? 'N/A'}</div>
        </td>
        <td><span class="badge ${ev.integrity_status === 'VERIFIED' ? 'badge-verified' : 'badge-critical'}">${esc(ev.integrity_status)}</span></td>
        <td>
          <div style="display:flex;align-items:center;gap:6px;">
            <button type="button" class="btn btn-secondary btn-sm" onclick="verifySingleEvidence('${esc(ev.id)}')">Verify</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="reanalyzeSingleEvidence('${esc(ev.id)}')">Re-Extract</button>
            <button type="button" class="icon-btn icon-btn--danger" onclick="confirmDeleteEvidence('${esc(ev.id)}')" aria-label="Remove evidence ${esc(ev.filename)}" title="Remove evidence">
              ${trashSvg()}
            </button>
          </div>
        </td>
      </tr>`
    )
    .join('');

  const fileLabel = state.pendingUploadFile
    ? `${state.pendingUploadFile.name} (${formatBytes(state.pendingUploadFile.size)})`
    : 'Drop a forensic file here, or click to browse';

  return `
    <div class="grid-2" style="margin-bottom:20px;">
      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Upload &amp; Seal Evidence</div>
        </div>
        <div
          id="evidenceDropzone"
          class="dropzone"
          tabindex="0"
          role="button"
          aria-label="Select or drop evidence file"
          onclick="document.getElementById('evidenceFileInput')?.click()"
          onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();document.getElementById('evidenceFileInput')?.click();}"
          ondragover="onEvidenceDragOver(event)"
          ondragleave="onEvidenceDragLeave(event)"
          ondrop="onEvidenceDrop(event)"
        >
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="var(--accent-blue)" stroke-width="1.8" aria-hidden="true">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/>
          </svg>
          <div class="dropzone-title" id="dropzoneFileLabel">${esc(fileLabel)}</div>
          <div class="dropzone-sub">Supports $MFT, Chrome/Firefox SQLite, .pf Prefetch, .dmp, .pcap, or JSON</div>
          <input type="file" id="evidenceFileInput" style="display:none;" onchange="onEvidenceFileSelected(this.files[0])" />
        </div>
        <div class="grid-2" style="gap:10px;margin-bottom:10px;">
          <select id="evidenceTypeSelect" class="select" aria-label="Evidence format">
            <option value="auto">Auto-Detect Format</option>
            <option value="disk_image">Disk / NTFS $MFT</option>
            <option value="memory_dump">Memory Dump (.dmp / .raw)</option>
            <option value="browser_profile">Browser SQLite</option>
            <option value="log_file">Windows Logs / Prefetch</option>
            <option value="network_capture">Network Capture (.pcap)</option>
            <option value="individual_file">Individual Binary</option>
          </select>
          <input id="evidenceHostInput" class="input" value="WS-FINANCE-04" aria-label="Source hostname" placeholder="Source hostname…" />
        </div>
        <button type="button" id="uploadEvidenceBtn" class="btn btn-primary" style="width:100%;" onclick="uploadEvidenceFile()">Acquire &amp; Seal in Vault</button>
      </div>

      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Quick Test Samples &amp; Verification</div>
        </div>
        <p style="color:var(--text-secondary);font-size:13px;margin:0 0 14px;">
          Ingest realistic test evidence to evaluate timeline correlation, or verify all sealed hashes against the vault.
        </p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;">
          <button type="button" class="btn btn-secondary btn-sm" onclick="ingestSyntheticSample('ext4_fat32')">+ EXT4 &amp; FAT32 Sample</button>
          <button type="button" class="btn btn-secondary btn-sm" onclick="ingestSyntheticSample('firefox_history')">+ Firefox &amp; Edge Sample</button>
          <button type="button" class="btn btn-secondary btn-sm" onclick="verifyAllCaseEvidence()">Verify All Hashes</button>
        </div>
        <div id="integrityVerificationOutput"></div>
      </div>
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Evidence Chain-of-Custody (<span class="tabular">${state.evidence.length}</span>)</div>
          <div class="panel-subtitle">All files are hashed (SHA-256) and encrypted with AES-Fernet upon ingestion</div>
        </div>
      </div>
      ${
        rows
          ? `<div class="table-wrap">
              <table class="forensic-table">
                <thead>
                  <tr>
                    ${renderSortTh('evidence', 'filename', 'File & Host')}
                    ${renderSortTh('evidence', 'evidence_type', 'Format')}
                    <th>Hashes</th>
                    ${renderSortTh('evidence', 'size_bytes', 'Size & Entropy')}
                    ${renderSortTh('evidence', 'integrity_status', 'Integrity')}
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>${rows}</tbody>
              </table>
            </div>`
          : renderEmptyState(
              'No Evidence in This Case',
              'Drag and drop an evidence file above or ingest a test sample to begin analysis.'
            )
      }
    </div>
  `;
}

function onEvidenceDragOver(e) {
  e.preventDefault();
  document.getElementById('evidenceDropzone')?.classList.add('is-dragover');
}

function onEvidenceDragLeave() {
  document.getElementById('evidenceDropzone')?.classList.remove('is-dragover');
}

function onEvidenceDrop(e) {
  e.preventDefault();
  onEvidenceDragLeave();
  const file = e.dataTransfer?.files?.[0];
  if (file) onEvidenceFileSelected(file);
}

function onEvidenceFileSelected(file) {
  if (!file) return;
  state.pendingUploadFile = file;
  const lbl = document.getElementById('dropzoneFileLabel');
  if (lbl) lbl.textContent = `${file.name} (${formatBytes(file.size)})`;
}

async function uploadEvidenceFile() {
  const fileInput = document.getElementById('evidenceFileInput');
  const file = state.pendingUploadFile || fileInput?.files?.[0];
  const btn = document.getElementById('uploadEvidenceBtn');
  if (!file) {
    showToast('Select or drop an evidence file first');
    return;
  }
  const fd = new FormData();
  fd.append('file', file);
  fd.append('evidence_type', document.getElementById('evidenceTypeSelect').value);
  fd.append('source_host', document.getElementById('evidenceHostInput').value || 'WS-FINANCE-04');

  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Sealing & Analyzing…';
  }
  try {
    await apiFetch(`/api/v1/cases/${state.activeCaseId}/evidence`, { method: 'POST', body: fd });
    state.pendingUploadFile = null;
    showToast('Evidence acquired, sealed in vault, and analyzed');
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Ingestion failed: ' + err.message);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Acquire & Seal in Vault';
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
            summary: 'EXT4 hidden deleted ELF pivot binary recovered from journal',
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
            summary: 'FAT32 deleted archive recovered from USB volume E:\\',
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
            summary: 'Mozilla Firefox visit to exfiltration portal exfil-vault-sync.io',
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
            summary: 'Microsoft Edge download of renamed exfiltration binary svchost_sync.exe',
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
    showToast(`Ingested ${payload.filename}`);
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Sample ingestion failed: ' + err.message);
  }
}

async function verifySingleEvidence(evidenceId) {
  try {
    const res = await apiFetch(`/api/v1/evidence/${evidenceId}/verify`, { method: 'POST' });
    showToast(`Integrity ${res.integrity_status}: SHA-256 verified`);
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Verification failed: ' + err.message);
  }
}

async function reanalyzeSingleEvidence(evidenceId) {
  try {
    await apiFetch(`/api/v1/evidence/${evidenceId}/reanalyze`, { method: 'POST' });
    showToast('Evidence re-extracted');
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Re-extraction failed: ' + err.message);
  }
}

function confirmDeleteEvidence(evidenceId) {
  const ev = state.evidence.find((e) => e.id === evidenceId);
  openConfirmModal({
    title: 'Remove Evidence from Case',
    message: `Remove "${ev?.filename || evidenceId}" from this case? Its derived artifacts and timeline events will be removed, and an EVIDENCE_DELETED entry will be written to the audit chain (sealed vault bytes remain immutable).`,
    confirmLabel: 'Remove Evidence',
    onConfirmFn: async () => {
      await apiFetch(`/api/v1/evidence/${evidenceId}`, { method: 'DELETE' });
      showToast(`Removed ${ev?.filename || 'evidence'}`);
      await loadActiveCaseBundle(state.activeCaseId);
    },
  });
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
    showToast(`Verified ${results.length}/${results.length} evidence items & audit chain`);
    const outBox = document.getElementById('integrityVerificationOutput');
    if (outBox) {
      outBox.innerHTML = `<span class="badge badge-verified">All ${results.length} items &amp; chain (${esc(auditRes.verification.head_hash.slice(0, 14))}…) verified</span>`;
    }
  } catch (err) {
    showToast('Verification failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ==========================================================================
   4. ARTIFACTS EXPLORER
   ========================================================================== */
function getFilteredArtifacts() {
  return state.artifacts.filter((a) => {
    if (state.artifactFilterModule !== 'all' && a.module !== state.artifactFilterModule) return false;
    if (state.artifactSuspiciousOnly && !a.is_suspicious) return false;
    if (state.artifactSearch) {
      const q = state.artifactSearch.toLowerCase();
      const blob = `${a.title} ${a.summary} ${a.category} ${a.mitre_technique || ''} ${JSON.stringify(a.attributes)}`.toLowerCase();
      if (!blob.includes(q)) return false;
    }
    return true;
  });
}

function getArtifactsColCount() {
  const mod = state.artifactFilterModule;
  if (mod === 'filesystem' || mod === 'browser' || mod === 'network') return 6;
  return 5;
}

function getArtifactsHeadersHtml() {
  const mod = state.artifactFilterModule;
  if (mod === 'filesystem') {
    return `
      <tr>
        <th>Timestamp (UTC)</th>
        <th>File / Path</th>
        <th>Size</th>
        <th>Forensic Flags</th>
        <th>Severity</th>
        <th>MITRE &amp; Details</th>
      </tr>`;
  }
  if (mod === 'browser') {
    return `
      <tr>
        <th>Timestamp (UTC)</th>
        <th>Browser</th>
        <th>Activity</th>
        <th>URL &amp; Target Path</th>
        <th>Severity</th>
        <th>MITRE</th>
      </tr>`;
  }
  if (mod === 'windows') {
    return `
      <tr>
        <th>Timestamp (UTC)</th>
        <th>Artifact Source</th>
        <th>Process / Key / Event</th>
        <th>Severity</th>
        <th>MITRE</th>
      </tr>`;
  }
  if (mod === 'network') {
    return `
      <tr>
        <th>Timestamp (UTC)</th>
        <th>Protocol</th>
        <th>Source &rarr; Destination</th>
        <th>Size &amp; Payload</th>
        <th>Severity</th>
        <th>MITRE</th>
      </tr>`;
  }
  return `
    <tr>
      <th>Timestamp (UTC)</th>
      <th>Category</th>
      <th>Severity</th>
      <th>MITRE</th>
      <th>Artifact Details</th>
    </tr>`;
}

function renderArtifactDetailsToggle(attrs) {
  return `
    <details style="margin-top:6px;">
      <summary style="cursor:pointer;font-size:12px;color:var(--accent-blue);">View Technical Attributes</summary>
      <pre class="code-block" style="margin-top:8px;max-height:180px;">${esc(JSON.stringify(attrs, null, 2))}</pre>
    </details>`;
}

function renderArtifactRowsHtml() {
  const filtered = getFilteredArtifacts();
  const cols = getArtifactsColCount();
  if (!filtered.length) {
    return `<tr><td colspan="${cols}" style="text-align:center;color:var(--text-muted);padding:28px;">No matching artifacts found.</td></tr>`;
  }
  const visible = state.artifactShowAll ? filtered : filtered.slice(0, 25);
  const mod = state.artifactFilterModule;

  return visible
    .map((a) => {
      const attrs = a.attributes || {};
      const ts = esc(a.timestamp || a.created_at);
      const mitre = a.mitre_technique ? `<span class="mono-pill">${esc(a.mitre_technique)}</span>` : '—';

      if (mod === 'filesystem') {
        const flags = [];
        if (attrs.is_deleted) flags.push('<span class="badge badge-critical">DELETED</span>');
        if (attrs.timestomped) flags.push('<span class="badge badge-high">TIMESTOMPED</span>');
        if (attrs.is_hidden) flags.push('<span class="badge badge-medium">HIDDEN</span>');
        if (Array.isArray(attrs.alternate_data_streams) && attrs.alternate_data_streams.length) {
          flags.push(`<span class="badge badge-mitre">ADS: ${esc(attrs.alternate_data_streams.join(', '))}</span>`);
        }
        const fileName = attrs.path || attrs.filename || a.title;
        return `
          <tr>
            <td class="mono tabular" style="white-space:nowrap;font-size:12px;color:var(--text-muted);">${ts}</td>
            <td>
              <div class="mono" style="font-weight:600;">${esc(fileName)}</div>
              <div style="font-size:12px;color:var(--text-muted);">${esc(attrs.filesystem || a.category)}</div>
              ${renderArtifactDetailsToggle(attrs)}
            </td>
            <td class="mono tabular" style="white-space:nowrap;">${attrs.size_bytes != null ? formatBytes(attrs.size_bytes) : '—'}</td>
            <td><div style="display:flex;gap:4px;flex-wrap:wrap;">${flags.join('') || '<span style="color:var(--text-muted);">Normal</span>'}</div></td>
            <td>${severityBadge(a.severity)}</td>
            <td>${mitre}</td>
          </tr>`;
      }

      if (mod === 'browser') {
        const url = attrs.url || attrs.source_url || '';
        const target = attrs.target_path || attrs.page_title || a.title;
        const act = a.artifact_type === 'browser_download' || attrs.artifact_type === 'download' ? 'Download' : 'Visit';
        return `
          <tr>
            <td class="mono tabular" style="white-space:nowrap;font-size:12px;color:var(--text-muted);">${ts}</td>
            <td style="font-weight:600;">${esc(attrs.browser || a.category)}</td>
            <td><span class="mono-pill">${esc(act)}</span></td>
            <td>
              <div style="font-weight:600;">${esc(target)}</div>
              ${url ? `<div class="mono" style="font-size:12px;color:var(--accent-blue);word-break:break-all;">${esc(url)}</div>` : ''}
              ${renderArtifactDetailsToggle(attrs)}
            </td>
            <td>${severityBadge(a.severity)}</td>
            <td>${mitre}</td>
          </tr>`;
      }

      if (mod === 'windows') {
        const primary =
          attrs.executable_name ||
          attrs.process_name ||
          attrs.key_path ||
          attrs.task_name ||
          attrs.program_name ||
          attrs.device_name ||
          a.title;
        const sub =
          attrs.command_line ||
          attrs.action_command ||
          attrs.value_data ||
          (attrs.run_count != null ? `Run count: ${attrs.run_count} • Hash: ${attrs.prefetch_hash || ''}` : a.summary);
        const eventTag = attrs.event_id ? `Event ${attrs.event_id}` : a.category;
        return `
          <tr>
            <td class="mono tabular" style="white-space:nowrap;font-size:12px;color:var(--text-muted);">${ts}</td>
            <td><span class="mono-pill">${esc(eventTag)}</span></td>
            <td>
              <div style="font-weight:600;">${esc(primary)}</div>
              <div class="mono" style="font-size:12px;color:var(--text-secondary);word-break:break-word;margin-top:2px;">${esc(sub)}</div>
              ${renderArtifactDetailsToggle(attrs)}
            </td>
            <td>${severityBadge(a.severity)}</td>
            <td>${mitre}</td>
          </tr>`;
      }

      if (mod === 'network') {
        const src = attrs.src_ip ? `${attrs.src_ip}${attrs.src_port ? ':' + attrs.src_port : ''}` : '—';
        const dst = attrs.dst_ip ? `${attrs.dst_ip}${attrs.dst_port ? ':' + attrs.dst_port : ''}` : '—';
        const payload = String(attrs.payload_preview || a.summary || '').replace(/[^\x20-\x7E]+/g, ' ').trim();
        return `
          <tr>
            <td class="mono tabular" style="white-space:nowrap;font-size:12px;color:var(--text-muted);">${ts}</td>
            <td><span class="mono-pill">${esc(attrs.protocol || 'TCP')}</span></td>
            <td class="mono tabular" style="white-space:nowrap;font-weight:600;">${esc(src)} &rarr; ${esc(dst)}</td>
            <td>
              <div class="mono tabular" style="font-size:12px;color:var(--text-muted);">${attrs.length != null ? `${attrs.length} bytes` : ''}</div>
              <div class="mono" style="font-size:12px;color:var(--text-secondary);word-break:break-word;">${esc(payload.slice(0, 120))}</div>
              ${renderArtifactDetailsToggle(attrs)}
            </td>
            <td>${severityBadge(a.severity)}</td>
            <td>${mitre}</td>
          </tr>`;
      }

      return `
        <tr>
          <td class="mono tabular" style="white-space:nowrap;font-size:12px;color:var(--text-muted);">${ts}</td>
          <td style="color:var(--text-secondary);">${esc(a.category)}</td>
          <td>${severityBadge(a.severity)}</td>
          <td>${mitre}</td>
          <td>
            <div style="font-weight:600;">${esc(a.title)}</div>
            <div style="color:var(--text-secondary);font-size:12.5px;margin-top:2px;">${esc(a.summary)}</div>
            ${renderArtifactDetailsToggle(attrs)}
          </td>
        </tr>`;
    })
    .join('');
}

function renderArtifactsTab() {
  const counts = { filesystem: 0, browser: 0, windows: 0, memory: 0, network: 0 };
  state.artifacts.forEach((a) => {
    if (a.module in counts) counts[a.module] += 1;
  });

  const modules = [
    ['all', `All (${state.artifacts.length})`],
    ['filesystem', `File System (${counts.filesystem})`],
    ['browser', `Browser (${counts.browser})`],
    ['windows', `Windows (${counts.windows})`],
    ['memory', `Memory (${counts.memory})`],
    ['network', `Network (${counts.network})`],
  ];

  const filtered = getFilteredArtifacts();
  const hasMore = !state.artifactShowAll && filtered.length > 25;

  return `
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Forensic Artifacts (<span id="artifactsResultCount" class="tabular">${filtered.length}</span>)</div>
          <div class="panel-subtitle">Select an analyzer below for specialized File System, Browser, Windows, or Network views</div>
        </div>
        <div class="filter-toolbar">
          ${
            state.artifactFilterModule === 'memory'
              ? '<button type="button" class="btn btn-secondary btn-sm" onclick="switchTab(\'memory\')">Open Memory Studio &rarr;</button>'
              : ''
          }
          <label style="font-size:12.5px;display:flex;align-items:center;gap:6px;cursor:pointer;color:var(--text-secondary);">
            <input type="checkbox" ${state.artifactSuspiciousOnly ? 'checked' : ''} onchange="toggleArtifactSuspicious(this.checked)" />
            Suspicious Only
          </label>
          <input
            type="search"
            id="artifactSearchInput"
            class="input"
            style="width:240px;"
            aria-label="Search artifacts"
            placeholder="Search filename, URL, IP, hash…"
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
          <thead>${getArtifactsHeadersHtml()}</thead>
          <tbody id="artifactsTableBody">${renderArtifactRowsHtml()}</tbody>
        </table>
      </div>

      ${
        filtered.length > 25
          ? `<div class="pagination-bar" id="artifactsPaginationBar">
              <span>Showing ${hasMore ? 25 : filtered.length} of ${filtered.length} artifacts</span>
              <button type="button" class="btn btn-secondary btn-sm" onclick="toggleArtifactsShowAll()">
                ${hasMore ? 'Show All Artifacts' : 'Show First 25'}
              </button>
            </div>`
          : ''
      }
    </div>
  `;
}

function setArtifactModule(mod) {
  state.artifactFilterModule = mod;
  state.artifactShowAll = false;
  renderCurrentTab();
}

function toggleArtifactSuspicious(checked) {
  state.artifactSuspiciousOnly = checked;
  state.artifactShowAll = false;
  renderCurrentTab();
}

function toggleArtifactsShowAll() {
  state.artifactShowAll = !state.artifactShowAll;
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
   5. MEMORY FORENSICS
   ========================================================================== */
function renderMemoryTab() {
  const filtered = state.memoryFindings.filter((m) =>
    state.memoryFilterType ? m.finding_type === state.memoryFilterType : true
  );

  const tabs = [
    ['', `All (${state.memoryFindings.length})`],
    ['process_enumeration', 'Processes (pslist)'],
    ['network_connection', 'Sockets (netscan)'],
    ['loaded_module', 'DLLs (ldrmodules)'],
    ['malware_indicator', 'Injections (malfind)'],
  ];

  const rows = filtered
    .map(
      (m) => `
      <tr>
        <td><span class="mono-pill">${esc(m.plugin_name)}</span></td>
        <td class="mono tabular">${m.pid !== null ? `PID ${m.pid}` : '—'}${m.ppid ? ` <span style="color:var(--text-muted);">(PPID ${m.ppid})</span>` : ''}</td>
        <td><strong>${esc(m.process_name || 'System')}</strong></td>
        <td>${severityBadge(m.severity)}</td>
        <td>
          <div style="color:var(--text-secondary);font-size:13px;">${esc(m.summary)}</div>
          <details style="margin-top:6px;">
            <summary style="cursor:pointer;font-size:12px;color:var(--accent-blue);">Inspect Memory Details</summary>
            <pre class="code-block" style="margin-top:8px;max-height:180px;">${esc(JSON.stringify(m.details, null, 2))}</pre>
          </details>
        </td>
      </tr>`
    )
    .join('');

  return `
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Memory Forensics</div>
          <div class="panel-subtitle">Volatility-compatible process tree, sockets, DLLs, and RWX injection findings</div>
        </div>
        <span class="badge badge-verified">VOLATILITY READY</span>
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
                    <th>Process</th>
                    <th>Severity</th>
                    <th>Findings &amp; VAD Details</th>
                  </tr>
                </thead>
                <tbody>${rows}</tbody>
              </table>
            </div>`
          : renderEmptyState(
              'No Memory Findings',
              'Upload a physical memory dump (.dmp / .raw) in Evidence Vault to analyze volatile memory.',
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
   6. SUPER-TIMELINE
   ========================================================================== */
function getFilteredTimelineEvents() {
  const tl = state.timelineData || { events: [] };
  return (tl.events || []).filter((e) => {
    if (state.timelineFilterModule !== 'all' && e.source_module !== state.timelineFilterModule) return false;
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
    return '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:28px;">No timeline events match the active filters.</td></tr>';
  }
  const visible = state.timelineShowAll ? events : events.slice(0, 25);
  return visible
    .map(
      (e) => `
      <tr>
        <td class="mono tabular" style="white-space:nowrap;font-size:12px;color:var(--accent-blue);">${esc(e.timestamp)}</td>
        <td style="color:var(--text-secondary);text-transform:capitalize;">${esc(e.source_module)}</td>
        <td>${severityBadge(e.severity)}</td>
        <td style="font-size:12.5px;color:var(--text-secondary);">${esc(e.kill_chain_phase || '—')}</td>
        <td>${e.mitre_technique ? `<span class="mono-pill">${esc(e.mitre_technique)}</span>` : '—'}</td>
        <td class="mono" style="font-size:12px;">${esc(e.process_or_object || '—')}</td>
        <td style="font-size:13px;color:var(--text-secondary);">${esc(e.description)}</td>
      </tr>`
    )
    .join('');
}

function renderTimelineTab() {
  const tl = state.timelineData || { events: [], attack_clusters: [] };
  const sortedClusters = [...(tl.attack_clusters || [])].sort((a, b) => {
    const na = parseInt(a.phase, 10);
    const nb = parseInt(b.phase, 10);
    if (!Number.isNaN(na) && !Number.isNaN(nb)) return na - nb;
    return String(a.phase).localeCompare(String(b.phase));
  });
  const clustersHtml = sortedClusters
    .map(
      (cl) => `
      <div class="cluster-card">
        <div class="cluster-phase">${esc(cl.phase)}</div>
        <div class="cluster-time">${esc(cl.start_time.slice(11, 19))} &rarr; ${esc(cl.end_time.slice(11, 19))} UTC &bull; ${cl.event_count} events</div>
        <div style="display:flex;gap:4px;flex-wrap:wrap;margin-bottom:8px;">
          ${(cl.techniques || []).map((t) => `<span class="mono-pill">${esc(t)}</span>`).join('')}
        </div>
        <ul style="margin:0;padding-left:16px;font-size:12.5px;color:var(--text-secondary);line-height:1.5;">
          ${(cl.highlights || []).slice(0, 3).map((h) => `<li style="margin-bottom:3px;">${esc(h.description.slice(0, 100))}</li>`).join('')}
        </ul>
      </div>`
    )
    .join('');

  const filteredEvents = getFilteredTimelineEvents();
  const hasMore = !state.timelineShowAll && filteredEvents.length > 25;
  const sourceMods = ['all', 'filesystem', 'windows', 'memory', 'browser', 'network'];

  return `
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Kill-Chain Phase Clusters</div>
          <div class="panel-subtitle">Temporal grouping of high-severity events across adversary tactics</div>
        </div>
        <button type="button" id="recorrelateTimelineBtn" class="btn btn-primary btn-sm" onclick="triggerTimelineReconstruct()">Re-Correlate Timeline</button>
      </div>
      ${
        clustersHtml
          ? `<div class="cluster-grid">${clustersHtml}</div>`
          : renderEmptyState('No Attack Clusters Yet', 'Ingest evidence and click Re-Correlate Timeline to map adversary phases.')
      }
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Chronological Super-Timeline (<span id="timelineResultCount" class="tabular">${filteredEvents.length}</span>)</div>
          <div class="panel-subtitle">Normalized UTC ISO-8601 event progression</div>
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
            aria-label="Filter timeline"
            placeholder="Filter process, MITRE…"
            value="${esc(state.timelineSearch)}"
            oninput="onTimelineSearch(this.value)"
          />
        </div>
      </div>

      <div class="pill-bar" style="margin-bottom:14px;">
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
              <th>Phase</th>
              <th>MITRE</th>
              <th>Object / Process</th>
              <th>Description</th>
            </tr>
          </thead>
          <tbody id="timelineTableBody">${renderTimelineRowsHtml()}</tbody>
        </table>
      </div>

      ${
        filteredEvents.length > 25
          ? `<div class="pagination-bar">
              <span>Showing ${hasMore ? 25 : filteredEvents.length} of ${filteredEvents.length} events</span>
              <button type="button" class="btn btn-secondary btn-sm" onclick="toggleTimelineShowAll()">
                ${hasMore ? 'Show All Events' : 'Show First 25'}
              </button>
            </div>`
          : ''
      }
    </div>
  `;
}

function setTimelineSeverity(sev) {
  state.timelineFilterSeverity = sev;
  state.timelineShowAll = false;
  renderCurrentTab();
}

function setTimelineModule(mod) {
  state.timelineFilterModule = mod;
  state.timelineShowAll = false;
  renderCurrentTab();
}

function toggleTimelineShowAll() {
  state.timelineShowAll = !state.timelineShowAll;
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
    await apiFetch(`/api/v1/cases/${state.activeCaseId}/timeline/reconstruct`, { method: 'POST' });
    showToast('Timeline re-correlated');
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Correlation failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ==========================================================================
   7. THREAT RULES & IOCs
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
        <td><span class="mono-pill">${esc(d.engine_type)}</span></td>
        <td><strong>${esc(d.rule_name)}</strong></td>
        <td>${severityBadge(d.severity)}</td>
        <td>${d.mitre_technique ? `<span class="mono-pill">${esc(d.mitre_technique)}</span>` : '—'}</td>
        <td class="mono" style="font-size:12px;color:var(--sev-high-text);">${esc(d.indicator_value)}</td>
        <td style="font-size:13px;color:var(--text-secondary);">${esc(d.description)}</td>
      </tr>`
    )
    .join('');

  const engines = [
    ['all', `All (${state.detections.length})`],
    ['YARA', 'YARA'],
    ['SIGMA', 'Sigma'],
    ['IOC_DOMAIN', 'Domains'],
    ['IOC_IP', 'IPs'],
  ];

  const defaultYara =
    state.rulesCatalog?.yara_raw ||
    `rule Custom_Ransomware_Hunt {\n    meta:\n        author = "Med"\n        severity = "CRITICAL"\n        mitre_technique = "T1486"\n    strings:\n        $s1 = "vssadmin.exe delete shadows" ascii wide nocase\n    condition:\n        any of them\n}`;

  const defaultSigma =
    state.rulesCatalog?.sigma_raw ||
    `title: Custom PowerShell Encoded Command Hunt\nid: sigma-custom-hunt-01\ndetection:\n  selection:\n    command_line|contains:\n      - '-Enc'\n  condition: selection\nlevel: critical`;

  return `
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Active Threat Detections (<span class="tabular">${filteredDets.length}</span>)</div>
          <div class="panel-subtitle">Matches across YARA signatures, Sigma rules, and Threat Intel IOCs</div>
        </div>
        <button type="button" id="rescanThreatIntelBtn" class="btn btn-primary btn-sm" onclick="runFullThreatIntelScan()">Re-Scan Rules</button>
      </div>

      <div class="pill-bar" style="margin-bottom:14px;">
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
                    <th>Matched Indicator</th>
                    <th>Context</th>
                  </tr>
                </thead>
                <tbody>${detRows}</tbody>
              </table>
            </div>`
          : renderEmptyState('No Detections Matched', 'Run a Threat Rules scan after ingesting evidence.')
      }
    </div>

    <div class="grid-2">
      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Custom YARA Scanner</div>
          <button type="button" class="btn btn-primary btn-sm" onclick="evaluateCustomYara()">Run YARA</button>
        </div>
        <textarea id="customYaraEditor" class="textarea" rows="11" aria-label="Custom YARA rule">${esc(defaultYara)}</textarea>
      </div>

      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Custom Sigma Evaluator</div>
          <button type="button" class="btn btn-primary btn-sm" onclick="evaluateCustomSigma()">Run Sigma</button>
        </div>
        <textarea id="customSigmaEditor" class="textarea" rows="11" aria-label="Custom Sigma rule">${esc(defaultSigma)}</textarea>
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
    showToast(`Scan complete: ${res.new_ioc_matches} IOC, ${res.new_yara_matches} YARA, ${res.new_sigma_matches} Sigma`);
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Scan failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function evaluateCustomYara() {
  try {
    const res = await apiFetch(`/api/v1/cases/${state.activeCaseId}/threat-intel/scan`, {
      method: 'POST',
      body: JSON.stringify({ yara_rule: document.getElementById('customYaraEditor')?.value || '' }),
    });
    showToast(`YARA scan: ${res.new_yara_matches} match(es)`);
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('YARA failed: ' + err.message);
  }
}

async function evaluateCustomSigma() {
  try {
    const res = await apiFetch(`/api/v1/cases/${state.activeCaseId}/threat-intel/scan`, {
      method: 'POST',
      body: JSON.stringify({ sigma_yaml: document.getElementById('customSigmaEditor')?.value || '' }),
    });
    showToast(`Sigma scan: ${res.new_sigma_matches} match(es)`);
    await loadActiveCaseBundle(state.activeCaseId);
  } catch (err) {
    showToast('Sigma failed: ' + err.message);
  }
}

/* ==========================================================================
   8. AI ASSISTANT & MCP
   ========================================================================== */
function renderAiMcpTab() {
  const ai = state.aiLastResponse || {};
  const mcpTools = state.mcpCatalog?.tools || [];
  const toolOptions = mcpTools
    .map((t) => `<option value="${esc(t.name)}">${esc(t.name)} — ${esc(t.description.slice(0, 50))}…</option>`)
    .join('');

  const defaultMcpArgs = JSON.stringify(
    { case_id: state.activeCaseData.case_number, query: 'Show suspicious activity before ransomware execution' },
    null,
    2
  );

  return `
    <div class="grid-2">
      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div>
            <div class="panel-title">AI Investigation Assistant</div>
            <div class="panel-subtitle">Ask questions grounded on this case's artifacts and timeline</div>
          </div>
        </div>

        <div class="pill-bar" style="margin-bottom:12px;">
          <button type="button" class="pill-btn" onclick="askAiPreset('Show suspicious activity before ransomware execution')">Pre-ransomware activity</button>
          <button type="button" class="pill-btn" onclick="askAiPreset('Analyze memory process injection and Volatility malfind findings')">Memory injection</button>
          <button type="button" class="pill-btn" onclick="askAiPreset('What Windows persistence mechanisms were created?')">Persistence mechanisms</button>
        </div>

        <div style="display:flex;gap:8px;margin-bottom:14px;">
          <input id="aiQueryInput" class="input" aria-label="Ask AI assistant" value="${esc(ai.query || 'Show suspicious activity before ransomware execution')}" placeholder="Ask a question about this incident…" />
          <button type="button" id="submitAiBtn" class="btn btn-primary" onclick="submitAiQuery()">Ask AI</button>
        </div>

        <div class="note-card" style="margin:0;">
          <div style="font-weight:600;font-size:14px;margin-bottom:10px;">${esc(ai.headline || '')}</div>
          <pre class="code-block" style="max-height:300px;">${esc(ai.answer_markdown || '')}</pre>
        </div>
      </div>

      <div class="panel-card" style="margin-bottom:0;">
        <div class="panel-header">
          <div>
            <div class="panel-title">MCP Tool Inspector</div>
            <div class="panel-subtitle">${mcpTools.length} JSON-RPC 2.0 tools on /mcp</div>
          </div>
          <span class="badge badge-verified">JSON-RPC 2.0</span>
        </div>

        <div style="margin-bottom:10px;">
          <label class="field-label" for="mcpToolSelector">Tool</label>
          <select id="mcpToolSelector" class="select" onchange="onMcpToolSelect(this.value)">${toolOptions}</select>
        </div>

        <div style="margin-bottom:10px;">
          <label class="field-label" for="mcpArgsEditor">Arguments (JSON)</label>
          <textarea id="mcpArgsEditor" class="textarea" rows="5">${esc(defaultMcpArgs)}</textarea>
        </div>

        <button type="button" id="invokeMcpBtn" class="btn btn-primary" style="width:100%;margin-bottom:12px;" onclick="invokeMcpToolLive()">Run MCP Tool</button>

        <div>
          <label class="field-label" for="mcpResponseViewer">Response</label>
          <pre id="mcpResponseViewer" class="code-block" style="max-height:220px;">${esc(
            state.mcpLastResult ? JSON.stringify(state.mcpLastResult, null, 2) : '// Select a tool and click Run MCP Tool.'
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
    opendfir_ask_ai_assistant: { case_id: cnum, query: 'Show suspicious activity before ransomware execution' },
    opendfir_generate_report: { case_id: cnum, format: 'markdown' },
  };
  const editor = document.getElementById('mcpArgsEditor');
  if (editor) editor.value = JSON.stringify(presets[toolName] || { case_id: cnum }, null, 2);
}

async function invokeMcpToolLive() {
  const toolName = document.getElementById('mcpToolSelector')?.value;
  const btn = document.getElementById('invokeMcpBtn');
  let args = {};
  try {
    args = JSON.parse(document.getElementById('mcpArgsEditor')?.value || '{}');
  } catch (e) {
    showToast('Invalid JSON arguments: ' + e.message);
    return;
  }
  if (btn) btn.disabled = true;
  try {
    const rpcRes = await apiFetch('/mcp', {
      method: 'POST',
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: Date.now(),
        method: 'tools/call',
        params: { name: toolName, arguments: args },
      }),
    });
    state.mcpLastResult = rpcRes;
    const viewer = document.getElementById('mcpResponseViewer');
    if (viewer) viewer.textContent = JSON.stringify(rpcRes, null, 2);
    showToast(`Executed ${toolName}`);
  } catch (err) {
    showToast('MCP error: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ==========================================================================
   9. REPORTS & AUDIT LEDGER
   ========================================================================== */
function renderReportingTab() {
  const activeAudit = state.auditScope === 'all' ? (state.auditGlobalData || state.auditData) : state.auditData;
  const ver = activeAudit?.verification || {};
  const logs = activeAudit?.logs || [];

  const auditRows = logs
    .map(
      (l) => `
      <tr>
        <td class="mono tabular" style="color:var(--text-muted);">#${l.seq}</td>
        <td class="mono tabular" style="white-space:nowrap;font-size:12px;">${esc(l.timestamp)}</td>
        <td>
          <strong>${esc(l.actor)}</strong>
          <div style="font-size:11px;color:var(--text-muted);">${esc(l.role)}</div>
        </td>
        <td><span class="badge ${String(l.action).includes('DELETED') ? 'badge-critical' : 'badge-verified'}">${esc(l.action)}</span></td>
        <td class="mono" style="font-size:11.5px;color:var(--text-secondary);">${esc(JSON.stringify(l.details))}</td>
        <td class="mono tabular" style="font-size:11.5px;">
          <div style="color:var(--text-muted);">Prev: ${esc(l.prev_hash.slice(0, 12))}…</div>
          <div style="color:var(--accent-blue);">Hash: ${esc(l.entry_hash.slice(0, 12))}…</div>
        </td>
      </tr>`
    )
    .join('');

  return `
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Forensic Investigation Reports</div>
          <div class="panel-subtitle">Export printable HTML or Markdown reports with evidence hashes and MITRE mappings</div>
        </div>
        <div style="display:flex;gap:8px;">
          <button type="button" class="btn btn-primary btn-sm" onclick="openHtmlReportWindow()">Open Printable HTML</button>
          <button type="button" id="genMdReportBtn" class="btn btn-secondary btn-sm" onclick="previewMarkdownReport()">Preview Markdown</button>
        </div>
      </div>
      <div id="markdownReportPreviewBox" style="color:var(--text-muted);font-size:13px;">
        Choose <strong>Open Printable HTML</strong> for a formatted PDF-ready layout, or <strong>Preview Markdown</strong> to inspect raw report output.
      </div>
    </div>

    <div class="panel-card">
      <div class="panel-header">
        <div>
          <div class="panel-title">Cryptographic Audit Ledger</div>
          <div class="panel-subtitle">SHA-256 hash-chained history (entry_hash = SHA256(prev_hash + fields))</div>
        </div>
        <div class="filter-toolbar">
          <div class="pill-bar">
            <button type="button" class="pill-btn ${state.auditScope === 'case' ? 'active' : ''}" onclick="setAuditScope('case')">This Case</button>
            <button type="button" class="pill-btn ${state.auditScope === 'all' ? 'active' : ''}" onclick="setAuditScope('all')">All Platform Events</button>
          </div>
          <span class="badge ${ver.valid ? 'badge-verified' : 'badge-critical'}">
            ${ver.valid ? `CHAIN VALID (${ver.total_records} RECORDS)` : 'TAMPER ALERT'}
          </span>
        </div>
      </div>
      <div style="font-size:12px;color:var(--text-muted);margin-bottom:12px;word-break:break-all;" class="mono">
        Head Hash: <strong style="color:var(--accent-blue);">${esc(ver.head_hash || 'N/A')}</strong>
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
                    <th>Hash Chain</th>
                  </tr>
                </thead>
                <tbody>${auditRows}</tbody>
              </table>
            </div>`
          : renderEmptyState('No Audit Records', 'Case actions will be logged and hash-chained here.')
      }
    </div>
  `;
}

async function setAuditScope(scope) {
  state.auditScope = scope;
  if (scope === 'all') {
    state.auditGlobalData = await apiFetch('/api/v1/audit');
  }
  renderCurrentTab();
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
        <div style="margin-bottom:8px;font-size:12.5px;color:var(--sev-verified-text);">
          Saved to: <code>${esc(rep.markdown_report_path)}</code>
        </div>
        <pre class="code-block">${esc(rep.markdown)}</pre>
      `;
    }
    showToast('Markdown report compiled');
  } catch (err) {
    showToast('Report failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ==========================================================================
   10. SYSTEM HEALTH & INVESTIGATOR MODALS
   ========================================================================== */
async function openSystemHealthModal() {
  try {
    state.healthData = await apiFetch('/api/v1/health');
    updateHealthPill();
  } catch (_) {
    /* fallback to cached */
  }
  const h = state.healthData || {};
  const sec = h.security || {};
  const mcp = h.mcp_server || {};

  openModal(
    'Platform Telemetry & Custody Status',
    `
    <div style="display:flex;flex-direction:column;gap:14px;">
      <div class="grid-2" style="gap:10px;">
        <div class="note-card" style="margin:0;">
          <div class="field-label">Platform Status</div>
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="badge ${h.status === 'OPERATIONAL' ? 'badge-verified' : 'badge-critical'}">${esc(h.status || 'UNKNOWN')}</span>
            <span class="mono">v${esc(h.version || '1.0.0')}</span>
          </div>
        </div>
        <div class="note-card" style="margin:0;">
          <div class="field-label">Custody Hash-Chain</div>
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="badge ${sec.audit_chain_valid ? 'badge-verified' : 'badge-critical'}">${sec.audit_chain_valid ? 'VERIFIED' : 'INVALID'}</span>
            <span class="mono tabular">${sec.audit_total_records || 0} records</span>
          </div>
        </div>
      </div>

      <div class="note-card" style="margin:0;font-size:13px;color:var(--text-secondary);line-height:1.7;">
        <div><strong>Memory Engine:</strong> ${esc(h.volatility_engine || 'Built-in')}</div>
        <div><strong>Vault Encryption:</strong> ${esc(sec.vault_encryption || 'Fernet')}</div>
        <div><strong>MCP Server:</strong> ${mcp.tools_count || 0} tools, ${mcp.resources_count || 0} resources, ${mcp.prompts_count || 0} prompts</div>
        <div class="mono" style="font-size:11.5px;word-break:break-all;margin-top:6px;color:var(--accent-blue);">Head Hash: ${esc(sec.audit_head_hash || 'N/A')}</div>
      </div>
    </div>
    `
  );
}

function openInvestigatorModal() {
  const userRows = (state.usersData || [])
    .map(
      (u) => `
      <div class="activity-item">
        <div>
          <div style="font-weight:600;">${esc(u.full_name)} <span class="mono" style="color:var(--text-muted);font-size:11.5px;">(@${esc(u.username)})</span></div>
          <div style="font-size:12px;color:var(--text-muted);">${esc(u.email || '')} &bull; ${esc(u.role)}</div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="switchActiveInvestigator('${esc(u.username)}', '${esc(u.full_name)}', '${esc(u.role)}')">
          ${state.currentUser?.username === u.username ? 'Active' : 'Select'}
        </button>
      </div>`
    )
    .join('');

  openModal(
    'Investigator Identity',
    `
    <div style="display:flex;flex-direction:column;gap:14px;">
      <div>
        <div class="field-label">Select Active Investigator</div>
        <div class="activity-feed">${userRows || '<div style="color:var(--text-muted);">No users loaded.</div>'}</div>
      </div>
      <div style="border-top:1px solid var(--border-subtle);padding-top:14px;">
        <div class="field-label">Sign In with JWT</div>
        <div class="grid-2" style="gap:10px;margin-bottom:10px;">
          <input id="loginUsernameInput" class="input" placeholder="Username (e.g. med)" value="${esc(state.currentUser?.username || 'med')}" autocomplete="username" />
          <input id="loginPasswordInput" type="password" class="input" placeholder="Password…" autocomplete="current-password" />
        </div>
        <div style="display:flex;justify-content:flex-end;gap:8px;">
          <button type="button" class="btn btn-secondary btn-sm" onclick="closeModal()">Close</button>
          <button type="button" id="loginSubmitBtn" class="btn btn-primary btn-sm" onclick="submitInvestigatorLogin()">Sign In</button>
        </div>
      </div>
    </div>
    `
  );
}

function switchActiveInvestigator(username, fullName, role) {
  state.currentUser = { username, full_name: fullName, role };
  state.authToken = null;
  localStorage.setItem('opendfir_user', JSON.stringify(state.currentUser));
  localStorage.removeItem('opendfir_auth_token');
  updateInvestigatorFooter();
  closeModal();
  showToast(`Switched investigator to ${fullName}`);
}

async function submitInvestigatorLogin() {
  const username = document.getElementById('loginUsernameInput')?.value.trim();
  const password = document.getElementById('loginPasswordInput')?.value || '';
  const btn = document.getElementById('loginSubmitBtn');
  if (!username || !password) {
    showToast('Enter username and password');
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
    showToast(`Signed in as ${res.user.full_name}`);
  } catch (err) {
    showToast('Sign-in failed: ' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

window.addEventListener('DOMContentLoaded', initApp);
