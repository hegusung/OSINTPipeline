/**
 * OSINT Pipeline — Frontend Application
 * Vanilla JS, no framework. Dark terminal aesthetic.
 * Mission-first: missions are the primary entity; scans live inside missions.
 */

'use strict';

// ── Config ────────────────────────────────────────────────────────────────────

const API_BASE = window.location.origin;
const WS_BASE  = API_BASE.replace(/^http/, 'ws');

// ── State ─────────────────────────────────────────────────────────────────────

let activeScanId       = null;
let activeWs           = null;
let wsReconnectTimer   = null;
let wsReconnectAttempt = 0;
let toolCatalogue      = [];       // from GET /tools — list of category objects
let missionsList       = [];       // from GET /missions
let activeMissionId    = null;     // current mission in mission-view
let activeMission      = null;     // full mission object
let activeScanToolOptions = {};    // selected per-tool options for current scan

// { toolName: category_id }
const toolCategoryMap = {};

// invocation blocks: { invId: { el, tbody, rows, count } }
const invocationBlocks = {};

// Non-streaming tool sections (legacy accordion): { toolName: { el, tbody, rows } }
const toolSections = {};

// Per-tool invocation counter badge state: { toolName: number }
const toolInvocationCount = {};

// ── DOM refs ──────────────────────────────────────────────────────────────────

const elWsDot               = document.getElementById('ws-dot');
const elWsLabel             = document.getElementById('ws-label');
const elToolCategories      = document.getElementById('tool-categories');
const elDagView             = document.getElementById('dag-view');
const elInvContainer        = document.getElementById('invocations-container');
const elMain                = document.getElementById('scan-view');
// elStatusBar replaced by individual spans in scan-topbar
const elBtnStop             = document.getElementById('btn-stop');
const elBtnResume           = document.getElementById('btn-resume');

// ── Utility ───────────────────────────────────────────────────────────────────

function fmt(obj) {
  if (obj === null || obj === undefined) return '—';
  if (Array.isArray(obj)) return obj.join(', ') || '—';
  if (typeof obj === 'object') return JSON.stringify(obj);
  return String(obj);
}

function timeAgo(isoStr) {
  const diff = (Date.now() - new Date(isoStr + 'Z').getTime()) / 1000;
  if (diff < 60)    return `${Math.round(diff)}s ago`;
  if (diff < 3600)  return `${Math.round(diff/60)}m ago`;
  if (diff < 86400) return `${Math.round(diff/3600)}h ago`;
  return new Date(isoStr).toLocaleDateString();
}

function formatToolOptionsSummary(toolOptions) {
  const parts = [];
  Object.entries(toolOptions || {}).forEach(([toolName, opts]) => {
    const rendered = formatToolOptionList(toolName, opts);
    if (!rendered.length) return;
    parts.push(`${toolName}: ${rendered.join(', ')}`);
  });
  return parts.join(' • ');
}

function getToolDefinition(toolName) {
  return toolCatalogue.flatMap(c => c.tools).find(t => t.name === toolName) || null;
}

function formatToolOption(toolName, key, value) {
  const toolDef = getToolDefinition(toolName);
  const optionDef = (toolDef?.options || []).find(opt => opt.key === key);
  const label = optionDef?.label || key;

  if (optionDef?.type === 'boolean') {
    return `${label}: ${value ? 'Oui' : 'Non'}`;
  }

  const choice = (optionDef?.choices || []).find(c => String(c.value) === String(value));
  const renderedValue = choice?.label || String(value);
  return `${label}: ${renderedValue}`;
}

function formatToolOptionList(toolName, toolOptions) {
  return Object.entries(toolOptions || {}).map(([key, value]) => formatToolOption(toolName, key, value));
}

function renderToolOptionBadge(toolName, toolOptions) {
  const rendered = formatToolOptionList(toolName, toolOptions);
  if (!rendered.length) return '';
  return `<span class="tool-option-summary" title="${escHtml(rendered.join(' • '))}">⚙ ${escHtml(rendered.join(' • '))}</span>`;
}

function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function sevBadge(sev) {
  const cls = `sev-${(sev||'info').toLowerCase()}`;
  return `<span class="sev ${cls}">${escHtml(sev||'info')}</span>`;
}

// Render a cell value — wraps URLs in a clickable link
function renderCellValue(value, fieldName) {
  if (!value) return '—';
  const isHttpUrl = /^https?:\/\//i.test(value);
  const isRootRelativeUrl = /^\//.test(value);
  const isUrlField = fieldName && (fieldName.toLowerCase().includes('url') || fieldName.toLowerCase() === 'link');
  if (fieldName === 'download_url' && (isHttpUrl || isRootRelativeUrl)) {
    const href = isRootRelativeUrl ? `${API_BASE}${value}` : value;
    return `<a href="${escHtml(href)}" target="_blank" rel="noopener noreferrer" class="download-btn">⬇ Download</a>`;
  }
  if ((isHttpUrl || isRootRelativeUrl) && (isHttpUrl || isRootRelativeUrl || isUrlField)) {
    const href = isRootRelativeUrl ? `${API_BASE}${value}` : value;
    return `<a href="${escHtml(href)}" target="_blank" rel="noopener noreferrer" class="cell-link">${escHtml(value)}</a>`;
  }
  return escHtml(value);
}

// Extract extra column values from item.data using DATA_TYPE_COLUMNS config
function getTypeColumns(item) {
  const dt   = item.data_type || '';
  const data = item.data || {};
  const cols = DATA_TYPE_COLUMNS[dt] || [];
  return cols.map(col => {
    const raw = data[col.field];
    let val = '';
    if (Array.isArray(raw))       val = raw.join(', ');
    else if (raw !== undefined && raw !== null) val = String(raw);
    return { label: col.label, field: col.field, value: val };
  });
}

function getCatLabel(categoryId) {
  const cat = toolCatalogue.find(c => c.id === categoryId);
  return cat ? cat.label : categoryId;
}

function setScanButtons(mode) {
  // mode: 'idle' | 'running' | 'stopped' | 'resumable'
  if (!elBtnStop || !elBtnResume) return;
  elBtnStop.disabled    = mode !== 'running';
  elBtnResume.disabled  = mode !== 'resumable';
  elBtnStop.textContent = '⏹ STOP';
  elBtnResume.textContent = '↩ RESUME';
}

function setStatus(icon, text, target='') {
  const elIcon   = document.getElementById('status-icon');
  const elText   = document.getElementById('status-text');
  const elTarget = document.getElementById('status-target');
  if (elIcon)   elIcon.innerHTML  = icon;
  if (elText)   elText.textContent = text;
  if (elTarget) elTarget.textContent = target;
}

// ── Tool catalogue ─────────────────────────────────────────────────────────────

let PHASE_LABELS = {};
let PAGE_SIZE = 200;
let DATA_TYPE_COLUMNS = {};  // from GET /tools — extra columns per data type

// Dynamic API keys group — built from tool api_keys declarations via GET /tools
let SETTINGS_API_KEYS_GROUP = null;

const SETTINGS_STATIC_GROUPS = [
  {
    id: 'lambda_mode',
    title: '⚡ Execution Mode',
    desc: 'Where tools are executed — local Lambda container or AWS remote',
    fields: [
      {
        key: 'LAMBDA_MODE', label: 'Mode', type: 'select',
        options: [
          { value: 'remote',   label: '☁️  Remote — AWS Lambda (requires credentials below)' },
          { value: 'local',    label: '🖥  Local — Lambda RIE container (docker compose --profile local-lambda up)' },
          { value: 'disabled', label: '⚙️  Disabled — run tools directly in process (dev only)' },
        ],
      },
    ],
  },
  {
    id: 'aws',
    title: '☁️ AWS / Lambda',
    desc: 'Required when mode is Remote',
    fields: [
      { key: 'AWS_ACCESS_KEY_ID',        label: 'Access Key ID',    type: 'password', placeholder: 'AKIA…' },
      { key: 'AWS_SECRET_ACCESS_KEY',    label: 'Secret Access Key',type: 'password', placeholder: '••••••••' },
      { key: 'AWS_REGION',               label: 'Region',           type: 'text',     placeholder: 'eu-west-1' },
      { key: 'AWS_LAMBDA_FUNCTION_NAME', label: 'Function Name',    type: 'text',     placeholder: 'osint' },
    ],
  },
];

let SETTINGS_META = [];

function buildSettingsApiKeysGroup() {
  const seen = new Set();
  const fields = [];
  toolCatalogue.flatMap(c => c.tools).forEach(tool => {
    (tool.api_keys || []).forEach(k => {
      if (!seen.has(k.key)) {
        seen.add(k.key);
        fields.push({
          key:      k.key,
          label:    k.label,
          type:     'password',
          hint:     k.hint_url ? new URL(k.hint_url).hostname : undefined,
          hintUrl:  k.hint_url || undefined,
          placeholder: '••••••••',
        });
      }
    });
  });
  if (!fields.length) return null;
  return {
    id:     'tool_api_keys',
    title:  '🔑 Tool API Keys',
    desc:   'API keys required by installed tools — add new tools to extend this list',
    fields,
  };
}

function getSettingsGroups() {
  const groups = [...SETTINGS_STATIC_GROUPS];
  if (SETTINGS_API_KEYS_GROUP) groups.push(SETTINGS_API_KEYS_GROUP);
  return groups;
}

function getSettingsMeta() {
  return getSettingsGroups().flatMap(g => g.fields);
}

async function loadToolCatalogue() {
  try {
    const data = await fetch(`${API_BASE}/tools`).then(r => r.json());
    toolCatalogue = data.categories || [];

    const phases = data.phases || {};
    PHASE_LABELS = Object.fromEntries(
      Object.entries(phases).map(([n, p]) => [Number(n), p.label])
    );

    if (data.page_size) PAGE_SIZE = data.page_size;
    if (data.data_type_columns) DATA_TYPE_COLUMNS = data.data_type_columns;

    SETTINGS_API_KEYS_GROUP = buildSettingsApiKeysGroup();
    SETTINGS_META = getSettingsMeta();

    if (data.app_name) {
      document.title = data.app_name;
      const logo = document.getElementById('app-name');
      if (logo) logo.textContent = data.app_name;
    }

    // Build toolCategoryMap
    toolCatalogue.forEach(cat => {
      cat.tools.forEach(tool => {
        toolCategoryMap[tool.name] = cat.id;
      });
    });

    // Render tool selector in scan modal
    renderToolSelector('ns-tool-categories');
  } catch (e) {
    console.error('Failed to load tool catalogue', e);
  }
}

function renderToolSelector(containerId) {
  const container = document.getElementById(containerId);
  if (!container) return;
  container.innerHTML = '';

  const byPhase = {};
  toolCatalogue.forEach(cat => {
    cat.tools.forEach(tool => {
      toolCategoryMap[tool.name] = cat.id;
      const ph = tool.phase ?? 0;
      if (!byPhase[ph]) byPhase[ph] = [];
      byPhase[ph].push({ ...tool, _catId: cat.id });
    });
  });

  const phases = Object.keys(byPhase).map(Number).sort((a, b) => a - b);

  phases.forEach(ph => {
    const phTools = byPhase[ph];
    const group = document.createElement('div');
    group.className = 'cat-group';

    const header = document.createElement('div');
    header.className = 'cat-header';
    header.innerHTML = `
      <span class="cat-label">${escHtml(PHASE_LABELS[ph] || `Phase ${ph}`)}</span>
      <button class="cat-select-all">Select all</button>
    `;
    group.appendChild(header);

    const checks = document.createElement('div');
    checks.className = 'cat-checks';

    phTools.forEach(tool => {
      const label = document.createElement('label');
      label.className = 'tool-check';
      label.dataset.inputTypes = JSON.stringify(tool.input_types || []);

      const optionsHtml = (tool.options || []).map(opt => {
        if (opt.type === 'select') {
          const choicesHtml = (opt.choices || []).map(c =>
            `<option value="${escHtml(c.value)}" ${c.value === opt.default ? 'selected' : ''}>${escHtml(c.label)}</option>`
          ).join('');
          return `<div class="tool-option">
            <span class="tool-option-label">${escHtml(opt.label)}</span>
            <select class="tool-option-select" data-tool="${escHtml(tool.name)}" data-key="${escHtml(opt.key)}"
              onclick="event.stopPropagation()" onchange="event.stopPropagation()">
              ${choicesHtml}
            </select>
          </div>`;
        }
        if (opt.type === 'boolean') {
          return `<div class="tool-option">
            <label class="tool-option-bool">
              <input type="checkbox" class="tool-option-bool-input" data-tool="${escHtml(tool.name)}" data-key="${escHtml(opt.key)}"
                ${opt.default ? 'checked' : ''}
                onclick="event.stopPropagation()" onchange="event.stopPropagation()" />
              <span class="tool-option-label">${escHtml(opt.label)}</span>
            </label>
          </div>`;
        }
        return '';
      }).join('');

      label.innerHTML = `
        <input type="checkbox" value="${escHtml(tool.name)}" />
        <span class="checkmark">✓</span>
        <div>
          <div class="tool-name">${escHtml(tool.name)}<span class="tool-cat-hint cat-${escHtml(tool._catId)}">${escHtml(getCatLabel(tool._catId))}</span></div>
          <div class="tool-desc">${escHtml(tool.description)}</div>
          ${optionsHtml}
        </div>
      `;
      checks.appendChild(label);
    });

    group.appendChild(checks);

    header.querySelector('.cat-select-all').addEventListener('click', (e) => {
      const btn = e.currentTarget;
      const allChecks = checks.querySelectorAll('input[type="checkbox"]');
      const anyUnchecked = Array.from(allChecks).some(cb => !cb.checked);
      allChecks.forEach(cb => { cb.checked = anyUnchecked; });
      updateSelectAllBtn(btn, checks);
    });

    checks.addEventListener('change', () => {
      const btn = header.querySelector('.cat-select-all');
      updateSelectAllBtn(btn, checks);
    });

    container.appendChild(group);
  });
}

function updateSelectAllBtn(btn, checksContainer) {
  const allChecks = checksContainer.querySelectorAll('input[type="checkbox"]');
  const allChecked = Array.from(allChecks).every(cb => cb.checked);
  btn.textContent = allChecked ? 'Deselect all' : 'Select all';
}

// ── Mission List ──────────────────────────────────────────────────────────────

async function loadMissions() {
  try {
    missionsList = await fetch(`${API_BASE}/missions`).then(r => r.json());
    renderMissionsGrid();
  } catch (e) {
    console.warn('Failed to load missions', e);
  }
}

function renderMissionsGrid() {
  const grid = document.getElementById('missions-grid');
  if (!grid) return;
  if (!missionsList.length) {
    grid.innerHTML = '<div class="empty-state missions-empty">No missions yet. Create your first mission to get started.</div>';
    return;
  }
  grid.innerHTML = '';
  missionsList.forEach(m => {
    const inputCount = (m.inputs || []).length;
    const card = document.createElement('div');
    card.className = 'mission-card';
    card.innerHTML = `
      <div class="mc-header">
        <span class="mc-name">${escHtml(m.name)}</span>
        <button class="btn-delete-mission" data-id="${escHtml(m.id)}" title="Delete mission">🗑</button>
      </div>
      ${m.description ? `<div class="mc-desc">${escHtml(m.description)}</div>` : ''}
      ${m.scope ? `<div class="mc-scope">Scope: <code>${escHtml(m.scope)}</code></div>` : ''}
      <div class="mc-meta">
        <span class="mc-meta-item">${inputCount} input${inputCount !== 1 ? 's' : ''}</span>
        <span class="mc-meta-sep">·</span>
        <span class="mc-meta-item">${timeAgo(m.created_at)}</span>
      </div>
    `;
    card.addEventListener('click', (e) => {
      if (e.target.closest('.btn-delete-mission')) return;
      navigateToMission(m.id);
    });
    card.querySelector('.btn-delete-mission').addEventListener('click', async (e) => {
      e.stopPropagation();
      if (!confirm(`Delete mission "${m.name}" and all its scans? This cannot be undone.`)) return;
      try {
        const res = await fetch(`${API_BASE}/missions/${m.id}`, { method: 'DELETE' });
        if (!res.ok) throw new Error(await res.text());
        await loadMissions();
      } catch (err) {
        alert(`Delete failed: ${err.message}`);
      }
    });
    grid.appendChild(card);
  });
}

// ── New Mission Modal ─────────────────────────────────────────────────────────

function openNewMissionModal() {
  const modal = document.getElementById('modal-new-mission');
  if (!modal) return;
  document.getElementById('nm-name').value = '';
  document.getElementById('nm-desc').value = '';
  document.getElementById('nm-inputs-list').innerHTML = '';
  addNewMissionInputRow(); // start with one row
  modal.style.display = 'flex';
  document.getElementById('nm-name').focus();
}

function closeNewMissionModal() {
  const modal = document.getElementById('modal-new-mission');
  if (modal) modal.style.display = 'none';
}

function addNewMissionInputRow(type = 'domain', value = '') {
  const list = document.getElementById('nm-inputs-list');
  if (!list) return;
  const row = document.createElement('div');
  row.className = 'nm-input-row';
  row.innerHTML = `
    <select class="nm-input-type modal-select">
      <option value="domain" ${type === 'domain' ? 'selected' : ''}>Domain</option>
      <option value="company" ${type === 'company' ? 'selected' : ''}>Company</option>
      <option value="ip" ${type === 'ip' ? 'selected' : ''}>IP</option>
      <option value="person" ${type === 'person' ? 'selected' : ''}>Person</option>
      <option value="email" ${type === 'email' ? 'selected' : ''}>Email</option>
    </select>
    <input type="text" class="nm-input-value" placeholder="value" value="${escHtml(value)}" autocomplete="off" spellcheck="false" />
    <button class="btn-rm-input" title="Remove">✕</button>
  `;
  row.querySelector('.btn-rm-input').addEventListener('click', () => row.remove());
  list.appendChild(row);
}

document.getElementById('nm-btn-add-input')?.addEventListener('click', () => addNewMissionInputRow());

document.getElementById('btn-new-mission')?.addEventListener('click', openNewMissionModal);
document.getElementById('modal-nm-close')?.addEventListener('click', closeNewMissionModal);
document.getElementById('modal-nm-cancel')?.addEventListener('click', closeNewMissionModal);

document.getElementById('modal-new-mission')?.addEventListener('click', (e) => {
  if (e.target === document.getElementById('modal-new-mission')) closeNewMissionModal();
});

document.getElementById('modal-nm-submit')?.addEventListener('click', async () => {
  const name = document.getElementById('nm-name').value.trim();
  if (!name) { document.getElementById('nm-name').focus(); return; }
  const description = document.getElementById('nm-desc').value.trim();

  const inputs = [];
  document.querySelectorAll('#nm-inputs-list .nm-input-row').forEach(row => {
    const type = row.querySelector('.nm-input-type').value;
    const value = row.querySelector('.nm-input-value').value.trim();
    if (value) inputs.push({ type, value });
  });

  try {
    const res = await fetch(`${API_BASE}/missions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, description, inputs }),
    });
    if (!res.ok) throw new Error(await res.text());
    const mission = await res.json();
    closeNewMissionModal();
    await loadMissions();
    navigateToMission(mission.id);
  } catch (e) {
    alert(`Failed to create mission: ${e.message}`);
  }
});

// ── Mission View ──────────────────────────────────────────────────────────────

async function navigateToMission(missionId) {
  activeMissionId = missionId;
  // Update hash (will trigger handleRoute, but showMissionView is idempotent)
  if (window.location.hash !== `#mission/${missionId}`) {
    window.location.hash = `#mission/${missionId}`;
    return; // handleRoute will call loadMissionView
  }
  showMissionView();
  await loadMissionView(missionId);
}

async function loadMissionView(missionId) {
  try {
    const mission = await fetch(`${API_BASE}/missions/${missionId}`).then(r => r.json());
    activeMission = mission;

    document.getElementById('mv-name').textContent = mission.name;
    document.getElementById('mv-desc').textContent = mission.description || '';
    const scopeRow = document.getElementById('mv-scope-row');
    if (mission.scope) {
      scopeRow.style.display = '';
      document.getElementById('mv-scope').textContent = mission.scope;
    } else {
      scopeRow.style.display = 'none';
    }

    renderMissionInputs(mission.inputs || []);

    // Load scans tab by default
    await loadMissionScansTab(missionId);
  } catch (e) {
    console.error('Failed to load mission view', e);
  }
}

function renderMissionInputs(inputs) {
  const list = document.getElementById('mv-inputs-list');
  if (!list) return;
  if (!inputs.length) {
    list.innerHTML = '<div class="empty-state">No inputs yet. Add a domain, IP, or URL.</div>';
    return;
  }
  list.innerHTML = '';
  inputs.forEach(inp => {
    const item = document.createElement('div');
    item.className = 'mv-input-item';
    item.innerHTML = `
      <span class="mv-input-type-badge inp-type-${escHtml(inp.type)}">${escHtml(inp.type)}</span>
      <span class="mv-input-value"><code>${escHtml(inp.value)}</code></span>
      <button class="btn-rm-input" data-id="${inp.id}" title="Remove input">✕</button>
    `;
    item.querySelector('.btn-rm-input').addEventListener('click', async (e) => {
      const id = e.currentTarget.dataset.id;
      try {
        const res = await fetch(`${API_BASE}/missions/${activeMissionId}/inputs/${id}`, { method: 'DELETE' });
        if (!res.ok) throw new Error(await res.text());
        await loadMissionView(activeMissionId);
      } catch (err) {
        alert(`Failed to remove input: ${err.message}`);
      }
    });
    list.appendChild(item);
  });
}

document.getElementById('mv-btn-add-input')?.addEventListener('click', () => {
  openAddInputModal(activeMissionId);
});

// ── Add Input Modal ───────────────────────────────────────────────────────────

let _addInputMissionId = null;

function openAddInputModal(missionId) {
  _addInputMissionId = missionId;
  document.getElementById('ai-type').value = 'domain';
  document.getElementById('ai-value').value = '';
  document.getElementById('modal-add-input').style.display = 'flex';
  setTimeout(() => document.getElementById('ai-value').focus(), 50);
}

function closeAddInputModal() {
  document.getElementById('modal-add-input').style.display = 'none';
  _addInputMissionId = null;
}

document.getElementById('modal-ai-close')?.addEventListener('click', closeAddInputModal);
document.getElementById('modal-ai-cancel')?.addEventListener('click', closeAddInputModal);
document.getElementById('modal-add-input')?.addEventListener('click', (e) => {
  if (e.target === document.getElementById('modal-add-input')) closeAddInputModal();
});

document.getElementById('modal-ai-submit')?.addEventListener('click', async () => {
  const type = document.getElementById('ai-type').value;
  const value = document.getElementById('ai-value').value.trim();
  if (!value) { document.getElementById('ai-value').focus(); return; }
  if (!_addInputMissionId) return;
  try {
    const res = await fetch(`${API_BASE}/missions/${_addInputMissionId}/inputs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type, value }),
    });
    if (!res.ok) throw new Error(await res.text());
    closeAddInputModal();
    await loadMissionView(_addInputMissionId);
  } catch (e) {
    alert(`Failed to add input: ${e.message}`);
  }
});

document.getElementById('ai-value')?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') document.getElementById('modal-ai-submit').click();
});

// ── Mission Tabs ──────────────────────────────────────────────────────────────

document.querySelectorAll('.mv-tab').forEach(btn => {
  btn.addEventListener('click', async () => {
    document.querySelectorAll('.mv-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.mv-tab-panel').forEach(p => p.style.display = 'none');
    btn.classList.add('active');
    const tab = btn.dataset.tab;
    document.getElementById(`mv-tab-${tab}`).style.display = '';
    if (!activeMissionId) return;
    if (tab === 'dashboard') await loadMissionDashboardTab(activeMissionId);
    if (tab === 'knowledge') await loadMissionKnowledgeTab(activeMissionId);
  });
});

async function loadMissionScansTab(missionId) {
  const list = document.getElementById('mv-scans-list');
  if (!list) return;
  list.innerHTML = '<div class="empty-state">Loading…</div>';
  try {
    const scans = await fetch(`${API_BASE}/scans`).then(r => r.json());
    const missionScans = scans.filter(s => s.mission_id === missionId);
    if (!missionScans.length) {
      list.innerHTML = '<div class="empty-state">No scans yet. Click ▶ New Scan to get started.</div>';
      return;
    }
    list.innerHTML = '';
    missionScans.forEach(scan => {
      const item = document.createElement('div');
      item.className = 'mv-scan-item';
      item.innerHTML = `
        <span class="h-status ${scan.status}"></span>
        <span class="mv-scan-target">${escHtml(scan.target)}</span>
        <span class="mv-scan-tools">${(scan.tools || []).length} tool${(scan.tools || []).length !== 1 ? 's' : ''}</span>
        <span class="mv-scan-status ${scan.status}">${escHtml(scan.status)}</span>
        <span class="mv-scan-time">${timeAgo(scan.created_at)}</span>
        <a class="h-logs-btn" href="#logs?scan=${escHtml(scan.id)}" title="View Logs" onclick="event.stopPropagation()">📋</a>
      `;
      item.addEventListener('click', (e) => {
        if (e.target.closest('.h-logs-btn')) return;
        navigateToScan(scan.id, missionId);
      });
      list.appendChild(item);
    });
  } catch (e) {
    list.innerHTML = `<div class="empty-state">Error: ${escHtml(e.message)}</div>`;
  }
}

async function getMissionInputsAsItems(missionId) {
  try {
    const mission = await fetch(`${API_BASE}/missions/${missionId}`).then(r => r.json());
    return (mission.inputs || []).map(inp => ({
      id:            null,
      value:         inp.value,
      data_type:     inp.type,
      discovered_by: '📌 input',
      first_seen:    '',
      is_false_positive: 0,
      _is_input:     true,
    }));
  } catch { return []; }
}

async function loadMissionDashboardTab(missionId) {
  const body = document.getElementById('mv-dashboard-body');
  if (!body) return;
  body.innerHTML = '<div class="empty-state">Loading…</div>';
  try {
    // Load mission inputs + all knowledge items (including FP)
    const [inputItems, knowledgeItems] = await Promise.all([
      getMissionInputsAsItems(missionId),
      fetch(`${API_BASE}/missions/${missionId}/knowledge`).then(r => r.json()),
    ]);
    // Merge: inputs first, then knowledge (dedup by value+type)
    const seenKeys = new Set(inputItems.map(i => `${i.data_type}:${i.value}`));
    const filteredKnowledge = knowledgeItems.filter(i => !seenKeys.has(`${i.data_type}:${i.value}`));
    const items = [...inputItems, ...filteredKnowledge];
    if (!items.length) {
      body.innerHTML = '<div class="empty-state">No results yet. Run a scan in this mission.</div>';
      return;
    }

    // Group by data_type
    const grouped = {};
    items.forEach(item => {
      const dt = item.data_type || 'unknown';
      (grouped[dt] = grouped[dt] || []).push(item);
    });

    const types = Object.keys(grouped).sort();
    body.innerHTML = types.map(dt => {
      const typeItems = grouped[dt];
      const rows = typeItems.map(item => {
        const isFp = item.is_false_positive === 1 || item.is_false_positive === true;
        const isInput = item._is_input === true;
        const fpClass = isFp ? ' fp-row' : '';
        const fpBadge = isFp ? '<span class="fp-badge">FP</span>' : '';
        const inputBadge = isInput ? '<span class="input-badge">seed</span>' : '';
        const fpBtnTitle = isFp ? 'Un-mark false positive' : 'Mark as false positive';
        const fpBtn = !isInput ? `<button class="btn-fp" title="${fpBtnTitle}" data-result-id="${item.id}" data-is-fp="${isFp ? '1' : '0'}">${isFp ? '↩' : '🚫'}</button>` : '';
        const extraCols = getTypeColumns(item);
        const extraCells = extraCols.length
          ? extraCols.map(c => `<td class="dns-detail">${renderCellValue(c.value, c.field)}</td>`).join('')
          : '<td>—</td>';
        const primaryVal = item.value || '—';
        const primaryCell = `${renderCellValue(primaryVal, item.data_type)}${fpBadge}${inputBadge}`;
        return `<tr class="dash-result-row${fpClass}" data-result-id="${item.id}" data-is-fp="${isFp ? '1' : '0'}">
          <td>${primaryCell}</td>
          ${extraCells}
          <td>${escHtml(item.discovered_by || '—')}</td>
          <td>${escHtml((item.first_seen || '').split('T')[0])}</td>
          <td>${fpBtn}</td>
        </tr>`;
      }).join('');
      return `<div class="mv-dash-section">
        <div class="mv-dash-type-header collapsible-header" data-target="dash-${dt}">
          <span class="collapse-arrow">▾</span>
          <span class="mv-dash-type">${escHtml(dt)}</span>
          <span class="mv-dash-count">${typeItems.length}</span>
          <button class="btn-csv-inline" data-tab="dashboard" data-type="${escHtml(dt)}" title="Export ${escHtml(dt)} as CSV">⬇ CSV</button>
        </div>
        <div class="collapsible-body" id="dash-${escHtml(dt)}">
          <div class="mv-table-wrap">
            <table class="mv-dash-table">
              <thead><tr>
                <th>Value</th>
                ${(DATA_TYPE_COLUMNS[dt] || []).map(c => `<th>${escHtml(c.label)}</th>`).join('')}
                ${!(DATA_TYPE_COLUMNS[dt]||[]).length ? '<th>—</th>' : ''}
                <th>Discovered by</th><th>First seen</th><th></th>
              </tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>
      </div>`;
    }).join('');

    // Store grouped data for CSV export by type
    body._csvData = grouped;

    // Collapsible headers + CSV buttons
    body.querySelectorAll('.collapsible-header').forEach(hdr => {
      hdr.addEventListener('click', (e) => {
        if (e.target.classList.contains('btn-csv-inline')) return; // don't collapse on CSV click
        const target = document.getElementById(hdr.dataset.target);
        const arrow  = hdr.querySelector('.collapse-arrow');
        if (!target) return;
        const collapsed = target.style.display === 'none';
        target.style.display = collapsed ? '' : 'none';
        if (arrow) arrow.textContent = collapsed ? '▾' : '▸';
      });
    });

    body.querySelectorAll('.btn-csv-inline').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const dt   = btn.dataset.type;
        const tab  = btn.dataset.tab;
        const data = body._csvData?.[dt] || [];
        const typeCols = DATA_TYPE_COLUMNS[dt] || [];
        const rows = data.map(i => {
          const row = { value: i.value || '' };
          typeCols.forEach(col => {
            const raw = (i.data || {})[col.field];
            row[col.label] = Array.isArray(raw) ? raw.join(', ') : (raw ?? '');
          });
          row.discovered_by = i.discovered_by || (i._is_input ? 'seed' : '');
          row.first_seen    = (i.first_seen || '').split('T')[0];
          if (tab === 'dashboard') row.false_positive = i.is_false_positive ? 'yes' : 'no';
          return row;
        });
        exportCsv(rows, `${tab}-${dt}-${(activeMissionId||'').slice(0,8)}.csv`);
      });
    });

    // Attach FP button listeners
    body.querySelectorAll('.btn-fp').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        e.stopPropagation();
        const resultId = parseInt(btn.dataset.resultId, 10);
        const isFp = btn.dataset.isFp === '1';
        const newValue = !isFp;
        try {
          const res = await fetch(`${API_BASE}/results/${resultId}/false-positive`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ value: newValue }),
          });
          if (!res.ok) throw new Error(await res.text());
          // Reload dashboard
          await loadMissionDashboardTab(missionId);
        } catch (err) {
          alert(`Failed: ${err.message}`);
        }
      });
    });
  } catch (e) {
    body.innerHTML = `<div class="empty-state">Error: ${escHtml(e.message)}</div>`;
  }
}

async function loadMissionKnowledgeTab(missionId) {
  const body = document.getElementById('mv-knowledge-body');
  if (!body) return;
  body.innerHTML = '<div class="empty-state">Loading…</div>';
  try {
    // Load mission inputs + knowledge (FP excluded)
    const [inputItems, knowledgeItems] = await Promise.all([
      getMissionInputsAsItems(missionId),
      fetch(`${API_BASE}/missions/${missionId}/knowledge?exclude_fp=true`).then(r => r.json()),
    ]);
    const seenKeys = new Set(inputItems.map(i => `${i.data_type}:${i.value}`));
    const filteredKnowledge = knowledgeItems.filter(i => !seenKeys.has(`${i.data_type}:${i.value}`));
    const items = [...inputItems, ...filteredKnowledge];
    if (!items.length) {
      body.innerHTML = '<div class="empty-state">No knowledge yet. Run scans in this mission.</div>';
      return;
    }

    // Group by data_type
    const grouped = {};
    items.forEach(item => {
      const dt = item.data_type || 'unknown';
      (grouped[dt] = grouped[dt] || []).push(item);
    });

    const types = Object.keys(grouped).sort();
    body.innerHTML = types.map(dt => {
      const typeItems = grouped[dt];
      const rows = typeItems.map(item => {
        const extraCols = getTypeColumns(item);
        const extraCells = extraCols.length
          ? extraCols.map(c => `<td class="dns-detail">${renderCellValue(c.value, c.field)}</td>`).join('')
          : '<td>—</td>';
        return `<tr>
          <td>${renderCellValue(item.value || '—', item.data_type)}</td>
          ${extraCells}
          <td>${escHtml(item.discovered_by || '—')}</td>
          <td>${escHtml((item.first_seen || '').split('T')[0])}</td>
        </tr>`;
      }).join('');
      return `<div class="mv-knowledge-section">
        <div class="mv-knowledge-type-header collapsible-header" data-target="know-${dt}">
          <span class="collapse-arrow">▾</span>
          <span class="mv-knowledge-type">${escHtml(dt)}</span>
          <span class="mv-knowledge-count">${typeItems.length}</span>
          <button class="btn-csv-inline" data-tab="knowledge" data-type="${escHtml(dt)}" title="Export ${escHtml(dt)} as CSV">⬇ CSV</button>
        </div>
        <div class="collapsible-body" id="know-${escHtml(dt)}">
          <div class="mv-table-wrap">
            <table class="mv-knowledge-table">
              <thead><tr>
                <th>Value</th>
                ${(DATA_TYPE_COLUMNS[dt] || []).map(c => `<th>${escHtml(c.label)}</th>`).join('')}
                ${!(DATA_TYPE_COLUMNS[dt]||[]).length ? '<th>—</th>' : ''}
                <th>Discovered by</th><th>First seen</th>
              </tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>
      </div>`;
    }).join('');

    // Store grouped data for CSV export by type
    body._csvData = grouped;

    // Collapsible headers + CSV buttons
    body.querySelectorAll('.collapsible-header').forEach(hdr => {
      hdr.addEventListener('click', (e) => {
        if (e.target.classList.contains('btn-csv-inline')) return;
        const target = document.getElementById(hdr.dataset.target);
        const arrow  = hdr.querySelector('.collapse-arrow');
        if (!target) return;
        const collapsed = target.style.display === 'none';
        target.style.display = collapsed ? '' : 'none';
        if (arrow) arrow.textContent = collapsed ? '▾' : '▸';
      });
    });

    body.querySelectorAll('.btn-csv-inline').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const dt   = btn.dataset.type;
        const data = body._csvData?.[dt] || [];
        const typeCols = DATA_TYPE_COLUMNS[dt] || [];
        const rows = data.map(i => {
          const row = { value: i.value || '' };
          typeCols.forEach(col => {
            const raw = (i.data || {})[col.field];
            row[col.label] = Array.isArray(raw) ? raw.join(', ') : (raw ?? '');
          });
          row.discovered_by = i.discovered_by || (i._is_input ? 'seed' : '');
          row.first_seen    = (i.first_seen || '').split('T')[0];
          return row;
        });
        exportCsv(rows, `knowledge-${dt}-${(activeMissionId||'').slice(0,8)}.csv`);
      });
    });
  } catch (e) {
    body.innerHTML = `<div class="empty-state">Error: ${escHtml(e.message)}</div>`;
  }
}

// ── CSV export ────────────────────────────────────────────────────────────────

function exportCsv(rows, filename) {
  if (!rows.length) return;
  const cols = Object.keys(rows[0]);
  const escape = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [cols.map(escape).join(',')];
  rows.forEach(row => lines.push(cols.map(c => escape(row[c])).join(',')));
  const blob = new Blob([lines.join('\r\n')], { type: 'text/csv' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

document.getElementById('btn-export-dashboard')?.addEventListener('click', async () => {
  if (!activeMissionId) return;
  const [inputItems, knowledgeItems] = await Promise.all([
    getMissionInputsAsItems(activeMissionId),
    fetch(`${API_BASE}/missions/${activeMissionId}/knowledge`).then(r => r.json()),
  ]);
  const seenKeys = new Set(inputItems.map(i => `${i.data_type}:${i.value}`));
  const items = [
    ...inputItems,
    ...knowledgeItems.filter(i => !seenKeys.has(`${i.data_type}:${i.value}`)),
  ];
  const rows = items.map(i => ({
    type:          i.data_type || '',
    value:         i.value || '',
    discovered_by: i.discovered_by || (i._is_input ? 'seed' : ''),
    first_seen:    (i.first_seen || '').split('T')[0],
    false_positive: i.is_false_positive ? 'yes' : 'no',
  }));
  exportCsv(rows, `dashboard-${activeMissionId.slice(0,8)}.csv`);
});

document.getElementById('btn-export-knowledge')?.addEventListener('click', async () => {
  if (!activeMissionId) return;
  const [inputItems, knowledgeItems] = await Promise.all([
    getMissionInputsAsItems(activeMissionId),
    fetch(`${API_BASE}/missions/${activeMissionId}/knowledge?exclude_fp=true`).then(r => r.json()),
  ]);
  const seenKeys = new Set(inputItems.map(i => `${i.data_type}:${i.value}`));
  const items = [
    ...inputItems,
    ...knowledgeItems.filter(i => !seenKeys.has(`${i.data_type}:${i.value}`)),
  ];
  const rows = items.map(i => ({
    type:          i.data_type || '',
    value:         i.value || '',
    discovered_by: i.discovered_by || (i._is_input ? 'seed' : ''),
    first_seen:    (i.first_seen || '').split('T')[0],
  }));
  exportCsv(rows, `knowledge-${activeMissionId.slice(0,8)}.csv`);
});

// Mission back button
document.getElementById('mv-back')?.addEventListener('click', () => {
  activeMissionId = null;
  activeMission = null;
  window.location.hash = '#missions';
});

// Mission delete button
document.getElementById('mv-btn-delete')?.addEventListener('click', async () => {
  if (!activeMission) return;
  if (!confirm(`Delete mission "${activeMission.name}" and all its scans? This cannot be undone.`)) return;
  try {
    const res = await fetch(`${API_BASE}/missions/${activeMissionId}`, { method: 'DELETE' });
    if (!res.ok) throw new Error(await res.text());
    activeMissionId = null;
    activeMission = null;
    await loadMissions();
    window.location.hash = '#missions';
  } catch (e) {
    alert(`Delete failed: ${e.message}`);
  }
});

// ── New Scan Modal ────────────────────────────────────────────────────────────

function openNewScanModal(missionId) {
  const modal = document.getElementById('modal-new-scan');
  if (!modal) return;
  const hint = document.getElementById('ns-mission-hint');
  if (hint && activeMission) {
    const inputs = (activeMission.inputs || []);
    hint.textContent = inputs.length
      ? `Mission inputs: ${inputs.map(i => i.value).join(', ')}`
      : 'No inputs configured for this mission.';
  }
  // Re-render tool selector in modal to ensure fresh state
  renderToolSelector('ns-tool-categories');
  modal.style.display = 'flex';
}

function closeNewScanModal() {
  document.getElementById('modal-new-scan').style.display = 'none';
  const btn = document.getElementById('modal-ns-submit');
  if (btn) { btn.disabled = false; btn.textContent = '▶ Start Scan'; }
}

document.getElementById('modal-ns-close')?.addEventListener('click', closeNewScanModal);
document.getElementById('modal-ns-cancel')?.addEventListener('click', closeNewScanModal);
document.getElementById('modal-new-scan')?.addEventListener('click', (e) => {
  if (e.target === document.getElementById('modal-new-scan')) closeNewScanModal();
});

document.getElementById('mv-btn-new-scan')?.addEventListener('click', () => {
  if (!activeMissionId) { alert('No mission selected.'); return; }
  openNewScanModal(activeMissionId);
});

document.getElementById('modal-ns-submit')?.addEventListener('click', async () => {
  if (!activeMissionId) return;

  const tools = Array.from(document.querySelectorAll('#ns-tool-categories input[type="checkbox"]:checked'))
    .map(cb => cb.value);
  if (!tools.length) { alert('Select at least one tool.'); return; }

  const tool_options = {};
  document.querySelectorAll('#ns-tool-categories .tool-option-select').forEach(sel => {
    const toolName = sel.dataset.tool;
    const key = sel.dataset.key;
    if (toolName && key && tools.includes(toolName)) {
      if (!tool_options[toolName]) tool_options[toolName] = {};
      tool_options[toolName][key] = sel.value;
    }
  });
  document.querySelectorAll('#ns-tool-categories .tool-option-bool-input').forEach(inp => {
    const toolName = inp.dataset.tool;
    const key = inp.dataset.key;
    if (toolName && key && tools.includes(toolName)) {
      if (!tool_options[toolName]) tool_options[toolName] = {};
      tool_options[toolName][key] = inp.checked;
    }
  });

  const btn = document.getElementById('modal-ns-submit');
  btn.disabled = true;
  btn.textContent = '▶ Starting…';

  try {
    const body = { mission_id: activeMissionId, tools };
    if (Object.keys(tool_options).length) body.tool_options = tool_options;

    const res = await fetch(`${API_BASE}/scans`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || res.statusText);
    }
    const scan = await res.json();
    closeNewScanModal();
    navigateToScan(scan.id, activeMissionId);
  } catch (e) {
    alert(`Failed to start scan: ${e.message}`);
    btn.disabled = false;
    btn.textContent = '▶ Start Scan';
  }
});

// ── Scan View ─────────────────────────────────────────────────────────────────

async function navigateToScan(scanId, missionId) {
  activeScanId = scanId;
  activeMissionId = missionId || activeMissionId;
  showScanView();
  await loadScan(scanId);
}

document.getElementById('sv-back')?.addEventListener('click', () => {
  // Disconnect WS
  if (activeWs) { activeWs.onclose = null; activeWs.close(); activeWs = null; }
  // Go back to mission view — force route even if hash doesn't change
  const mid = activeMissionId;
  if (mid) {
    if (window.location.hash === `#mission/${mid}`) {
      // Hash unchanged → hashchange won't fire → call handleRoute manually
      handleRoute();
    } else {
      window.location.hash = `#mission/${mid}`;
    }
  } else {
    window.location.hash = '#missions';
  }
});

elBtnStop?.addEventListener('click', async () => {
  if (!activeScanId) return;
  elBtnStop.disabled = true;
  elBtnStop.textContent = '⏳ Stopping…';
  try {
    await fetch(`${API_BASE}/scans/${activeScanId}/stop`, { method: 'POST' });
  } catch(e) {
    setStatus('⚠', `Failed to stop: ${e.message}`);
    elBtnStop.disabled = false;
    elBtnStop.textContent = '⏹ STOP';
  }
});

elBtnResume?.addEventListener('click', async () => {
  if (!activeScanId) return;
  elBtnResume.disabled = true;
  try {
    const res = await fetch(`${API_BASE}/scans/${activeScanId}/resume`, { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Resume failed');
    setStatus('<span class="spinner"></span>', 'Resuming scan…', '');
    setScanButtons('running');
    connectWs(activeScanId);
  } catch(e) {
    setStatus('⚠', `Failed to resume: ${e.message}`);
    elBtnResume.disabled = false;
  }
});

// ── DAG diagram ───────────────────────────────────────────────────────────────

function renderDag(nodes) {
  if (!nodes || !nodes.length) return;
  elDagView.style.display = 'block';
  elDagView.innerHTML = '';

  const depths = {};
  function getDepth(name) {
    if (depths[name] !== undefined) return depths[name];
    const node = nodes.find(n => n.tool === name);
    if (!node || !node.deps.length) { depths[name] = 0; return 0; }
    depths[name] = 1 + Math.max(...node.deps.map(getDepth));
    return depths[name];
  }
  nodes.forEach(n => getDepth(n.tool));

  const maxDepth = Math.max(...Object.values(depths));
  const columns = {};
  for (let d = 0; d <= maxDepth; d++) columns[d] = [];
  nodes.forEach(n => columns[depths[n.tool]].push(n));

  const edgeLabels = {};
  nodes.forEach(n => {
    (n.edges || []).forEach(e => {
      const key = `${e.from}→${n.tool}`;
      edgeLabels[key] = (e.data_types || []);
    });
  });

  const dag = document.createElement('div');
  dag.className = 'dag-diagram';

  for (let d = 0; d <= maxDepth; d++) {
    const col = document.createElement('div');
    col.className = 'dag-col';
    columns[d].forEach(node => {
      const box = document.createElement('div');
      box.className = `dag-node${node.stream_inputs ? ' dag-node-streaming' : ''}`;
      box.dataset.tool = node.tool;
      const ins  = (node.input_types || []).join(', ') || '—';
      const outs = (node.output_types || []).join(', ') || '—';
      box.innerHTML = `
        <div class="dag-tool-name">${escHtml(node.tool)}</div>
        <div class="dag-invcount" id="dag-inv-${escHtml(node.tool)}"></div>
        <div class="dag-io"><span class="dag-in">in: ${escHtml(ins)}</span></div>
        <div class="dag-io"><span class="dag-out">out: ${escHtml(outs)}</span></div>
      `;
      col.appendChild(box);
    });
    dag.appendChild(col);

    if (d < maxDepth) {
      const arrowCol = document.createElement('div');
      arrowCol.className = 'dag-arrow-col';

      const edgesHere = [];
      columns[d].forEach(srcNode => {
        columns[d + 1].forEach(dstNode => {
          const key = `${srcNode.tool}→${dstNode.tool}`;
          if (edgeLabels[key]) {
            edgesHere.push({ from: srcNode.tool, to: dstNode.tool, types: edgeLabels[key] });
          }
        });
      });

      if (edgesHere.length) {
        edgesHere.forEach(e => {
          const edgeDiv = document.createElement('div');
          edgeDiv.className = 'dag-edge';
          edgeDiv.innerHTML = `<span class="dag-arrow">→</span><span class="dag-edge-label">${escHtml(e.types.join(', '))}</span>`;
          arrowCol.appendChild(edgeDiv);
        });
      } else {
        const arrow = document.createElement('div');
        arrow.className = 'dag-arrow';
        arrow.textContent = '→';
        arrowCol.appendChild(arrow);
      }
      dag.appendChild(arrowCol);
    }
  }

  elDagView.appendChild(dag);
}

function updateDagNodeStatus(tool, status) {
  const node = elDagView.querySelector(`.dag-node[data-tool="${CSS.escape(tool)}"]`);
  if (node) {
    const streaming = node.classList.contains('dag-node-streaming') ? ' dag-node-streaming' : '';
    node.className = `dag-node dag-node-${status}${streaming}`;
  }
}

function updateDagNodeInvCount(tool, count) {
  const el = document.getElementById(`dag-inv-${tool}`);
  if (el) el.textContent = count > 0 ? `(${count})` : '';
}

// ── WebSocket ─────────────────────────────────────────────────────────────────

function connectWs(scanId) {
  if (activeWs) {
    activeWs.onclose = null;
    activeWs.close();
    activeWs = null;
  }
  clearTimeout(wsReconnectTimer);

  if (!scanId) return;

  const url = `${WS_BASE}/ws/${scanId}`;
  const ws = new WebSocket(url);
  activeWs = ws;

  ws.onopen = () => {
    wsReconnectAttempt = 0;
    elWsDot.className = 'dot connected';
    elWsLabel.textContent = 'live';
  };

  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      handleWsEvent(msg);
    } catch (e) {
      console.warn('WS parse error', e);
    }
  };

  ws.onerror = () => {
    elWsDot.className = 'dot error';
    elWsLabel.textContent = 'error';
  };

  ws.onclose = () => {
    elWsDot.className = 'dot';
    elWsLabel.textContent = 'disconnected';
    if (activeScanId === scanId) {
      const delay = Math.min(1000 * 2 ** wsReconnectAttempt, 16000);
      wsReconnectAttempt++;
      wsReconnectTimer = setTimeout(() => connectWs(scanId), delay);
    }
  };
}

// ── Invocation blocks (streaming tools) ───────────────────────────────────────

function formatInput(event) {
  if (event.input_count > 1) {
    const preview = (event.inputs || []).slice(0, 3).join(', ');
    const more = event.input_count > 3 ? ` +${event.input_count - 3} more` : '';
    return `batch of ${event.input_count}: ${preview}${more}`;
  }
  if (event.inputs && event.inputs[0]) return event.inputs[0];
  return '';
}

function getToolColumns(tool) {
  const toolDef = getToolDefinition(tool);
  return toolDef?.display_columns || [];
}

function handleToolStarted(event) {
  const invId = event.invocation_id;
  const selectedToolOptions = activeScanToolOptions[event.tool] || {};

  if (!invId) {
    const inputDesc = formatInput(event);
    ensureToolSection(event.tool, event.category, inputDesc, selectedToolOptions);
    toolSections[event.tool]?.el.classList.add('active');
    updateToolStatus(event.tool, '<span class="spinner"></span> running…');
    updateDagNodeStatus(event.tool, 'running');
    return;
  }

  toolInvocationCount[event.tool] = (toolInvocationCount[event.tool] || 0) + 1;
  updateDagNodeInvCount(event.tool, toolInvocationCount[event.tool]);
  updateDagNodeStatus(event.tool, 'running');

  const catId = toolCategoryMap[event.tool] || event.category || null;
  const inputDesc = formatInput(event);
  const cols = getToolColumns(event.tool);

  const block = document.createElement('div');
  block.id = `inv-${CSS.escape(invId)}`;
  block.className = `invocation-block${catId ? ` cat-inv-${catId}` : ''}`;
  block.innerHTML = `
    <div class="inv-header">
      <span class="inv-toggle-icon" title="Réduire / agrandir" onclick="const b=this.closest('.invocation-block');b.classList.toggle('open');this.textContent=b.classList.contains('open')?'▼':'▶'">▼</span>
      <span class="inv-tool-badge">${escHtml(event.tool)}</span>
      ${catId ? `<span class="cat-badge cat-${escHtml(catId)}">${escHtml(getCatLabel(catId))}</span>` : ''}
      ${renderToolOptionBadge(event.tool, selectedToolOptions)}
      <span class="inv-input-desc" title="${escHtml(inputDesc)}">${escHtml(inputDesc)}</span>
      <span class="inv-status running" id="invst-${escHtml(invId)}"><span class="spinner"></span> running</span>
      <span class="inv-count" id="invcnt-${escHtml(invId)}">0 results</span>
    </div>
    <div class="inv-body open">
      <div class="inv-results-wrap">
        <table>
          <thead>
            <tr>
              ${cols.map(c => `<th>${escHtml(c)}</th>`).join('')}
              <th class="col-badge">status</th>
            </tr>
          </thead>
          <tbody id="invtbody-${escHtml(invId)}"></tbody>
        </table>
        <div class="empty-state" id="invempty-${escHtml(invId)}">Waiting for results…</div>
      </div>
      <div class="table-footer">
        <button class="btn-expand-table" onclick="(function(btn){const w=btn.closest('.inv-body').querySelector('.inv-results-wrap');w.classList.toggle('expanded');btn.textContent=w.classList.contains('expanded')?'▲ Moins':'▼ Tout afficher';})(this)">▼ Tout afficher</button>
        <button class="btn-collapse-table" onclick="(function(btn){btn.closest('.invocation-block').classList.remove('open');})(this)">✕ Réduire</button>
      </div>
    </div>
  `;

  elInvContainer.prepend(block);

  invocationBlocks[invId] = {
    el:    block,
    tbody: block.querySelector(`#invtbody-${CSS.escape(invId)}`),
    empty: block.querySelector(`#invempty-${CSS.escape(invId)}`),
    rows:  [],
    cols,
    count: 0,
  };
}

function handleToolResult(event) {
  if (event.data && event.data._display === false) return;

  const invId = event.invocation_id;

  if (!invId) {
    appendResult(event.tool, event.data, false);
    return;
  }

  const block = invocationBlocks[invId];
  if (!block) return;

  if (block.empty) block.empty.style.display = 'none';

  block.count++;
  const countEl = document.getElementById(`invcnt-${CSS.escape(invId)}`);
  if (countEl) countEl.textContent = `${block.count} result${block.count !== 1 ? 's' : ''}`;

  const data = event.data;
  let cols = block.cols;
  if (!cols || cols.length === 0) {
    const t = data._type || '';
    if (DNS_COL_PREFS[t]) {
      cols = DNS_COL_PREFS[t];
    } else {
      cols = Object.keys(data).filter(k => !k.startsWith('_'));
      if (data.host && cols.includes('domain')) cols = cols.filter(c => c !== 'domain');
    }
    block.cols = cols;
    const thead = block.tbody.closest('table').querySelector('thead tr');
    thead.innerHTML = cols.map(c => `<th>${escHtml(c)}</th>`).join('') + '<th class="col-badge">status</th>';
  }

  const isKnown = data._known === true;
  const badge = activeMissionId
    ? (isKnown
        ? `<span class="result-badge known" title="Already in mission knowledge">⚪ known</span>`
        : `<span class="result-badge new-result" title="New discovery">🟢 new</span>`)
    : '';

  const toolDef = toolCatalogue.flatMap(c => c.tools).find(t => t.name === event.tool);
  const severityCol = toolDef?.severity_column || '';

  const tr = document.createElement('tr');
  tr.innerHTML = cols.map(col => {
    let val = data[col];
    if (severityCol && col === severityCol) {
      return `<td>${sevBadge(val)}</td>`;
    }
    return `<td title="${escHtml(fmt(val))}">${escHtml(fmt(val))}</td>`;
  }).join('') + `<td>${badge}</td>`;

  block.tbody.appendChild(tr);
  block.rows.push(tr);

  const wrap = block.tbody.closest('.inv-results-wrap');
  wrap.scrollTop = wrap.scrollHeight;
}

function handleToolCompleted(event) {
  const invId = event.invocation_id;

  if (!invId) {
    const errBadge = event.partial_errors
      ? ` <span class="inv-partial-error" title="${escHtml(event.partial_errors)}">⚠ partial errors</span>`
      : '';
    updateToolStatus(event.tool,
      `✓ ${event.total} result${event.total !== 1 ? 's' : ''} · ${event.duration_s}s${errBadge}`
    );
    toolSections[event.tool]?.el.classList.remove('active');
    updateDagNodeStatus(event.tool, event.partial_errors ? 'warn' : 'done');
    return;
  }

  const stEl = document.getElementById(`invst-${CSS.escape(invId)}`);
  if (stEl) {
    stEl.className = 'inv-status done';
    stEl.textContent = `✓ ${event.duration_s}s`;
  }
  const block = invocationBlocks[invId];
  if (block) block.el.classList.remove('running');
  updateDagNodeStatus(event.tool, 'done');
}

function handleToolError(event) {
  const invId = event.invocation_id;

  if (!invId) {
    showToolError(event.tool, event.message);
    updateDagNodeStatus(event.tool, 'error');
    return;
  }

  const stEl = document.getElementById(`invst-${CSS.escape(invId)}`);
  if (stEl) {
    stEl.className = 'inv-status error';
    stEl.textContent = '✗ error';
  }
  const block = invocationBlocks[invId];
  if (block) {
    block.el.classList.add('inv-error');
    const errDiv = document.createElement('div');
    errDiv.className = 'tool-error';
    errDiv.textContent = `Error: ${event.message}`;
    block.el.querySelector('.inv-body').prepend(errDiv);
  }
  updateDagNodeStatus(event.tool, 'error');
}

// ── WS event handler ──────────────────────────────────────────────────────────

function handleWsEvent(msg) {
  switch (msg.event) {
    case 'scan_started':
      setStatus('<span class="spinner"></span>', 'Scanning', msg.target);
      setScanButtons('running');
      break;

    case 'scan_dag':
      renderDag(msg.nodes);
      break;

    case 'tool_started':
      handleToolStarted(msg);
      break;

    case 'tool_result':
      handleToolResult(msg);
      break;

    case 'tool_completed':
      handleToolCompleted(msg);
      break;

    case 'ai_filter_started':
      updateToolStatus(msg.tool, '<span class="spinner"></span> AI filtering…');
      break;

    case 'ai_filter_completed':
      updateToolStatus(msg.tool, `✓ AI: kept ${msg.kept}, filtered ${msg.filtered}`);
      if (msg.filtered > 0) applyAiFilter(msg.tool);
      break;

    case 'scan_completed':
      setStatus('✅', 'Scan complete —', activeScanId?.slice(0, 8));
      setScanButtons('idle');
      elWsDot.className = 'dot';
      elWsLabel.textContent = 'done';
      if (activeWs) { activeWs.onclose = null; activeWs.close(); }
      break;

    case 'scan_stopping':
      setStatus('⏳', 'Stopping scan…', '');
      elBtnStop.disabled = true;
      elBtnStop.textContent = '⏳ Stopping…';
      break;

    case 'scan_stopped':
      setStatus('⏹', 'Scan stopped —', activeScanId?.slice(0, 8));
      setScanButtons('resumable');
      elWsDot.className = 'dot';
      elWsLabel.textContent = 'stopped';
      if (activeWs) { activeWs.onclose = null; activeWs.close(); }
      break;

    case 'scan_resumed':
      setStatus('<span class="spinner"></span>', 'Resuming scan…', '');
      setScanButtons('running');
      break;

    case 'error':
      handleToolError(msg);
      break;
  }
}

// ── Non-streaming tool sections (accordion) ────────────────────────────────────

function ensureToolSection(tool, categoryId, inputDesc = '', selectedToolOptions = null) {
  if (toolSections[tool]) return;

  const catId = categoryId || toolCategoryMap[tool] || null;
  const cols = getToolColumns(tool);
  const toolDef2 = getToolDefinition(tool);
  const hasAi = toolDef2?.requires_ai_filter || false;

  const section = document.createElement('div');
  section.className = 'tool-section open';
  section.innerHTML = `
    <div class="tool-header">
      <span class="toggle-icon">▶</span>
      <span class="tool-badge">${escHtml(tool)}</span>
      ${catId ? `<span class="cat-badge cat-${escHtml(catId)}">${escHtml(getCatLabel(catId))}</span>` : ''}
      ${renderToolOptionBadge(tool, selectedToolOptions)}
      ${inputDesc ? `<span class="tool-input-desc" title="${escHtml(inputDesc)}">← ${escHtml(inputDesc)}</span>` : ''}
      <span class="tool-status" id="ts-${tool}">pending…</span>
    </div>
    <div class="tool-body">
      ${hasAi ? `
      <div class="ai-filter-bar">
        <span class="ai-tag">🤖 AI false-positive filter</span>
        <label class="toggle-filter">
          <input type="checkbox" id="ai-toggle-${tool}">
          <span class="pill"></span>
          <span class="pill-label">Show filtered</span>
        </label>
      </div>` : ''}
      <div class="results-wrap" id="wrap-${tool}">
        <table>
          <thead>
            <tr>${cols.map(c => `<th>${escHtml(c)}</th>`).join('')}<th class="col-badge">status</th></tr>
          </thead>
          <tbody id="tbody-${tool}"></tbody>
        </table>
        <div class="empty-state" id="empty-${tool}">No results yet…</div>
      </div>
      <div class="table-footer">
        <button class="btn-expand-table" onclick="(function(btn){const w=btn.closest('.tool-body').querySelector('.results-wrap');w.classList.toggle('expanded');btn.textContent=w.classList.contains('expanded')?'▲ Moins':'▼ Tout afficher';})(this)">▼ Tout afficher</button>
        <button class="btn-collapse-table" onclick="(function(btn){btn.closest('.tool-section').classList.remove('open');})(this)">✕ Réduire</button>
      </div>
    </div>
  `;

  section.querySelector('.tool-header').addEventListener('click', () => {
    section.classList.toggle('open');
  });

  if (hasAi) {
    section.querySelector(`#ai-toggle-${tool}`).addEventListener('change', (e) => {
      toggleFilteredRows(tool, e.target.checked);
    });
  }

  elMain.appendChild(section);

  toolSections[tool] = {
    el:    section,
    tbody: section.querySelector(`#tbody-${tool}`),
    empty: section.querySelector(`#empty-${tool}`),
    rows:  [],
    cols,
  };
}

function updateToolStatus(tool, html) {
  const el = document.getElementById(`ts-${tool}`);
  if (el) el.innerHTML = html;
}

const DNS_COL_PREFS = {
  dns_A:    ['host', 'ip'],
  dns_AAAA: ['host', 'ip'],
  dns_CNAME:['host', 'cname'],
  dns_MX:   ['host', 'mx'],
  dns_NS:   ['host', 'ns'],
  dns_TXT:  ['host', 'txt'],
  dns_NX:   ['host', 'status_code'],
};

function appendResult(tool, data, aiFiltered) {
  const sec = toolSections[tool];
  if (!sec) return;

  if (sec.empty) sec.empty.style.display = 'none';

  const tr = document.createElement('tr');
  if (aiFiltered) tr.classList.add('filtered-row');

  let cols = sec.cols;
  if (!cols || cols.length === 0) {
    const t = data._type || '';
    if (DNS_COL_PREFS[t]) {
      cols = DNS_COL_PREFS[t];
    } else {
      cols = Object.keys(data).filter(k => !k.startsWith('_') && k !== 'domain' || k === 'domain' && !data.host);
      if (data.host && cols.includes('domain')) cols = cols.filter(c => c !== 'domain');
    }
    sec.cols = cols;
    const thead = sec.tbody.closest('table').querySelector('thead tr');
    thead.innerHTML = cols.map(c => `<th>${escHtml(c)}</th>`).join('') + '<th class="col-badge">status</th>';
  }

  const isKnown = data._known === true;
  const badge = activeMissionId
    ? (isKnown
        ? `<span class="result-badge known" title="Already in mission knowledge">⚪ known</span>`
        : `<span class="result-badge new-result" title="New discovery">🟢 new</span>`)
    : '';

  const toolDef3 = toolCatalogue.flatMap(c => c.tools).find(t => t.name === tool);
  const sevCol = toolDef3?.severity_column || '';

  tr.innerHTML = cols.map(col => {
    let val = data[col];
    if (sevCol && col === sevCol) {
      return `<td>${sevBadge(val)}</td>`;
    }
    return `<td title="${escHtml(fmt(val))}">${escHtml(fmt(val))}</td>`;
  }).join('') + `<td>${badge}</td>`;

  sec.tbody.appendChild(tr);
  sec.rows.push({ tr, filtered: aiFiltered });

  const wrap = sec.tbody.closest('.results-wrap');
  wrap.scrollTop = wrap.scrollHeight;
}

function applyAiFilter(tool) {
  fetch(`${API_BASE}/scans/${activeScanId}/results?tool=${tool}`)
    .then(r => r.json())
    .then(results => {
      const sec = toolSections[tool];
      if (!sec) return;
      results.forEach((res, idx) => {
        const row = sec.rows[idx];
        if (row && res.ai_filtered) {
          row.filtered = true;
          row.tr.classList.add('filtered-row');
        }
      });
    })
    .catch(console.warn);
}

function toggleFilteredRows(tool, showFiltered) {
  const sec = toolSections[tool];
  if (!sec) return;
  sec.rows.forEach(({ tr, filtered }) => {
    if (filtered) {
      tr.style.display = showFiltered ? '' : 'none';
    }
  });
}

function showToolError(tool, message) {
  const sec = toolSections[tool];
  if (!sec) return;
  sec.el.classList.add('error');
  sec.el.classList.remove('active');
  updateToolStatus(tool, `⚠ error`);

  const errorDiv = document.createElement('div');
  errorDiv.className = 'tool-error';
  errorDiv.textContent = `Error: ${message}`;
  sec.el.querySelector('.tool-body').prepend(errorDiv);
}

// ── Lazy load results per tool ────────────────────────────────────────────────

function _attachLazyLoad(scanId, toolName, total) {
  const sec = toolSections[toolName];
  if (!sec || total === 0) return;

  let loaded = false;
  let loading = false;

  const header = sec.el.querySelector('.tool-header');
  if (!header) return;

  if (!sec.tbody.querySelector('.lazy-placeholder')) {
    const placeholder = document.createElement('tr');
    placeholder.className = 'lazy-placeholder';
    placeholder.innerHTML = `<td colspan="99" class="lazy-placeholder-cell">
      <span class="lazy-count">${total} result${total !== 1 ? 's' : ''} — click to load</span>
    </td>`;
    sec.tbody.appendChild(placeholder);
  }

  async function doLoad() {
    if (loaded || loading) return;
    loading = true;

    sec.tbody.querySelectorAll('.lazy-placeholder').forEach(el => el.remove());

    let offset = 0;
    while (true) {
      const url = `${API_BASE}/scans/${scanId}/results?tool=${encodeURIComponent(toolName)}&limit=${PAGE_SIZE}&offset=${offset}`;
      const rows = await fetch(url).then(r => r.json());
      if (!rows.length) break;

      const frag = document.createDocumentFragment();
      rows.forEach(row => {
        const tr = _buildResultRow(toolName, row.data, row.ai_filtered);
        if (tr) frag.appendChild(tr);
      });
      sec.tbody.appendChild(frag);

      offset += rows.length;
      if (rows.length < PAGE_SIZE) break;
    }

    loaded = true;
    loading = false;
    if (!sec.el.classList.contains('open')) {
      sec.tbody.style.display = 'none';
    }
  }

  const origHandler = header._lazyHandler;
  if (origHandler) header.removeEventListener('click', origHandler);

  header._lazyHandler = () => {
    if (sec.el.classList.contains('open') && !loaded) {
      doLoad();
    }
  };
  header.addEventListener('click', header._lazyHandler);

  if (sec.el.classList.contains('open')) doLoad();
}

function _buildResultRow(tool, data, aiFiltered) {
  const sec = toolSections[tool];
  if (!sec) return null;
  if (data._display === false) return null;

  let cols = sec.cols;
  if (!cols || !cols.length) {
    const t = data._type || '';
    if (DNS_COL_PREFS[t]) {
      cols = DNS_COL_PREFS[t];
    } else {
      cols = Object.keys(data).filter(k => !k.startsWith('_') && k !== 'domain' || k === 'domain' && !data.host);
      if (data.host && cols.includes('domain')) cols = cols.filter(c => c !== 'domain');
    }
    sec.cols = cols;
    const thead = sec.tbody.closest('table')?.querySelector('thead tr');
    if (thead) {
      thead.innerHTML = cols.map(c => `<th>${escHtml(c)}</th>`).join('') + '<th class="col-badge">status</th>';
    }
  }
  if (!cols || !cols.length) return null;

  const toolDef = toolCatalogue.flatMap(c => c.tools).find(t => t.name === tool);
  const sevCol = toolDef?.severity_column || '';

  const isKnown = data._known === true;
  const badge = isKnown
    ? `<span class="result-badge known">⚪ known</span>`
    : `<span class="result-badge new-result">🟢 new</span>`;

  const tr = document.createElement('tr');
  if (aiFiltered) tr.classList.add('ai-filtered');
  tr.innerHTML = cols.map(col => {
    const val = data[col];
    if (sevCol && col === sevCol) return `<td>${sevBadge(val)}</td>`;
    return `<td title="${escHtml(fmt(val))}">${escHtml(fmt(val))}</td>`;
  }).join('') + `<td>${activeMissionId ? badge : ''}</td>`;

  sec.rows.push({ tr, filtered: aiFiltered });
  return tr;
}

async function loadScan(scanId) {
  elMain.innerHTML = '';
  elInvContainer.innerHTML = '';
  elDagView.style.display = 'none';
  elDagView.innerHTML = '';
  Object.keys(toolSections).forEach(k => delete toolSections[k]);
  Object.keys(invocationBlocks).forEach(k => delete invocationBlocks[k]);
  Object.keys(toolInvocationCount).forEach(k => delete toolInvocationCount[k]);
  activeScanToolOptions = {};

  try {
    const scan = await fetch(`${API_BASE}/scans/${scanId}`).then(r => r.json());
    activeScanToolOptions = scan.tool_options || {};
    // Ensure activeMissionId is set (needed for back button)
    if (scan.mission_id && !activeMissionId) {
      activeMissionId = scan.mission_id;
    }
    setStatus('📂', 'Loaded scan for', scan.target);

    const _toolRunsForDag = scan.tool_runs || [];
    const allDagTools = _toolRunsForDag.length
      ? [...new Set(_toolRunsForDag.map(r => r.tool))]
      : (scan.tools || []);

    if (allDagTools.length && toolCatalogue.length) {
      const nodes = allDagTools.map(toolName => {
        const def = toolCatalogue.flatMap(c => c.tools).find(t => t.name === toolName);
        if (!def) return null;
        const myPhase = def.phase ?? 0;
        const deps = allDagTools.filter(other => {
          const otherDef = toolCatalogue.flatMap(c => c.tools).find(t => t.name === other);
          return otherDef && (otherDef.phase ?? 0) < myPhase;
        });
        const edges = deps.map(d => ({
          from: d,
          data_types: def.input_types || [],
        }));
        return {
          tool: toolName,
          deps,
          edges,
          input_types: def.input_types || [],
          output_types: def.output_types || [],
          stream_inputs: def.stream_inputs || false,
        };
      }).filter(Boolean);
      renderDag(nodes);
    }

    const allToolRuns = scan.tool_runs || [];

    allToolRuns.forEach(run => {
      ensureToolSection(run.tool, null, '', activeScanToolOptions[run.tool]);
      if (run.status === 'completed') {
        updateToolStatus(run.tool, `✓ ${run.total || 0} results · ${(run.duration_s||0).toFixed(1)}s`);
        updateDagNodeStatus(run.tool, 'done');
        _attachLazyLoad(scanId, run.tool, run.total || 0);
      } else if (run.status === 'failed') {
        showToolError(run.tool, run.error || 'unknown error');
        updateDagNodeStatus(run.tool, 'error');
      } else if (run.status === 'running') {
        updateToolStatus(run.tool, '⏳ running…');
        updateDagNodeStatus(run.tool, 'running');
        if (run.total > 0) _attachLazyLoad(scanId, run.tool, run.total || 0);
      } else if (run.status === 'interrupted') {
        updateToolStatus(run.tool, '⚡ interrupted');
        updateDagNodeStatus(run.tool, 'error');
        if (run.total > 0) _attachLazyLoad(scanId, run.tool, run.total || 0);
      }
    });

    if (scan.status === 'running' || scan.status === 'pending') {
      connectWs(scanId);
      setScanButtons('running');
      setStatus('<span class="spinner"></span>', 'Ongoing scan —', scanId.slice(0, 8));
    } else if (scan.status === 'stopped' || scan.status === 'interrupted') {
      setStatus('⏹', `Scan ${scan.status} —`, scanId.slice(0, 8));
      setScanButtons('resumable');
    } else {
      setStatus('✅', 'Scan complete —', scanId.slice(0, 8));
      setScanButtons('idle');
    }
  } catch (e) {
    setStatus('⚠', `Failed to load scan: ${e.message}`);
  }
}

// ── Tools Page ────────────────────────────────────────────────────────────────

const DATATYPE_COLORS = {
  domain:     '#3b82f6',
  ip:         '#f97316',
  url:        '#a855f7',
  port:       '#ef4444',
  email:      '#22c55e',
  person:     '#14b8a6',
  credential: '#eab308',
  secret:     '#ec4899',
  vuln:       '#dc2626',
  leak:       '#991b1b',
  dns_A:      '#10b981',
  dns_AAAA:   '#06b6d4',
  dns_CNAME:  '#6366f1',
  dns_MX:     '#ec4899',
  dns_NS:     '#8b5cf6',
  dns_TXT:    '#f59e0b',
  dns_NX:     '#6b7280',
};

const TYPE_ICONS = {
  domain:    '🌐', ip:       '🖥',  url:      '🔗', port:     '🔌',
  email:     '📧', person:   '👤',  vuln:     '🔴', leak:     '💧',
  http_data: '📡', whois:    '📋',  secret:   '🔑', credential:'🔐',
  dns_A:     '📍', dns_AAAA: '📍',  dns_CNAME:'↪',  dns_MX:   '📬',
  dns_NS:    '🏷',  dns_TXT:  '📄',  dns_NX:   '❌',
};

const TYPE_COLORS = {
  domain:    'type-domain',    ip:       'type-ip',      url:      'type-url',
  port:      'type-port',      email:    'type-email',   vuln:     'type-vuln',
  http_data: 'type-http',      dns_A:    'type-dns-a',   dns_AAAA: 'type-dns-a',
  dns_CNAME: 'type-dns-cname', dns_MX:   'type-dns-mx',  dns_NS:   'type-dns-ns',
  dns_TXT:   'type-dns-txt',   dns_NX:   'type-dns-nx',
};

const LOG_STATUS_ICONS = {
  completed: '<span class="log-status-icon log-status-done">✓</span>',
  failed:    '<span class="log-status-icon log-status-error">✗</span>',
  running:   '<span class="log-status-icon log-status-running">⚡</span>',
  pending:   '<span class="log-status-icon log-status-pending">⏳</span>',
};

function renderTypeBadges(types, emptyLabel = '—') {
  if (!types || types.length === 0) {
    return `<span class="type-badge type-empty">${escHtml(emptyLabel)}</span>`;
  }
  return types.map(t => {
    const color = DATATYPE_COLORS[t] || '#6b7280';
    return `<span class="type-badge" style="background:${color}22;color:${color};border-color:${color}44">${escHtml(t)}</span>`;
  }).join('');
}

function renderToolsPage(categories) {
  const container = document.getElementById('tools-page-body');
  container.innerHTML = '';

  const byPhase = {};
  categories.forEach(cat => {
    cat.tools.forEach(tool => {
      const ph = tool.phase ?? 0;
      if (!byPhase[ph]) byPhase[ph] = [];
      byPhase[ph].push({ ...tool, _catId: cat.id });
    });
  });

  const phases = Object.keys(byPhase).map(Number).sort((a, b) => a - b);

  phases.forEach(ph => {
    const phTools = byPhase[ph];
    const section = document.createElement('div');
    section.className = 'tp-category';

    const heading = document.createElement('div');
    heading.className = 'tp-cat-heading';
    heading.innerHTML = `
      <span class="tp-cat-label">${escHtml(PHASE_LABELS[ph] || 'Phase ' + ph)}</span>
      <span class="tp-cat-desc">${phTools.length} outil${phTools.length > 1 ? 's' : ''}</span>
    `;
    section.appendChild(heading);

    const grid = document.createElement('div');
    grid.className = 'tp-tools-grid';

    phTools.forEach(tool => {
      const card = document.createElement('div');
      card.className = 'tp-tool-card';

      const badges = [];
      if (tool.stream_inputs) {
        badges.push('<span class="tp-badge tp-badge-stream">⚡ streaming</span>');
      } else {
        badges.push('<span class="tp-badge tp-badge-batch">⏳ batch</span>');
      }
      if (tool.supports_lambda) {
        badges.push('<span class="tp-badge tp-badge-lambda">λ lambda</span>');
      } else {
        badges.push('<span class="tp-badge tp-badge-local">🖥 local only</span>');
      }
      if (tool.requires_ai_filter) {
        badges.push('<span class="tp-badge tp-badge-ai">🤖 AI filtered</span>');
      }
      const catLabel = getCatLabel(tool._catId);
      if (catLabel) badges.push(`<span class="tp-badge cat-${escHtml(tool._catId)}" style="font-size:9px">${escHtml(catLabel)}</span>`);

      card.innerHTML = `
        <div class="tp-tool-header">
          <span class="tp-tool-name">${escHtml(tool.name)}</span>
          <div class="tp-tool-badges">${badges.join('')}</div>
        </div>
        <div class="tp-tool-desc">${escHtml(tool.description)}</div>
        <div class="tp-io-row">
          <span class="tp-io-label">IN</span>
          <div class="tp-io-types">${renderTypeBadges(tool.input_types, 'seed')}</div>
        </div>
        <div class="tp-io-row">
          <span class="tp-io-label">OUT</span>
          <div class="tp-io-types">${renderTypeBadges(tool.output_types)}</div>
        </div>
      `;
      grid.appendChild(card);
    });

    section.appendChild(grid);
    container.appendChild(section);
  });
}

// ── Logs Page ─────────────────────────────────────────────────────────────────

function _logFormatItem(item) {
  if (!item || typeof item !== 'object') return escHtml(String(item || ''));
  const t = item._type || item.type || '';
  const icon = TYPE_ICONS[t] || '▸';
  const typeClass = `log-type-${escHtml(t)}`;
  const typeBadge = t ? `<span class="log-io-type-badge ${typeClass}">${icon} ${escHtml(t)}</span>` : '';

  const val = item.value || item.host || item.domain || item.url ||
              item.ip || item.email || item.name || '';

  const extras = [];
  if (t === 'dns_A'    && item.ip)          extras.push(item.ip);
  if (t === 'dns_CNAME'&& item.cname)       extras.push(`↪ ${item.cname}`);
  if (t === 'dns_MX'   && item.mx)          extras.push([].concat(item.mx).join(', ').slice(0, 50));
  if (t === 'dns_TXT'  && item.txt)         extras.push([].concat(item.txt).join(' | ').slice(0, 60));
  if (t === 'http_data'&& item.status_code) extras.push(`${item.status_code}`);
  if (t === 'http_data'&& item.title)       extras.push(item.title.slice(0, 40));
  if (t === 'port')                         extras.push(`${item.protocol||'tcp'}/${item.port}  ${item.service||''}`);
  if (t === 'vuln'     && item.severity)    extras.push(item.severity.toUpperCase());
  if (t === 'email'    && item.source)      extras.push(item.source);

  const extraHtml = extras.length
    ? ` <span class="log-io-extra">${escHtml(extras.join('  ·  '))}</span>`
    : '';

  return `${typeBadge}<span class="log-io-val">${escHtml(val)}</span>${extraHtml}`;
}

async function loadLogsPage(scanId = null) {
  const timeline = document.getElementById('log-timeline');
  const scanSelect = document.getElementById('log-scan-select');
  if (!timeline || !scanSelect) return;

  try {
    const resp = await fetch(`${API_BASE}/scans`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const scans = await resp.json();
    scanSelect.innerHTML = '<option value="">— Select a scan —</option>' +
      scans.map(s => {
        const date = (s.created_at||'').replace('T',' ').slice(0,16);
        const statusIcon = s.status === 'completed' ? '✅' : s.status === 'failed' ? '❌' : s.status === 'interrupted' ? '⚡' : '⏳';
        return `<option value="${escHtml(s.id)}" ${s.id === scanId ? 'selected' : ''}>${statusIcon} ${escHtml(s.target)}  ·  ${escHtml(date)}</option>`;
      }).join('');
    const newSelect = scanSelect.cloneNode(true);
    scanSelect.parentNode.replaceChild(newSelect, scanSelect);
    newSelect.addEventListener('change', () => {
      window.location.hash = newSelect.value ? `#logs?scan=${newSelect.value}` : '#logs';
    });
    if (scanId) newSelect.value = scanId;
  } catch(e) {
    timeline.innerHTML = `<div class="empty-state">Error: ${escHtml(e.message)}</div>`;
    return;
  }

  if (!scanId) {
    timeline.innerHTML = '<div class="log-empty-state"><span class="log-empty-icon">📋</span><span>Select a scan above to view its invocation logs</span></div>';
    return;
  }

  timeline.innerHTML = '<div class="log-loading">Loading logs…</div>';

  try {
    const invs = await fetch(`${API_BASE}/scans/${scanId}/log`).then(r => r.json());
    if (!invs.length) {
      timeline.innerHTML = '<div class="log-empty-state"><span class="log-empty-icon">🔍</span><span>No log entries for this scan.</span></div>';
      return;
    }

    const total     = invs.length;
    const done      = invs.filter(i => i.status === 'completed').length;
    const failed    = invs.filter(i => i.status === 'failed').length;
    const totalOut  = invs.reduce((s, i) => s + (i.output_count||0), 0);
    const totalDur  = invs.reduce((s, i) => s + (i.duration_s||0), 0);
    const statsBar  = document.getElementById('log-stats-bar');
    if (statsBar) {
      statsBar.style.display = 'flex';
      statsBar.innerHTML = `
        <span class="log-stat"><strong>${total}</strong> invocations</span>
        <span class="log-stat-sep">·</span>
        <span class="log-stat"><strong>${done}</strong> completed</span>
        ${failed ? `<span class="log-stat-sep">·</span><span class="log-stat log-stat-fail"><strong>${failed}</strong> failed</span>` : ''}
        <span class="log-stat-sep">·</span>
        <span class="log-stat"><strong>${totalOut.toLocaleString()}</strong> results</span>
        <span class="log-stat-sep">·</span>
        <span class="log-stat"><strong>${totalDur.toFixed(1)}s</strong> total</span>
      `;
    }

    const frag = document.createDocumentFragment();

    invs.forEach(inv => {
      const statusIcon = LOG_STATUS_ICONS[inv.status] || '';
      const catId = toolCategoryMap[inv.tool] || '';
      const catClass = catId ? `log-cat-${escHtml(catId)}` : '';
      const dur = inv.duration_s ? `${inv.duration_s.toFixed(1)}s` : '';
      const outCount = inv.output_count || 0;
      const startTime = (inv.started_at||'').replace('T',' ').slice(11,19);
      const allInputs = inv.inputs || [];
      const inputHtml = allInputs.map(it => `<div class="log-io-item">${_logFormatItem(it)}</div>`).join('');

      const el = document.createElement('div');
      el.className = `log-invocation ${catClass}`;
      el.dataset.scanId = scanId;
      el.dataset.tool   = inv.tool;
      el.innerHTML = `
        <div class="log-inv-header">
          <span class="log-inv-toggle">▶</span>
          ${statusIcon}
          ${startTime ? `<span class="log-inv-time">${escHtml(startTime)}</span>` : ''}
          <span class="log-inv-tool-badge">${escHtml(inv.tool)}</span>
          ${catId ? `<span class="cat-badge cat-${escHtml(catId)}">${escHtml(getCatLabel(catId))}</span>` : ''}
          <span class="log-inv-meta">
            ${outCount ? `<span class="log-inv-count">${outCount.toLocaleString()} result${outCount !== 1 ? 's' : ''}</span>` : ''}
            ${dur ? `<span class="log-inv-duration">${escHtml(dur)}</span>` : ''}
          </span>
          ${inv.error ? `<span class="log-inv-err-badge">error</span>` : ''}
        </div>
        <div class="log-inv-body">
          ${inv.error ? `<div class="log-error-msg">⚠ ${escHtml(inv.error)}</div>` : ''}
          ${inputHtml ? `
            <div class="log-io-section">
              <div class="log-io-label">INPUT <span class="log-io-count">${allInputs.length}</span></div>
              <div class="log-io-items">${inputHtml}</div>
            </div>` : ''}
          <div class="log-io-section log-output-section">
            <div class="log-io-label">OUTPUT <span class="log-io-count">${outCount}</span></div>
            <div class="log-io-items log-output-items">
              <div class="log-output-placeholder">▶ Expand to load all ${outCount} results</div>
            </div>
          </div>
        </div>`;

      let outputLoaded = false;
      el.querySelector('.log-inv-header').addEventListener('click', async () => {
        el.classList.toggle('log-open');
        el.querySelector('.log-inv-toggle').textContent = el.classList.contains('log-open') ? '▼' : '▶';

        if (el.classList.contains('log-open') && !outputLoaded && outCount > 0) {
          outputLoaded = true;
          const itemsEl = el.querySelector('.log-output-items');
          itemsEl.innerHTML = '<div class="log-output-placeholder">Loading…</div>';
          try {
            const rows = await fetch(`${API_BASE}/scans/${scanId}/log/${encodeURIComponent(inv.tool)}/results`).then(r => r.json());
            if (!rows.length) {
              itemsEl.innerHTML = '<div class="log-output-placeholder">No results.</div>';
            } else {
              const frag2 = document.createDocumentFragment();
              rows.forEach(row => {
                const item = row.data || row;
                const div = document.createElement('div');
                div.className = 'log-io-item';
                div.innerHTML = _logFormatItem(item);
                frag2.appendChild(div);
              });
              itemsEl.innerHTML = '';
              itemsEl.appendChild(frag2);
            }
          } catch(e2) {
            itemsEl.innerHTML = `<div class="log-output-placeholder">Error: ${escHtml(e2.message)}</div>`;
          }
        }
      });

      frag.appendChild(el);
    });

    timeline.innerHTML = '';
    timeline.appendChild(frag);

  } catch(e) {
    timeline.innerHTML = `<div class="log-empty-state"><span class="log-empty-icon">⚠</span><span>Error: ${escHtml(e.message)}</span></div>`;
  }
}

// ── Settings Page ─────────────────────────────────────────────────────────────

async function loadSettingsPage() {
  const body = document.getElementById('settings-body');
  if (!body) return;

  body.innerHTML = '<div class="settings-loading">Loading…</div>';

  let current = {};
  try { current = await fetch(`${API_BASE}/settings`).then(r => r.json()); } catch(e) {}

  const groupsHtml = getSettingsGroups().map(g => `
    <div class="settings-group">
      <div class="settings-group-header">
        <div>
          <div class="settings-group-title">${g.title}</div>
          <div class="settings-group-desc">${escHtml(g.desc)}</div>
        </div>
      </div>
      ${g.fields.map(m => {
        const val = current[m.key] || '';
        const isSet = val.length > 0;
        return `<div class="settings-row">
          <div class="settings-label-wrap">
            <span class="settings-label">${escHtml(m.label)}</span>
            ${m.hint ? `<a class="settings-hint" href="${escHtml(m.hintUrl||'#')}" target="_blank" rel="noopener">${escHtml(m.hint)} ↗</a>` : ''}
          </div>
          <div class="settings-input-wrap">
            ${m.type === 'select' ? `
              <select class="settings-input settings-select" id="s-${m.key}" name="${m.key}">
                ${(m.options||[]).map(o => `<option value="${escHtml(o.value)}" ${val === o.value ? 'selected' : ''}>${escHtml(o.label)}</option>`).join('')}
              </select>` : `
              <input
                class="settings-input ${isSet ? 'settings-input-set' : ''}"
                type="${m.type === 'password' ? 'password' : 'text'}"
                id="s-${m.key}" name="${m.key}"
                value="${escHtml(val)}"
                placeholder="${escHtml(m.placeholder || (m.type === 'password' ? '••••••••' : ''))}"
                autocomplete="off" spellcheck="false"
              />
              ${m.type === 'password' ? `<button type="button" class="settings-toggle-vis" data-target="s-${m.key}" title="Show/hide">👁</button>` : ''}`
            }
          </div>
          <div class="settings-status-dot ${isSet ? 'dot-set' : 'dot-unset'}" title="${isSet ? 'Configured' : 'Not set'}"></div>
        </div>`;
      }).join('')}
    </div>`).join('');

  body.innerHTML = `
    <form id="settings-form" class="settings-form">
      ${groupsHtml}
      <div class="settings-actions">
        <button type="submit" class="settings-save-btn">💾 Save all settings</button>
        <span id="settings-status" class="settings-saved-msg"></span>
      </div>
    </form>

    <div class="settings-group settings-lambda-section">
      <div class="settings-group-header">
        <div>
          <div class="settings-group-title">🚀 Lambda Deployment</div>
          <div class="settings-group-desc">Build and push the Lambda container image to AWS ECR</div>
        </div>
      </div>
      <div class="settings-lambda-row">
        <button class="settings-lambda-btn" id="btn-lambda-deploy">🚀 Force rebuild &amp; deploy</button>
        <span id="lambda-status" class="settings-lambda-status"></span>
      </div>
    </div>`;

  body.querySelectorAll('.settings-toggle-vis').forEach(btn => {
    btn.addEventListener('click', () => {
      const inp = document.getElementById(btn.dataset.target);
      if (!inp) return;
      inp.type = inp.type === 'password' ? 'text' : 'password';
      btn.textContent = inp.type === 'password' ? '👁' : '🙈';
    });
  });

  body.querySelectorAll('.settings-input').forEach(inp => {
    inp.addEventListener('input', () => {
      const dot = inp.closest('.settings-row')?.querySelector('.settings-status-dot');
      if (dot) {
        dot.className = 'settings-status-dot ' + (inp.value ? 'dot-set' : 'dot-unset');
      }
      inp.classList.toggle('settings-input-set', inp.value.length > 0);
    });
  });

  document.getElementById('settings-form').addEventListener('submit', async e => {
    e.preventDefault();
    const updates = {};
    getSettingsMeta().forEach(m => {
      const v = document.getElementById(`s-${m.key}`)?.value;
      if (v !== undefined) updates[m.key] = v;
    });
    const st = document.getElementById('settings-status');
    const btn = e.submitter;
    if (btn) btn.disabled = true;
    try {
      await fetch(`${API_BASE}/settings`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(updates) });
      if (st) { st.textContent = '✓ Saved'; setTimeout(() => { st.textContent = ''; }, 3000); }
    } catch(err) {
      if (st) st.textContent = '✗ ' + err.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  document.getElementById('btn-lambda-deploy')?.addEventListener('click', async function() {
    const st = document.getElementById('lambda-status');
    this.disabled = true;
    if (st) st.textContent = '⏳ Building & deploying…';
    try {
      const res = await fetch(`${API_BASE}/settings/lambda/deploy?force=true`, { method: 'POST' });
      const data = await res.json();
      if (st) st.textContent = data.ok ? '✓ ' + data.message : '✗ ' + (data.message || data.detail || 'Error');
    } catch(err) {
      if (st) st.textContent = '✗ ' + err.message;
    } finally {
      this.disabled = false;
    }
  });
}

// ── Page navigation ───────────────────────────────────────────────────────────

const elMissionsPage   = document.getElementById('missions-page');
const elMissionViewPg  = document.getElementById('mission-view-page');
const elScanViewPg     = document.getElementById('scan-view-page');
const elToolsPage      = document.getElementById('tools-page');
const elLogsPage       = document.getElementById('logs-page');
const elSettingsPage   = document.getElementById('settings-page');

const elNavMissions = document.getElementById('nav-missions');
const elNavTools    = document.getElementById('nav-tools');
const elNavLogs     = document.getElementById('nav-logs');
const elNavSettings = document.getElementById('nav-settings');

function hideAllPages() {
  [elMissionsPage, elMissionViewPg, elScanViewPg, elToolsPage, elLogsPage, elSettingsPage].forEach(el => {
    if (el) el.style.display = 'none';
  });
  [elNavMissions, elNavTools, elNavLogs, elNavSettings].forEach(el => el?.classList.remove('active'));
}

function showMissionsPage() {
  hideAllPages();
  if (elMissionsPage) elMissionsPage.style.display = 'block';
  elNavMissions?.classList.add('active');
}

function showMissionView() {
  hideAllPages();
  if (elMissionViewPg) elMissionViewPg.style.display = 'block';
  elNavMissions?.classList.add('active');
  // Reset tabs to Scans
  document.querySelectorAll('.mv-tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.mv-tab-panel').forEach(p => p.style.display = 'none');
  const scansTab = document.querySelector('.mv-tab[data-tab="scans"]');
  if (scansTab) scansTab.classList.add('active');
  const scansPanel = document.getElementById('mv-tab-scans');
  if (scansPanel) scansPanel.style.display = '';
}

function showScanView() {
  hideAllPages();
  if (elScanViewPg) elScanViewPg.style.display = 'block';
  elNavMissions?.classList.add('active');
}

function showToolsPage() {
  hideAllPages();
  if (elToolsPage) elToolsPage.style.display = 'block';
  elNavTools?.classList.add('active');
  if (toolCatalogue.length) renderToolsPage(toolCatalogue);
}

function showLogsPage(scanId = null) {
  hideAllPages();
  if (elLogsPage) elLogsPage.style.display = 'block';
  elNavLogs?.classList.add('active');
  loadLogsPage(scanId);
}

function showSettingsPage() {
  hideAllPages();
  if (elSettingsPage) elSettingsPage.style.display = 'block';
  elNavSettings?.classList.add('active');
  loadSettingsPage();
}

// ── Routing ───────────────────────────────────────────────────────────────────

function handleRoute() {
  const hash = window.location.hash;
  if (hash === '#tools') {
    showToolsPage();
  } else if (hash === '#settings') {
    showSettingsPage();
  } else if (hash.startsWith('#logs')) {
    const params = new URLSearchParams(hash.replace('#logs', '').replace(/^\?/, ''));
    showLogsPage(params.get('scan') || null);
  } else if (hash.startsWith('#mission/')) {
    const missionId = hash.slice('#mission/'.length);
    activeMissionId = missionId;
    showMissionView();
    loadMissionView(missionId);
  } else {
    // Default: missions list
    showMissionsPage();
    loadMissions();
  }
}

window.addEventListener('hashchange', handleRoute);

elNavMissions?.addEventListener('click', e => { e.preventDefault(); window.location.hash = '#missions'; });
elNavTools?.addEventListener('click',    e => { e.preventDefault(); window.location.hash = '#tools'; });
elNavLogs?.addEventListener('click',     e => { e.preventDefault(); window.location.hash = '#logs'; });
elNavSettings?.addEventListener('click', e => { e.preventDefault(); window.location.hash = '#settings'; });

// ── Init ──────────────────────────────────────────────────────────────────────

handleRoute();
loadToolCatalogue();
