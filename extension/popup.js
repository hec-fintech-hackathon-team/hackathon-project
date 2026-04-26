'use strict';

var API_BASE_URL = 'http://localhost:8000';
var REQUEST_TIMEOUT_MS = 10000;
var STALE_THRESHOLD_MS = 60 * 1000;
var HISTORY_KEY = 'fraudlens:history';

var SIGNAL_LABELS = {
  semantic_similarity:  'Similarité sémantique',
  domain_age_days:      'Âge du domaine',
  whois_registrar_risk: 'Registrar',
  tls_cert_age_days:    'Cert. TLS',
  url_fuzzy_hash_score: 'Hash URL',
  redirect_chain_depth: 'Redirections',
  domain_entropy:       'Entropie / marque'
};

var RISK_LABELS  = { LOW: 'Risque faible', MEDIUM: 'Risque modéré', HIGH: 'Risque élevé' };
var RING_COLORS  = { LOW: '#22c55e', MEDIUM: '#f59e0b', HIGH: '#ef4444' };
var BAR_COLORS   = { LOW: '#22c55e', MEDIUM: '#f59e0b', HIGH: '#ef4444' };
var RING_CIRC    = 2 * Math.PI * 30; // ~188.5

// DOM refs
var urlInput    = document.getElementById('url-input');
var analyzeBtn  = document.getElementById('analyze-btn');
var resultDiv   = document.getElementById('result');
var errorDiv    = document.getElementById('error-msg');
var spinner     = document.getElementById('spinner');
var ringArc     = document.getElementById('ring-arc');
var ringNum     = document.getElementById('ring-num');
var scoreLevel  = document.getElementById('score-level');
var scoreUrl    = document.getElementById('score-url');
var signalsList = document.getElementById('signals-list');
var explanEl    = document.getElementById('explanation');
var voirPlusBtn = document.getElementById('voir-plus-btn');
var detailsSec  = document.getElementById('details-section');
var staleNote   = document.getElementById('stale-note');
var histEmpty   = document.getElementById('hist-empty');
var histList    = document.getElementById('hist-list');
var histClear   = document.getElementById('hist-clear');

// ── Tabs ─────────────────────────────────────────────────────────────────────

document.querySelectorAll('.tab-btn').forEach(function (btn) {
  btn.addEventListener('click', function () {
    document.querySelectorAll('.tab-btn').forEach(function (b) { b.classList.remove('active'); });
    document.querySelectorAll('.tab-panel').forEach(function (p) { p.classList.remove('active'); });
    btn.classList.add('active');
    var panel = document.getElementById('tab-' + btn.dataset.tab);
    if (panel) panel.classList.add('active');
    if (btn.dataset.tab === 'history') renderHistory();
  });
});

// ── Helpers ───────────────────────────────────────────────────────────────────

function showOnly(el) {
  [resultDiv, errorDiv, spinner].forEach(function (e) { e.style.display = 'none'; });
  if (el) el.style.display = 'block';
}

function originOf(url) {
  try { return new URL(url).origin; } catch (e) { return null; }
}

function formatAge(ms) {
  var s = Math.floor(ms / 1000);
  if (s < 60) return 'à l\'instant';
  var m = Math.floor(s / 60);
  if (m < 60) return 'il y a ' + m + ' min';
  return 'il y a ' + Math.floor(m / 60) + ' h';
}

function formatDate(ts) {
  return new Date(ts).toLocaleString('fr-FR', { hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit' });
}

// ── Render result ─────────────────────────────────────────────────────────────

function renderResult(data, ageMs) {
  var level = data.risk_level || 'MEDIUM';
  var score = (data.risk_score != null) ? data.risk_score : 0;
  var color = RING_COLORS[level] || '#6b7280';

  // Ring animation
  var offset = RING_CIRC * (1 - score / 100);
  ringArc.style.stroke = color;
  ringArc.style.strokeDashoffset = offset;
  ringNum.textContent = score;

  // Score meta
  scoreLevel.textContent = RISK_LABELS[level] || level;
  scoreLevel.style.color = color;
  scoreUrl.textContent = data.url || urlInput.value;

  // Signals
  signalsList.innerHTML = '';
  var signals = data.signals || {};
  Object.keys(SIGNAL_LABELS).forEach(function (key) {
    var raw = signals[key];
    var v = (raw != null) ? Number(raw) : 0;
    if (isNaN(v)) v = 0;
    var pct = Math.max(0, Math.min(100, Math.round(v * 100)));

    var row = document.createElement('div');
    row.className = 'sig-row';

    var name = document.createElement('span');
    name.className = 'sig-name';
    name.textContent = SIGNAL_LABELS[key];

    var val = document.createElement('span');
    val.className = 'sig-val';
    val.textContent = (raw != null) ? Number(raw).toFixed(2) : '—';

    var barWrap = document.createElement('div');
    barWrap.className = 'sig-bar-wrap';
    var bar = document.createElement('div');
    bar.className = 'sig-bar';
    bar.style.width = pct + '%';
    // Color bar by intensity
    bar.style.background = pct >= 70 ? '#ef4444' : pct >= 40 ? '#f59e0b' : '#22c55e';
    barWrap.appendChild(bar);

    row.appendChild(name);
    row.appendChild(val);
    row.appendChild(barWrap);
    signalsList.appendChild(row);
  });

  var expl = data.explanation || '';
  explanEl.textContent = expl;
  explanEl.style.display = expl ? 'block' : 'none';

  // Voir plus / Voir moins toggle
  detailsSec.classList.remove('open');
  if (expl) {
    voirPlusBtn.style.display = 'block';
    voirPlusBtn.textContent = 'Voir plus ▾';
  } else {
    voirPlusBtn.style.display = 'none';
    detailsSec.classList.add('open');
  }

  if (ageMs != null && ageMs > STALE_THRESHOLD_MS) {
    staleNote.textContent = 'Résultat en cache (' + formatAge(ageMs) + ')';
  } else {
    staleNote.textContent = '';
  }

  showOnly(resultDiv);
}

// ── API call ──────────────────────────────────────────────────────────────────

function callApi(url) {
  var controller = new AbortController();
  var tid = setTimeout(function () { controller.abort(); }, REQUEST_TIMEOUT_MS);
  return fetch(API_BASE_URL + '/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: url }),
    signal: controller.signal
  })
    .then(function (res) { clearTimeout(tid); if (!res.ok) throw new Error('non-2xx'); return res.json(); })
    .catch(function (err) { clearTimeout(tid); throw err; });
}

// ── Cache from content script ─────────────────────────────────────────────────

function loadCachedVerdict(tabUrl) {
  if (typeof chrome === 'undefined' || !chrome.storage) return Promise.resolve(null);
  var origin = originOf(tabUrl);
  if (!origin) return Promise.resolve(null);
  var key = 'fraudlens:' + origin;
  return new Promise(function (resolve) {
    chrome.storage.local.get([key], function (items) {
      var entry = items && items[key];
      if (!entry || !entry.data) { resolve(null); return; }
      resolve({ data: entry.data, age: Date.now() - entry.ts });
    });
  });
}

// ── Historique tab ────────────────────────────────────────────────────────────

function renderHistory() {
  if (typeof chrome === 'undefined' || !chrome.storage) return;
  chrome.storage.local.get([HISTORY_KEY], function (items) {
    var history = (items && items[HISTORY_KEY]) || [];
    histList.innerHTML = '';
    if (history.length === 0) {
      histEmpty.style.display = 'block';
      histClear.style.display = 'none';
      return;
    }
    histEmpty.style.display = 'none';
    histClear.style.display = 'block';

    history.forEach(function (entry) {
      var li = document.createElement('li');
      li.className = 'hist-item';

      var dot = document.createElement('span');
      dot.className = 'hist-dot ' + (entry.risk_level || '');

      var info = document.createElement('div');
      info.className = 'hist-info';
      var urlEl = document.createElement('div');
      urlEl.className = 'hist-url';
      urlEl.title = entry.url || entry.origin || '';
      urlEl.textContent = entry.origin || entry.url || '—';
      var meta = document.createElement('div');
      meta.className = 'hist-meta';
      meta.textContent = entry.ts ? formatDate(entry.ts) : '';
      info.appendChild(urlEl);
      info.appendChild(meta);

      var scoreEl = document.createElement('span');
      scoreEl.className = 'hist-score';
      scoreEl.style.color = RING_COLORS[entry.risk_level] || '#6b7280';
      scoreEl.textContent = entry.risk_score != null ? entry.risk_score : '—';

      li.appendChild(dot);
      li.appendChild(info);
      li.appendChild(scoreEl);
      histList.appendChild(li);
    });
  });
}

voirPlusBtn.addEventListener('click', function () {
  var open = detailsSec.classList.toggle('open');
  voirPlusBtn.textContent = open ? 'Voir moins ▴' : 'Voir plus ▾';
});

histClear.addEventListener('click', function () {
  if (typeof chrome === 'undefined' || !chrome.storage) return;
  var patch = {};
  patch[HISTORY_KEY] = [];
  chrome.storage.local.set(patch, renderHistory);
});

// ── Init ──────────────────────────────────────────────────────────────────────

if (typeof chrome !== 'undefined' && chrome.tabs) {
  chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
    if (!tabs || !tabs[0] || !tabs[0].url) return;
    var tabUrl = tabs[0].url;
    urlInput.value = tabUrl;
    loadCachedVerdict(tabUrl).then(function (cached) {
      if (cached) renderResult(cached.data, cached.age);
    });
  });
}

analyzeBtn.addEventListener('click', function () {
  var url = urlInput.value.trim();
  if (!url) { urlInput.focus(); return; }
  analyzeBtn.disabled = true;
  showOnly(spinner);
  callApi(url)
    .then(function (data) { renderResult(data, 0); })
    .catch(function () { showOnly(errorDiv); })
    .finally(function () { analyzeBtn.disabled = false; });
});

urlInput.addEventListener('keydown', function (e) {
  if (e.key === 'Enter') analyzeBtn.click();
});
