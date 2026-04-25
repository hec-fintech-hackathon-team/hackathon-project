'use strict';

var SIGNAL_LABELS = {
  semantic_similarity:  'Similarité sémantique',
  domain_age_days:      'Âge du domaine',
  whois_registrar_risk: 'Risque registrar',
  tls_cert_age_days:    'Âge cert. TLS',
  url_fuzzy_hash_score: 'Hash URL (fuzzy)',
  redirect_chain_depth: 'Redirections',
  domain_entropy:       'Entropie domaine'
};

var RISK_COLORS = { LOW: '#22c55e', MEDIUM: '#f59e0b', HIGH: '#ef4444' };
var RISK_LABELS = { LOW: 'Faible', MEDIUM: 'Modéré', HIGH: 'Élevé' };

var urlInput    = document.getElementById('url-input');
var analyzeBtn  = document.getElementById('analyze-btn');
var resultDiv   = document.getElementById('result');
var errorDiv    = document.getElementById('error-msg');
var spinner     = document.getElementById('spinner');
var scoreNum    = document.getElementById('score-num');
var riskBadge   = document.getElementById('risk-badge');
var signalsTable = document.getElementById('signals-table');
var explanationEl = document.getElementById('explanation');

// Pre-fill with current tab URL
if (typeof chrome !== 'undefined' && chrome.tabs) {
  chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
    if (tabs && tabs[0] && tabs[0].url) {
      urlInput.value = tabs[0].url;
    }
  });
}

function showOnly(el) {
  [resultDiv, errorDiv, spinner].forEach(function (e) {
    e.style.display = 'none';
  });
  if (el) el.style.display = 'block';
}

function renderResult(data) {
  var level = data.risk_level || 'MEDIUM';
  var color = RISK_COLORS[level] || '#6b7280';

  scoreNum.textContent = data.risk_score != null ? data.risk_score : '—';

  riskBadge.textContent = RISK_LABELS[level] || level;
  riskBadge.style.background = color;

  signalsTable.innerHTML = '';
  var signals = data.signals || {};
  Object.keys(SIGNAL_LABELS).forEach(function (key) {
    var tr = document.createElement('tr');
    var tdName = document.createElement('td');
    var tdVal  = document.createElement('td');
    tdName.textContent = SIGNAL_LABELS[key];
    var raw = signals[key];
    tdVal.textContent = (raw != null) ? Number(raw).toFixed(2) : '—';
    tr.appendChild(tdName);
    tr.appendChild(tdVal);
    signalsTable.appendChild(tr);
  });

  explanationEl.textContent = data.explanation || '';
  showOnly(resultDiv);
}

analyzeBtn.addEventListener('click', function () {
  var url = urlInput.value.trim();
  if (!url) {
    urlInput.focus();
    return;
  }

  analyzeBtn.disabled = true;
  showOnly(spinner);

  var controller = new AbortController();
  var tid = setTimeout(function () { controller.abort(); }, 10000);

  fetch('http://localhost:8000/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: url }),
    signal: controller.signal
  })
    .then(function (res) {
      clearTimeout(tid);
      if (!res.ok) { throw new Error('non-2xx'); }
      return res.json();
    })
    .then(function (data) {
      renderResult(data);
    })
    .catch(function () {
      clearTimeout(tid);
      showOnly(errorDiv);
    })
    .finally(function () {
      analyzeBtn.disabled = false;
    });
});

// Allow Enter key in input
urlInput.addEventListener('keydown', function (e) {
  if (e.key === 'Enter') analyzeBtn.click();
});
