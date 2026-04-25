(function () {
  'use strict';

  var API_BASE_URL = 'http://localhost:8000';

  var SELECTORS = [
    'input[autocomplete*="cc"]',
    'input[name*="card"]',
    'input[name*="carte"]',
    'form[action*="pay"]',
    'form[action*="checkout"]',
    'form[action*="paiement"]'
  ];

  var hasPaymentField = SELECTORS.some(function (sel) {
    return document.querySelector(sel) !== null;
  });
  if (!hasPaymentField) return;

  if (document.getElementById('fraudlens-banner')) return;

  // Inject styles once (keep markup clean, avoid inline style bloat).
  if (!document.getElementById('fraudlens-style')) {
    var style = document.createElement('style');
    style.id = 'fraudlens-style';
    style.textContent = [
      ':root{--fraudlens-h:48px}',
      '#fraudlens-banner{position:fixed;top:0;left:0;right:0;height:var(--fraudlens-h);z-index:2147483647}',
      '#fraudlens-banner *{box-sizing:border-box}',
      '#fraudlens-banner{font-family:system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}',
      '#fraudlens-banner{color:#fff}',
      '#fraudlens-banner{position:fixed;display:grid;grid-template-columns:1fr auto;align-items:center;gap:10px;padding:0 10px}',
      '#fraudlens-banner{background:var(--fraudlens-bg,#6b7280)}',
      '#fraudlens-banner{box-shadow:0 8px 20px rgba(0,0,0,.18)}',
      '#fraudlens-banner{border-bottom:1px solid rgba(255,255,255,.15)}',
      '#fraudlens-banner{backdrop-filter:saturate(140%) blur(8px)}',
      '#fraudlens-banner .fl-main{min-width:0;display:flex;justify-content:center}',
      '#fraudlens-banner .fl-title{display:none}',
      '#fraudlens-banner .fl-msg{min-width:0;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:600;opacity:.98;text-align:center}',
      '#fraudlens-banner .fl-actions{display:flex;align-items:center;gap:6px}',
      '#fraudlens-banner button{appearance:none;color:#fff;cursor:pointer;font:inherit;line-height:1}',
      '#fraudlens-banner button:active{transform:translateY(1px)}',
      '#fraudlens-banner .fl-details{background:rgba(255,255,255,.14);border:1px solid rgba(255,255,255,.22);border-radius:10px;padding:6px 8px;font-weight:700;font-size:12px;letter-spacing:.2px}',
      '#fraudlens-banner .fl-details:hover{background:rgba(255,255,255,.22)}',
      '#fraudlens-banner .fl-details[aria-expanded="true"]{background:rgba(255,255,255,.22)}',
      '#fraudlens-banner .fl-close{background:transparent;border:none;width:32px;height:32px;display:grid;place-items:center;font-size:20px;padding:0;opacity:.95}',
      '#fraudlens-banner .fl-close:hover{opacity:1}',
      '#fraudlens-banner + #fraudlens-panel{position:fixed;left:0;right:0;top:var(--fraudlens-h);z-index:2147483647}',
      '#fraudlens-panel{font-family:system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}',
      '#fraudlens-panel{background:rgba(17,24,39,.92);color:#fff}',
      '#fraudlens-panel{padding:10px 12px 12px;border-bottom:1px solid rgba(255,255,255,.14)}',
      '#fraudlens-panel{box-shadow:0 10px 24px rgba(0,0,0,.18)}',
      '#fraudlens-panel .fl-expl{font-size:13px;line-height:1.4;opacity:.95}',
      '#fraudlens-panel .fl-hint{margin-top:6px;font-size:12px;opacity:.7}',
      '@media (max-width:480px){',
      '#fraudlens-banner{padding:0 10px}',
      '#fraudlens-banner .fl-details{display:none}',
      '}'
    ].join('');
    document.documentElement.appendChild(style);
  }

  var controller = new AbortController();
  var timeoutId = setTimeout(function () { controller.abort(); }, 5000);

  fetch(API_BASE_URL + '/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: window.location.href }),
    signal: controller.signal
  })
    .then(function (res) { return res.json(); })
    .then(function (data) {
      clearTimeout(timeoutId);

      var level = data.risk_level;
      if (!level) return;

      var BG = { LOW: '#22c55e', MEDIUM: '#f59e0b', HIGH: '#ef4444' };
      var LABEL = {
        LOW:    ‘✓ Site vérifié — risque faible’,
        MEDIUM: "⚠ Risque modéré — vérifiez l’URL",
        HIGH:   ‘✗ Site suspect’
      };

      var banner = document.createElement('div');
      banner.id = 'fraudlens-banner';
      banner.style.setProperty('--fraudlens-bg', (BG[level] || '#6b7280'));
      banner.setAttribute('role', 'status');
      banner.setAttribute('aria-live', 'polite');

      var main = document.createElement('div');
      main.className = 'fl-main';

      var title = document.createElement('span');
      title.className = 'fl-title';
      title.textContent = 'FraudLens';

      var msg = document.createElement('span');
      msg.className = 'fl-msg';
      msg.textContent = LABEL[level] || ('Risque : ' + level);

      main.appendChild(title);
      main.appendChild(msg);

      var actions = document.createElement('div');
      actions.className = 'fl-actions';

      var detailsBtn = null;
      var panel = null;
      var explanation = (data && data.explanation) ? String(data.explanation).trim() : '';
      if (level === 'HIGH' && explanation) {
        detailsBtn = document.createElement('button');
        detailsBtn.className = 'fl-details';
        detailsBtn.type = 'button';
        detailsBtn.textContent = 'Détails';
        detailsBtn.setAttribute('aria-expanded', 'false');

        panel = document.createElement('div');
        panel.id = 'fraudlens-panel';
        panel.style.display = 'none';

        var expl = document.createElement('div');
        expl.className = 'fl-expl';
        expl.textContent = explanation;

        var hint = document.createElement('div');
        hint.className = 'fl-hint';
        hint.textContent = 'Conseil : ne saisissez pas vos informations de paiement avant vérification.';

        panel.appendChild(expl);
        panel.appendChild(hint);

        detailsBtn.addEventListener('click', function () {
          var isOpen = panel.style.display !== 'none';
          panel.style.display = isOpen ? 'none' : 'block';
          detailsBtn.setAttribute('aria-expanded', isOpen ? 'false' : 'true');
        });
      }

      // Avoid covering fixed headers / first form fields.
      var prevPaddingTop = document.documentElement.style.paddingTop;

      var closeBtn = document.createElement('button');
      closeBtn.className = 'fl-close';
      closeBtn.type = 'button';
      closeBtn.textContent = '×';
      closeBtn.setAttribute('aria-label', 'Fermer');
      closeBtn.addEventListener('click', function () {
        banner.remove();
        if (panel) panel.remove();
        // Restore original offset if we added one.
        document.documentElement.style.paddingTop = prevPaddingTop;
      });

      if (detailsBtn) actions.appendChild(detailsBtn);
      actions.appendChild(closeBtn);

      banner.appendChild(main);
      banner.appendChild(actions);
      // Ensure DOM order is: banner then panel (for adjacent sibling CSS).
      if (panel) document.body.prepend(panel);
      document.body.prepend(banner);

      document.documentElement.style.paddingTop = 'var(--fraudlens-h)';
    })
    .catch(function () {
      clearTimeout(timeoutId);
      // Silent fail — API down or request timed out
    });
}());
