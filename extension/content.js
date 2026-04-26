(function () {
  'use strict';

  var API_BASE_URL = 'http://localhost:8000';
  var REQUEST_TIMEOUT_MS = 8000;

  // Client-side fast whitelist — mirrors data/trusted_domains.txt core entries.
  // Avoids showing any UI on well-known sites (no API call, no loader).
  var TRUSTED_REGISTERED_DOMAINS = new Set([
    'amazon.com','amazon.fr','amazon.co.uk','amazon.de','amazon.es','amazon.it',
    'amazon.ca','amazon.com.au','ebay.com','ebay.fr','ebay.co.uk','ebay.de',
    'cdiscount.com','fnac.com','darty.com','boulanger.com','walmart.com','etsy.com',
    'paypal.com','stripe.com','visa.com','mastercard.com','americanexpress.com',
    'google.com','google.fr','apple.com','microsoft.com','meta.com','facebook.com',
    'instagram.com','whatsapp.com','twitter.com','x.com','youtube.com','netflix.com',
    'spotify.com','discord.com','slack.com','zoom.us','github.com','gitlab.com',
    'societegenerale.fr','bnpparibas.fr','credit-agricole.fr','lcl.fr',
    'caisse-epargne.fr','labanquepostale.fr','credit-mutuel.fr','boursorama.fr',
    'boursobank.com','fortuneo.fr','revolut.com','n26.com',
    'chase.com','bankofamerica.com','wellsfargo.com','citibank.com',
    'hsbc.com','hsbc.fr','barclays.co.uk','barclays.com',
    'binance.com','coinbase.com','kraken.com','ledger.com',
    'dhl.com','dhl.fr','fedex.com','ups.com','laposte.fr','chronopost.fr',
    'impots.gouv.fr','ameli.fr','service-public.fr','caf.fr','gouv.fr',
    'orange.fr','sfr.fr','bouyguestelecom.fr','free.fr',
  ]);

  function isTrustedOrigin(url) {
    try {
      var hostname = new URL(url).hostname.toLowerCase();
      // Extract registered domain: last two labels (or three for co.uk etc.)
      var parts = hostname.split('.');
      var reg2 = parts.slice(-2).join('.');
      var reg3 = parts.slice(-3).join('.');
      return TRUSTED_REGISTERED_DOMAINS.has(reg2) || TRUSTED_REGISTERED_DOMAINS.has(reg3);
    } catch (e) { return false; }
  }
  var BANNER_AUTOHIDE_MS = 8000;
  var CACHE_TTL_MS = 5 * 60 * 1000; // 5 min
  var CACHE_KEY = 'fraudlens:cache';

  // ── 1. Detection ─────────────────────────────────────────────────────────

  var CC_INPUT_SELECTORS = [
    'input[autocomplete*="cc-"]',
    'input[autocomplete*="card"]',
    'input[name*="card_number"]',
    'input[name*="cardnumber"]',
    'input[name*="card-number"]',
    'input[name*="numero_carte"]',
    'input[id*="card"][type="text"]'
  ];

  var PAYMENT_FORM_SELECTORS = [
    'form[action*="pay"]',
    'form[action*="checkout"]',
    'form[action*="paiement"]',
    'form[action*="commande"]',
    'form[action*="order"]'
  ];

  // Word-boundary match — no start/end anchors so partial text works.
  // Covers FR + EN patterns seen on Amazon, Shopify, Stripe-hosted pages, etc.
  var PAY_BUTTON_RE = /\b(pay(?:er|ment|er\s+maintenant|(?:\s+now)?)?|buy(?:\s+(?:it\s+)?now)?|place\s+(?:\w+\s+)?order|complete\s+(?:purchase|order)|confirm(?:er)?(?:\s+(?:and\s+)?(?:pay(?:ment)?|order|commande|paiement))?|check\s*out|acheter?(?:\s+maintenant)?|commander?|passer\s+(?:la\s+|votre\s+|ma\s+)?(?:la\s+)?commande|valider\s+(?:le\s+|la\s+|mon\s+)?(?:paiement|commande)?|proc[eé]der\s+au\s+paiement|purchase|continuer\s+(?:vers\s+le\s+|au?\s+)?paiement|submit\s+(?:payment|order))\b/i;

  // Negative patterns — avoid false positives on non-payment buttons.
  var NOT_PAY_RE = /\b(add\s+to\s+cart|ajouter\s+au\s+panier|cancel|annuler|track|review|view|return|modifier|change|remov|supprimer|share|gift)\b/i;

  function buttonText(el) {
    var raw = el.innerText || el.value || el.getAttribute('aria-label') || '';
    // Collapse whitespace so "Place\nyour\norder" normalises cleanly.
    return raw.replace(/\s+/g, ' ').trim();
  }

  function looksLikePayButton(el) {
    if (!el || !el.tagName) return false;
    var tag = el.tagName;
    var isButtonish = tag === 'BUTTON'
      || (tag === 'INPUT' && /^(submit|button)$/i.test(el.type))
      || (tag === 'A' && el.getAttribute('role') === 'button');
    if (!isButtonish) return false;
    var text = buttonText(el);
    return PAY_BUTTON_RE.test(text) && !NOT_PAY_RE.test(text);
  }

  function isPaymentForm(form) {
    if (!form || !form.matches) return false;
    for (var i = 0; i < PAYMENT_FORM_SELECTORS.length; i++) {
      if (form.matches(PAYMENT_FORM_SELECTORS[i])) return true;
    }
    for (var j = 0; j < CC_INPUT_SELECTORS.length; j++) {
      if (form.querySelector(CC_INPUT_SELECTORS[j])) return true;
    }
    return false;
  }

  // ── 2. Cache (per-origin TTL) ────────────────────────────────────────────

  function readCache() {
    try {
      var raw = localStorage.getItem(CACHE_KEY);
      return raw ? JSON.parse(raw) : {};
    } catch (e) { return {}; }
  }

  function writeCache(map) {
    try { localStorage.setItem(CACHE_KEY, JSON.stringify(map)); } catch (e) {}
  }

  function getCached(origin) {
    var entry = readCache()[origin];
    if (!entry || (Date.now() - entry.ts) > CACHE_TTL_MS) return null;
    return entry.data;
  }

  function setCached(origin, data) {
    var map = readCache();
    map[origin] = { ts: Date.now(), data: data };
    writeCache(map);

    // Mirror to chrome.storage so the popup can show the latest verdict.
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      var entry = {};
      entry['fraudlens:' + origin] = { ts: Date.now(), data: data };
      try { chrome.storage.local.set(entry); } catch (e) {}
    }
  }

  function currentOrigin() {
    try { return new URL(window.location.href).origin; }
    catch (e) { return window.location.origin || window.location.href; }
  }

  // ── 3. API call ──────────────────────────────────────────────────────────

  function analyze(url) {
    var origin;
    try { origin = new URL(url).origin; } catch (e) { origin = url; }
    var cached = getCached(origin);
    if (cached) return Promise.resolve(cached);

    var controller = new AbortController();
    var tid = setTimeout(function () { controller.abort(); }, REQUEST_TIMEOUT_MS);

    return fetch(API_BASE_URL + '/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: url }),
      signal: controller.signal
    })
      .then(function (res) {
        clearTimeout(tid);
        if (!res.ok) throw new Error('non-2xx');
        return res.json();
      })
      .then(function (data) {
        setCached(origin, data);
        // Notify background to update badge + history
        try {
          chrome.runtime.sendMessage({
            type: 'fraudlens-result',
            url: url,
            origin: origin,
            risk_level: data.risk_level,
            risk_score: data.risk_score,
            explanation: data.explanation || '',
          });
        } catch (e) {}
        return data;
      })
      .catch(function (err) {
        clearTimeout(tid);
        throw err;
      });
  }

  // ── 4. UI ────────────────────────────────────────────────────────────────

  var SIGNAL_LABELS = {
    semantic_similarity:  'Similarité sémantique',
    domain_age_days:      'Âge du domaine',
    whois_registrar_risk: 'Registrar',
    tls_cert_age_days:    'Cert. TLS',
    url_fuzzy_hash_score: 'Hash URL',
    redirect_chain_depth: 'Redirections',
    domain_entropy:       'Entropie domaine'
  };

  function injectStyles() {
    if (document.getElementById('fraudlens-style')) return;
    var style = document.createElement('style');
    style.id = 'fraudlens-style';
    style.textContent = [
      ':root{--fraudlens-h:48px}',
      '#fraudlens-banner *{box-sizing:border-box}',
      '#fraudlens-banner{position:fixed;top:0;left:0;right:0;height:var(--fraudlens-h);z-index:2147483647;color:#fff;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;display:grid;grid-template-columns:1fr auto;align-items:center;gap:10px;padding:0 14px;background:var(--fraudlens-bg,#6b7280);box-shadow:0 8px 20px rgba(0,0,0,.18)}',
      '#fraudlens-banner .fl-msg{font-weight:600;text-align:center;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
      '#fraudlens-banner button{appearance:none;color:#fff;cursor:pointer;font:inherit}',
      '#fraudlens-banner .fl-close{background:transparent;border:none;width:32px;height:32px;font-size:20px;opacity:.95}',
      '#fraudlens-banner .fl-close:hover{opacity:1}',

      '#fraudlens-overlay{position:fixed;inset:0;background:rgba(15,23,42,.65);backdrop-filter:blur(4px);z-index:2147483646;display:flex;align-items:center;justify-content:center;padding:20px;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}',
      '#fraudlens-modal{background:#fff;color:#111827;border-radius:16px;max-width:480px;width:100%;box-shadow:0 25px 50px -12px rgba(0,0,0,.4);overflow:hidden;animation:fl-pop .15s ease-out}',
      '@keyframes fl-pop{from{transform:scale(.95);opacity:0}to{transform:scale(1);opacity:1}}',
      '#fraudlens-modal .fl-head{padding:18px 22px;background:#ef4444;color:#fff;display:flex;align-items:center;gap:10px}',
      '#fraudlens-modal .fl-head .fl-icon{font-size:24px;line-height:1}',
      '#fraudlens-modal .fl-head h2{margin:0;font-size:18px;font-weight:700}',
      '#fraudlens-modal .fl-body{padding:18px 22px}',
      '#fraudlens-modal .fl-score-row{display:flex;align-items:baseline;gap:8px;margin-bottom:12px}',
      '#fraudlens-modal .fl-score-num{font-size:42px;font-weight:800;color:#ef4444;line-height:1}',
      '#fraudlens-modal .fl-score-denom{font-size:16px;color:#9ca3af}',
      '#fraudlens-modal .fl-explanation{font-size:14px;line-height:1.5;color:#374151;margin-bottom:14px}',
      '#fraudlens-modal .fl-signals{font-size:13px;color:#4b5563;border-top:1px solid #e5e7eb;padding-top:12px;margin-bottom:6px}',
      '#fraudlens-modal .fl-signals h3{margin:0 0 8px;font-size:11px;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:.4px}',
      '#fraudlens-modal .fl-sig-row{display:flex;justify-content:space-between;padding:3px 0}',
      '#fraudlens-modal .fl-actions{display:flex;gap:10px;padding:14px 22px 18px}',
      '#fraudlens-modal .fl-btn{flex:1;padding:11px;border-radius:10px;border:none;font-size:14px;font-weight:600;cursor:pointer;font-family:inherit}',
      '#fraudlens-modal .fl-btn-cancel{background:#1e293b;color:#fff}',
      '#fraudlens-modal .fl-btn-cancel:hover{background:#0f172a}',
      '#fraudlens-modal .fl-btn-force{background:#fff;color:#ef4444;border:1px solid #fecaca}',
      '#fraudlens-modal .fl-btn-force:hover{background:#fef2f2}',

      '#fraudlens-loader{position:fixed;inset:0;background:rgba(15,23,42,.45);z-index:2147483646;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}',
      '#fraudlens-loader .fl-card{background:#fff;color:#111827;border-radius:14px;padding:18px 22px;display:flex;align-items:center;gap:12px;box-shadow:0 10px 25px rgba(0,0,0,.25);font-weight:600}',
      '#fraudlens-loader .fl-spin{width:20px;height:20px;border:3px solid #e5e7eb;border-top-color:#6366f1;border-radius:50%;animation:fl-rotate .8s linear infinite}',
      '@keyframes fl-rotate{to{transform:rotate(360deg)}}'
    ].join('');
    document.documentElement.appendChild(style);
  }

  function showBanner(level, _explanation) {
    if (document.getElementById('fraudlens-banner')) return;
    injectStyles();
    var BG = { LOW: '#22c55e', MEDIUM: '#f59e0b', HIGH: '#ef4444' };
    var LABEL = {
      LOW:    '✓ Site vérifié — risque faible',
      MEDIUM: '⚠ Risque modéré — vérifiez l\'URL avant de payer',
      HIGH:   '✗ Site suspect — paiement déconseillé'
    };

    var banner = document.createElement('div');
    banner.id = 'fraudlens-banner';
    banner.style.setProperty('--fraudlens-bg', BG[level] || '#6b7280');
    banner.setAttribute('role', 'status');
    banner.setAttribute('aria-live', 'polite');

    var msg = document.createElement('span');
    msg.className = 'fl-msg';
    msg.textContent = LABEL[level] || ('Risque : ' + level);

    var close = document.createElement('button');
    close.className = 'fl-close';
    close.type = 'button';
    close.textContent = '×';
    close.setAttribute('aria-label', 'Fermer');
    close.addEventListener('click', function () { banner.remove(); });

    banner.appendChild(msg);
    banner.appendChild(close);
    (document.body || document.documentElement).prepend(banner);
    setTimeout(function () { if (banner.parentNode) banner.remove(); }, BANNER_AUTOHIDE_MS);
  }

  function showLoader() {
    injectStyles();
    if (document.getElementById('fraudlens-loader')) return;
    var overlay = document.createElement('div');
    overlay.id = 'fraudlens-loader';
    var card = document.createElement('div');
    card.className = 'fl-card';
    var spin = document.createElement('div');
    spin.className = 'fl-spin';
    var label = document.createElement('div');
    label.textContent = 'Vérification du site…';
    card.appendChild(spin);
    card.appendChild(label);
    overlay.appendChild(card);
    document.body.appendChild(overlay);
  }

  function hideLoader() {
    var l = document.getElementById('fraudlens-loader');
    if (l) l.remove();
  }

  function showHighModal(data, onProceed, onCancel) {
    injectStyles();
    if (document.getElementById('fraudlens-overlay')) return;

    var overlay = document.createElement('div');
    overlay.id = 'fraudlens-overlay';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');

    var modal = document.createElement('div');
    modal.id = 'fraudlens-modal';

    var head = document.createElement('div');
    head.className = 'fl-head';
    var icon = document.createElement('span');
    icon.className = 'fl-icon';
    icon.textContent = '⚠';
    var h2 = document.createElement('h2');
    h2.textContent = 'Site potentiellement frauduleux';
    head.appendChild(icon);
    head.appendChild(h2);

    var body = document.createElement('div');
    body.className = 'fl-body';

    var scoreRow = document.createElement('div');
    scoreRow.className = 'fl-score-row';
    var scoreNum = document.createElement('span');
    scoreNum.className = 'fl-score-num';
    scoreNum.textContent = (data.risk_score != null) ? String(data.risk_score) : '—';
    var scoreDenom = document.createElement('span');
    scoreDenom.className = 'fl-score-denom';
    scoreDenom.textContent = '/ 100';
    scoreRow.appendChild(scoreNum);
    scoreRow.appendChild(scoreDenom);

    var expl = document.createElement('div');
    expl.className = 'fl-explanation';
    expl.textContent = data.explanation || 'Plusieurs signaux indiquent un risque élevé.';

    var sigs = document.createElement('div');
    sigs.className = 'fl-signals';
    var sigsTitle = document.createElement('h3');
    sigsTitle.textContent = 'Principaux signaux';
    sigs.appendChild(sigsTitle);

    var signals = data.signals || {};
    var top3 = Object.keys(signals)
      .map(function (k) { return [k, Number(signals[k]) || 0]; })
      .sort(function (a, b) { return b[1] - a[1]; })
      .slice(0, 3);

    top3.forEach(function (pair) {
      var row = document.createElement('div');
      row.className = 'fl-sig-row';
      var name = document.createElement('span');
      name.textContent = SIGNAL_LABELS[pair[0]] || pair[0];
      var val = document.createElement('strong');
      val.textContent = pair[1].toFixed(2);
      row.appendChild(name);
      row.appendChild(val);
      sigs.appendChild(row);
    });

    body.appendChild(scoreRow);
    body.appendChild(expl);
    body.appendChild(sigs);

    var actions = document.createElement('div');
    actions.className = 'fl-actions';
    var btnCancel = document.createElement('button');
    btnCancel.type = 'button';
    btnCancel.className = 'fl-btn fl-btn-cancel';
    btnCancel.textContent = 'Annuler le paiement';
    var btnForce = document.createElement('button');
    btnForce.type = 'button';
    btnForce.className = 'fl-btn fl-btn-force';
    btnForce.textContent = 'Continuer quand même';
    actions.appendChild(btnCancel);
    actions.appendChild(btnForce);

    modal.appendChild(head);
    modal.appendChild(body);
    modal.appendChild(actions);
    overlay.appendChild(modal);
    document.body.appendChild(overlay);

    function close() { overlay.remove(); }
    btnCancel.addEventListener('click', function () { close(); if (onCancel) onCancel(); });
    btnForce.addEventListener('click',  function () { close(); if (onProceed) onProceed(); });
  }

  // ── 5. Trigger flow ──────────────────────────────────────────────────────

  // Per-page bypass: once the user has been shown the verdict, replays go through.
  var bypassedTriggers = new WeakSet();

  function handlePaymentAttempt(originalEvent, trigger, replay) {
    if (bypassedTriggers.has(trigger)) return;
    // Trusted domain — let the payment through immediately, no analysis.
    if (isTrustedOrigin(window.location.href)) return;

    originalEvent.preventDefault();
    if (originalEvent.stopImmediatePropagation) originalEvent.stopImmediatePropagation();
    else originalEvent.stopPropagation();

    showLoader();
    analyze(window.location.href).then(function (data) {
      hideLoader();
      var level = data.risk_level;
      if (level === 'HIGH') {
        showHighModal(
          data,
          function onProceed() {
            bypassedTriggers.add(trigger);
            if (replay) replay();
          },
          function onCancel() { /* stay on page */ }
        );
      } else {
        showBanner(level);
        bypassedTriggers.add(trigger);
        if (replay) replay();
      }
    }).catch(function () {
      hideLoader();
      // Fail-open: if the API is unreachable we don't block, but warn.
      showBanner('MEDIUM');
      bypassedTriggers.add(trigger);
      if (replay) replay();
    });
  }

  // Click on pay-like buttons (capture phase, walk up for icon-in-button)
  document.addEventListener('click', function (e) {
    var el = e.target;
    var hops = 0;
    while (el && el.nodeType === 1 && el !== document.body && hops < 5) {
      if (looksLikePayButton(el)) {
        var trigger = el;
        handlePaymentAttempt(e, trigger, function replay() {
          // Use a synthetic (untrusted) MouseEvent so browsers don't navigate
          // to javascript: URLs — which would trigger a CSP violation from the
          // extension's isolated world. Untrusted clicks still fire all
          // addEventListener onclick handlers on the element.
          // For submit-type inputs inside a form, fall back to form.submit().
          var form = trigger.form || trigger.closest('form');
          if (form && (trigger.type === 'submit' || trigger.tagName === 'INPUT')) {
            try { form.submit(); } catch (_) {}
          } else {
            trigger.dispatchEvent(
              new MouseEvent('click', { bubbles: true, cancelable: true, view: window })
            );
          }
        });
        return;
      }
      el = el.parentElement;
      hops++;
    }
  }, true);

  // Submit on payment forms (capture phase)
  document.addEventListener('submit', function (e) {
    var form = e.target;
    if (!isPaymentForm(form)) return;
    handlePaymentAttempt(e, form, function replay() {
      // form.submit() does not re-fire the 'submit' event, so no infinite loop.
      try { form.submit(); } catch (err) { /* SPA forms may not have a real submit */ }
    });
  }, true);

  // ── 6. Manual trigger from popup ─────────────────────────────────────────
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener(function (msg, _sender, sendResponse) {
      if (msg && msg.type === 'fraudlens-analyze-current') {
        analyze(window.location.href)
          .then(function (data) {
            showBanner(data.risk_level);
            sendResponse({ ok: true, data: data });
          })
          .catch(function (err) { sendResponse({ ok: false, error: String(err) }); });
        return true; // async response
      }
    });
  }

  // Expose origin for the popup to look up cached verdict.
  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
    var entry = {};
    entry['fraudlens:current-origin'] = currentOrigin();
    try { chrome.storage.local.set(entry); } catch (e) {}
  }
}());
