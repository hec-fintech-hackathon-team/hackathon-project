'use strict';

var BADGE_COLORS = { HIGH: '#ef4444', MEDIUM: '#f59e0b', LOW: '#22c55e' };
var HISTORY_KEY = 'fraudlens:history';
var HISTORY_MAX = 20;

chrome.runtime.onMessage.addListener(function (msg, sender) {
  if (msg.type === 'fraudlens-result' && sender.tab) {
    var tabId = sender.tab.id;
    var level = msg.risk_level;
    var score = msg.risk_score;

    // Update icon badge
    var color = BADGE_COLORS[level] || '#6b7280';
    chrome.action.setBadgeText({ text: String(score), tabId: tabId });
    chrome.action.setBadgeBackgroundColor({ color: color, tabId: tabId });

    // Append to history
    chrome.storage.local.get([HISTORY_KEY], function (items) {
      var history = (items && items[HISTORY_KEY]) || [];
      history.unshift({
        url: msg.url,
        origin: msg.origin,
        risk_level: level,
        risk_score: score,
        explanation: msg.explanation || '',
        ts: Date.now(),
      });
      if (history.length > HISTORY_MAX) history = history.slice(0, HISTORY_MAX);
      var patch = {};
      patch[HISTORY_KEY] = history;
      chrome.storage.local.set(patch);
    });
  }

  // Clear badge when tab navigates away from an analyzed page
  if (msg.type === 'fraudlens-clear-badge' && sender.tab) {
    chrome.action.setBadgeText({ text: '', tabId: sender.tab.id });
  }
});

// Clear badge on tab navigation (new URL load)
chrome.tabs.onUpdated.addListener(function (tabId, changeInfo) {
  if (changeInfo.status === 'loading') {
    chrome.action.setBadgeText({ text: '', tabId: tabId });
  }
});
