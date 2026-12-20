/* Shared 2-Way User <-> GUI Agent Chat Panel (Variant 2 · Bilingual CS/EN)
   Connects to local feedback server on http://127.0.0.1:18787/api/feedback */
(function initAgentChat() {
  const API = 'http://127.0.0.1:18787/api/feedback';
  let lastSig = '';
  let collapsed = window.innerWidth < 1100;
  let lastEntries = [];
  let baselineDoneKeys = null;
  let hasNewUpdate = false;

  function isEn() {
    return (document.documentElement.getAttribute('lang') || 'cs').toLowerCase().startsWith('en');
  }
  function tr(cs, en) {
    return isEn() ? en : cs;
  }

  function esc(s) {
    return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  function syncLabels() {
    const titleSpan = document.getElementById('nmAcTitleLbl');
    const colBtn = document.getElementById('nmAcCollapseBtn');
    const inp = document.getElementById('nmAcInput');
    const sendBtn = document.getElementById('nmAcSendBtn');
    const fab = document.getElementById('nmAcFab');
    const relBar = document.getElementById('nmAcReloadBar');
    if (titleSpan) titleSpan.textContent = tr('GUI Agent · Živý chat', 'GUI Agent · Live Chat');
    if (colBtn) colBtn.textContent = tr('Sbalit ›', 'Hide ›');
    if (inp) inp.placeholder = tr('Napiš zprávu GUI agentovi...', 'Message GUI agent...');
    if (sendBtn) sendBtn.textContent = tr('Odeslat', 'Send');
    if (fab) fab.textContent = tr('💬 Chat s GUI agentem', '💬 GUI Agent Chat');
    if (relBar) {
      relBar.querySelector('span').textContent = tr('Nová úprava stránky je připravena', 'New page update is ready');
      relBar.querySelector('button').textContent = tr('↻ Obnovit stránku', '↻ Reload page');
    }
    lastSig = '';
    renderEntries(lastEntries);
  }

  function buildUI() {
    const aside = document.createElement('aside');
    aside.id = 'nmAgentChat';
    aside.className = 'nm-agent-chat' + (collapsed ? ' collapsed' : '');
    aside.setAttribute('aria-label', 'GUI Agent Chat');
    aside.innerHTML = `
      <div class="nm-ac-header">
        <div class="nm-ac-title">
          <span class="nm-dot" style="color:var(--status-online)"></span>
          <span id="nmAcTitleLbl">GUI Agent · Živý chat</span>
        </div>
        <button class="nm-btn nm-btn-ghost nm-btn-sm" id="nmAcCollapseBtn">Sbalit ›</button>
      </div>
      <div id="nmAcReloadBar" style="display:none;align-items:center;justify-content:space-between;gap:8px;padding:7px 12px;background:var(--status-online-bg);border-bottom:1px solid var(--status-online-border);font-size:11.5px;color:var(--status-online);">
        <span>Nová úprava stránky je připravena</span>
        <button type="button" class="nm-btn nm-btn-sm nm-btn-primary" style="padding:2px 8px;height:26px;font-size:11px;" onclick="location.reload()">↻ Obnovit stránku</button>
      </div>
      <div class="nm-ac-stream" id="nmAcStream">
        <div style="font-size:12px;color:var(--text-muted);text-align:center;padding:18px 8px;">...</div>
      </div>
      <div class="nm-ac-composer">
        <input id="nmAcInput" class="nm-input" type="text" placeholder="Napiš zprávu GUI agentovi..." />
        <button id="nmAcSendBtn" class="nm-btn nm-btn-primary nm-btn-sm" style="height:36px;">Odeslat</button>
      </div>
    `;

    const fab = document.createElement('button');
    fab.id = 'nmAcFab';
    fab.className = 'nm-btn nm-btn-primary nm-ac-fab' + (collapsed ? ' visible' : '');
    fab.textContent = '💬 Chat s GUI agentem';

    document.body.appendChild(aside);
    document.body.appendChild(fab);
    syncBodyClass();

    document.getElementById('nmAcCollapseBtn').addEventListener('click', () => setCollapsed(true));
    fab.addEventListener('click', () => setCollapsed(false));
    document.getElementById('nmAcSendBtn').addEventListener('click', sendFromPanel);
    document.getElementById('nmAcInput').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') sendFromPanel();
    });

    const obs = new MutationObserver(() => syncLabels());
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ['lang'] });
    syncLabels();
  }

  function syncBodyClass() {
    document.body.classList.toggle('has-agent-chat-open', !collapsed);
  }

  function setCollapsed(next) {
    collapsed = next;
    const aside = document.getElementById('nmAgentChat');
    const fab = document.getElementById('nmAcFab');
    if (aside) aside.classList.toggle('collapsed', collapsed);
    if (fab) fab.classList.toggle('visible', collapsed);
    syncBodyClass();
  }

  function statusBadge(st) {
    if (st === 'done') return `<span style="color:var(--status-online);">${tr('✓ hotovo', '✓ done')}</span>`;
    if (st === 'in_progress') return `<span style="color:var(--status-sleep);">${tr('⚙ zpracovávám', '⚙ in progress')}</span>`;
    return `<span>${tr('⏳ čeká', '⏳ pending')}</span>`;
  }

  function renderEntries(entries) {
    lastEntries = Array.isArray(entries) ? entries : [];
    const doneKeys = lastEntries.filter(e => e.status === 'done').map(e => `${e.id}:${(e.reply || '').length}`);
    if (baselineDoneKeys === null) {
      baselineDoneKeys = new Set(doneKeys);
    } else if (!hasNewUpdate && doneKeys.some(k => !baselineDoneKeys.has(k))) {
      hasNewUpdate = true;
      const relBar = document.getElementById('nmAcReloadBar');
      if (relBar) relBar.style.display = 'flex';
    }
    const stream = document.getElementById('nmAcStream');
    if (!stream) return;
    const sig = (isEn() ? 'en:' : 'cs:') + JSON.stringify(lastEntries.map(e => [e.id, e.status, e.reply || '']));
    if (sig === lastSig) return;
    lastSig = sig;

    if (!lastEntries.length) {
      stream.innerHTML = `<div style="font-size:12px;color:var(--text-muted);text-align:center;padding:24px 10px;">${tr('Zatím žádné zprávy. Napiš cokoliv dolů — GUI agent odpoví přímo sem.', 'No messages yet. Write below — the GUI agent will reply right here.')}</div>`;
      return;
    }

    let html = '';
    lastEntries.forEach(e => {
      const ctx = [e.view, e.mode].filter(Boolean).join(' · ');
      html += `
        <div class="nm-ac-msg user">
          <div class="nm-ac-bubble">${esc(e.text)}</div>
          <div class="nm-ac-meta">
            ${ctx ? `<span class="nm-mono">${esc(ctx)}</span> · ` : ''}
            ${statusBadge(e.status)}
          </div>
        </div>`;
      if (e.reply) {
        html += `
          <div class="nm-ac-msg agent">
            <div class="nm-ac-bubble">${esc(e.reply)}</div>
            <div class="nm-ac-meta"><span style="font-weight:600;color:var(--accent);">GUI Agent</span></div>
          </div>`;
      }
    });
    stream.innerHTML = html;
    stream.scrollTop = stream.scrollHeight;
  }

  async function poll() {
    try {
      const res = await fetch(API, { cache: 'no-store' });
      if (!res.ok) return;
      const entries = await res.json();
      if (Array.isArray(entries)) renderEntries(entries);
    } catch (e) {}
  }

  async function sendFromPanel() {
    const inp = document.getElementById('nmAcInput');
    const btn = document.getElementById('nmAcSendBtn');
    const text = (inp.value || '').trim();
    if (!text) return;
    const meta = typeof window.getFbMeta === 'function'
      ? window.getFbMeta()
      : { page: location.pathname.split('/').pop() || 'index.html', view: '', mode: 'Desktop', theme: 'Tmavý' };
    btn.disabled = true;
    try {
      const res = await fetch(API, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ page: meta.page, view: meta.view, mode: meta.mode, theme: meta.theme, text })
      });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      inp.value = '';
      await poll();
    } catch (err) {
      if (typeof window.showToast === 'function') window.showToast(tr('Chyba odeslání: ', 'Send error: ') + (err.message || 'offline'));
    } finally {
      btn.disabled = false;
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => { buildUI(); poll(); setInterval(poll, 3000); });
  } else {
    buildUI();
    poll();
    setInterval(poll, 3000);
  }
})();
