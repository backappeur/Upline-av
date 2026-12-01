// UPLINE SECURITY — interface de la console d'administration (sans dépendance externe).
(function () {
  'use strict';
  const t = (k, ...a) => i18n.t(k, ...a);
  const app = document.getElementById('app');
  const state = { session: null, route: '', timer: null };

  // ------------------------------------------------------------ utilitaires
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  // Toutes les dates du produit sont en UTC ; une date sans fuseau est donc lue comme UTC.
  const toDate = (d) => new Date(typeof d === 'string' && /T\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(d) ? d + 'Z' : d);
  const fmtDate = (d) => d ? toDate(d).toLocaleString(i18n.locale(), { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : t('common.never');
  const fmtDay = (d) => d ? toDate(d).toLocaleDateString(i18n.locale(), { day: '2-digit', month: '2-digit', year: 'numeric' }) : '—';
  const fmtTime = (d) => new Date(d).toLocaleTimeString(i18n.locale(), { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  function ago(d) {
    if (!d) return t('common.never');
    const s = Math.max(0, (Date.now() - toDate(d).getTime()) / 1000);
    if (s < 60) return t('ago.now');
    if (s < 3600) return t('ago.min', Math.floor(s / 60));
    if (s < 86400) return t('ago.hour', Math.floor(s / 3600));
    return t('ago.day', Math.floor(s / 86400));
  }
  const isAdmin = () => state.session && state.session.role === 'Administrator';
  const healthClass = { Ok: 'p-ok', Attention: 'p-warn', Threat: 'p-bad', Offline: 'p-off', Revoked: 'p-off' };
  const healthPill = (h) => `<span class="pill ${healthClass[h] || 'p-off'}">${esc(t('health.' + h))}</span>`;
  const levelPill = (l) => l ? `<span class="pill ${l === 'Active' ? 'p-ok' : l === 'Partial' ? 'p-warn' : 'p-off'}">${esc(t('level.' + l))}</span>` : '—';
  const cstatClass = { Pending: 'p-info', Sent: 'p-info', Succeeded: 'p-ok', Failed: 'p-bad', Expired: 'p-off', Cancelled: 'p-off' };
  const cstatPill = (s) => `<span class="pill ${cstatClass[s]}">${esc(t('cstat.' + s))}</span>`;
  const reasonTag = (r) => `<span class="tag ${r === 'activeThreat' || r === 'engineFault' ? 'bad' : r === 'offline' ? '' : 'warn'}">${esc(t('reason.' + r))}</span>`;
  const mstatusPill = (s) => `<span class="pill ${s === 'Healthy' ? 'p-ok' : s === 'Degraded' || s === 'Starting' ? 'p-warn' : s === 'Faulted' ? 'p-bad' : 'p-off'}">${esc(t('mstatus.' + s))}</span>`;
  const actionPill = (a) => `<span class="pill plain ${a === 'None' ? 'p-bad' : a === 'Quarantined' || a === 'Deleted' ? 'p-ok' : 'p-off'}">${esc(t('act.' + a))}</span>`;
  // La politique de sécurité du contenu interdit les attributs style : les styles calculés
  // (largeurs des barres, marges) passent par le CSSOM, autorisé.
  function applyStyles(root) { (root || document).querySelectorAll('[data-style]').forEach((el) => { el.style.cssText = el.dataset.style; el.removeAttribute('data-style'); }); }
  new MutationObserver(() => applyStyles(document)).observe(document.body, { childList: true, subtree: true });
  const empty = (msg, ic) => `<div class="empty">${icon(ic || 'info')}${esc(msg)}</div>`;

  function toast(msg, bad) {
    const el = document.createElement('div');
    el.className = 'toast' + (bad ? ' bad' : '');
    el.textContent = msg;
    document.getElementById('toast-root').appendChild(el);
    setTimeout(() => el.remove(), 4500);
  }
  function fail(e) { toast(e && e.status === 403 ? t('err.forbidden') : (e && e.message) || t('err.generic'), true); }

  function modal(title, body, actions) {
    const root = document.getElementById('modal-root');
    root.innerHTML = `<div class="modal-bg"><div class="modal" role="dialog" aria-modal="true" aria-label="${esc(title)}"><header><h2>${esc(title)}</h2><button class="btn small" data-close>${icon('x')}</button></header><div class="content">${body}</div><footer></footer></div></div>`;
    const foot = root.querySelector('footer');
    const close = () => { root.innerHTML = ''; };
    root.querySelector('[data-close]').onclick = close;
    (actions || [{ label: t('common.close') }]).forEach((a) => {
      const b = document.createElement('button');
      b.className = 'btn' + (a.primary ? ' primary' : '') + (a.danger ? ' danger' : '');
      b.textContent = a.label;
      b.onclick = async () => {
        if (!a.run) return close();
        b.disabled = true;
        try { if ((await a.run(root)) !== false) close(); } catch (e) { fail(e); } finally { b.disabled = false; }
      };
      foot.appendChild(b);
    });
    return root;
  }
  const confirmModal = (title, text, label, run, danger) => modal(title, `<p>${esc(text)}</p>`, [{ label: t('common.cancel') }, { label, primary: !danger, danger, run }]);

  // ------------------------------------------------------------ cadre
  const navItems = [
    ['section', 'nav.section.fleet'],
    ['overview', 'nav.overview', 'dashboard'], ['devices', 'nav.devices', 'devices'], ['threats', 'nav.threats', 'threat'], ['commands', 'nav.commands', 'command'],
    ['section', 'nav.section.config'],
    ['policies', 'nav.policies', 'policy'], ['groups', 'nav.groups', 'group'], ['enrollment', 'nav.enrollment', 'key', true],
    ['section', 'nav.section.admin', null, true],
    ['users', 'nav.users', 'users', true], ['audit', 'nav.audit', 'audit', true],
  ];

  function shell(active, title, sub, content, extra) {
    const s = state.session;
    const nav = navItems.filter((n) => !n[3] || isAdmin()).map((n) => n[0] === 'section'
      ? `<div class="nav-sep">${esc(t(n[1]))}</div>`
      : `<a href="#/${n[0]}" class="${active === n[0] ? 'active' : ''}">${icon(n[2])}<span>${esc(t(n[1]))}</span>${n[0] === 'threats' && state.activeThreats ? `<span class="count">${state.activeThreats}</span>` : ''}</a>`).join('');
    app.innerHTML = `
      <div class="shell">
        <aside class="side">
          <div class="brand"><img src="img/shield.svg" alt=""><div><b>UPLINE</b><span>SECURITY</span><em>${esc(t('app.title'))}</em></div></div>
          <nav class="nav">${nav}</nav>
          <div class="side-foot">
            <div class="who"><span class="avatar">${esc(s.userName.slice(0, 1).toUpperCase())}</span><div>${esc(s.userName)}<div class="faint" data-style="font-weight:500;font-size:12px">${esc(t('role.' + s.role))}</div></div></div>
            <div class="meta"><span>${esc(s.consoleName)} · v${esc(s.version)}</span><button class="linkbtn" id="logout">${icon('logout')}${esc(t('common.logout'))}</button></div>
          </div>
        </aside>
        <main class="main">
          <div class="top">
            <div><h1>${esc(title)}</h1>${sub ? `<p>${esc(sub)}</p>` : ''}</div>
            <div class="top-actions">${extra || ''}<span class="stamp">${esc(t('common.updatedAt', fmtTime(Date.now())))}</span>
              <div class="lang"><button data-lang="fr" class="${i18n.lang === 'fr' ? 'on' : ''}">FR</button><button data-lang="en" class="${i18n.lang === 'en' ? 'on' : ''}">EN</button></div>
              <button class="btn" id="refresh">${icon('refresh')}${esc(t('common.refresh'))}</button></div>
          </div>
          ${content}
        </main>
      </div>`;
    document.getElementById('logout').onclick = async () => { try { await api.post('/auth/logout'); } catch (_) { /* déjà déconnecté */ } state.session = null; location.hash = '#/login'; render(); };
    document.getElementById('refresh').onclick = () => render();
    app.querySelectorAll('[data-lang]').forEach((b) => { b.onclick = () => { i18n.set(b.dataset.lang); render(); }; });
  }

  // ------------------------------------------------------------ connexion
  function renderLogin(error) {
    app.innerHTML = `
      <div class="login">
        <section class="login-art">
          <div class="brand" data-style="padding:0"><img src="img/shield.svg" alt=""><div><b data-style="color:#fff">UPLINE</b><span>SECURITY</span></div></div>
          <div><h1>${esc(t('login.art.title'))}</h1><p>${esc(t('login.art.text'))}</p>
            <ul><li>${icon('lock')}${esc(t('login.art.1'))}</li><li>${icon('audit')}${esc(t('login.art.2'))}</li><li>${icon('shieldCheck')}${esc(t('login.art.3'))}</li></ul></div>
          <div class="faint" data-style="color:#7FA3BC">UPLINE DIGITAL · ${esc(t('app.title'))}</div>
        </section>
        <section class="login-form"><form class="login-box" id="login-form" autocomplete="on">
          <div class="row" data-style="justify-content:space-between;margin-bottom:24px"><span></span><div class="lang"><button type="button" data-lang="fr" class="${i18n.lang === 'fr' ? 'on' : ''}">FR</button><button type="button" data-lang="en" class="${i18n.lang === 'en' ? 'on' : ''}">EN</button></div></div>
          <h2>${esc(t('login.title'))}</h2><div class="sub">${esc(t('login.sub'))}</div>
          ${error ? `<div class="error">${esc(error)}</div>` : ''}
          <div class="field"><label for="u">${esc(t('login.user'))}</label><input class="input" id="u" name="username" autocomplete="username" required maxlength="64"></div>
          <div class="field"><label for="p">${esc(t('login.password'))}</label><input class="input" id="p" type="password" name="password" autocomplete="current-password" required maxlength="256"></div>
          <button class="btn primary" data-style="width:100%;justify-content:center;padding:11px">${esc(t('login.submit'))}</button>
        </form></section>
      </div>`;
    app.querySelectorAll('[data-lang]').forEach((b) => { b.onclick = () => { i18n.set(b.dataset.lang); renderLogin(error); }; });
    document.getElementById('login-form').onsubmit = async (ev) => {
      ev.preventDefault();
      try {
        state.session = await api.post('/auth/login', { userName: document.getElementById('u').value, password: document.getElementById('p').value });
        location.hash = '#/overview';
        render();
      } catch (e) { renderLogin(e.message); }
    };
    document.getElementById('u').focus();
  }

  function renderChangePassword(error) {
    app.innerHTML = `<div class="login"><section class="login-art"><div class="brand" data-style="padding:0"><img src="img/shield.svg" alt=""><div><b data-style="color:#fff">UPLINE</b><span>SECURITY</span></div></div><div><h1>${esc(t('pwd.title'))}</h1><p>${esc(t('pwd.rules'))}</p></div><div></div></section>
      <section class="login-form"><form class="login-box" id="pwd-form"><h2>${esc(t('pwd.title'))}</h2><div class="sub">${esc(t('pwd.sub'))}</div>
      ${error ? `<div class="error">${esc(error)}</div>` : ''}
      <div class="field"><label for="c">${esc(t('pwd.current'))}</label><input class="input" id="c" type="password" autocomplete="current-password" required></div>
      <div class="field"><label for="n">${esc(t('pwd.new'))}</label><input class="input" id="n" type="password" autocomplete="new-password" required minlength="12"><span class="hint">${esc(t('pwd.rules'))}</span></div>
      <div class="field"><label for="n2">${esc(t('pwd.confirm'))}</label><input class="input" id="n2" type="password" autocomplete="new-password" required></div>
      <button class="btn primary" data-style="width:100%;justify-content:center;padding:11px">${esc(t('pwd.change'))}</button></form></section></div>`;
    document.getElementById('pwd-form').onsubmit = async (ev) => {
      ev.preventDefault();
      const n = document.getElementById('n').value;
      if (n !== document.getElementById('n2').value) return renderChangePassword(t('pwd.mismatch'));
      try {
        await api.post('/auth/password', { currentPassword: document.getElementById('c').value, newPassword: n });
        state.session = await api.get('/auth/me');
        location.hash = '#/overview';
        render();
      } catch (e) { renderChangePassword(e.message); }
    };
  }

  // ------------------------------------------------------------ tableau de bord
  async function pageOverview() {
    const o = await api.get('/overview');
    state.activeThreats = o.activeThreats;
    const total = o.devices || 1;
    const seg = (n, color) => n ? `<span data-style="width:${(n / total) * 100}%;background:${color}"></span>` : '';
    const hero = o.devices === 0
      ? `<div class="hero"><div><div class="eyebrow">${esc(t('ov.hero.eyebrow'))}</div><h2>${esc(t('ov.hero.empty'))}</h2><p>${esc(t('ov.hero.emptyText'))}</p>${isAdmin() ? `<p data-style="margin-top:16px"><a class="btn primary" href="#/enrollment">${icon('key')}${esc(t('enr.new'))}</a></p>` : ''}</div><div></div></div>`
      : `<div class="hero"><div><div class="eyebrow">${esc(t('ov.hero.eyebrow'))}</div><h2>${esc(t('ov.hero.ok', o.ok, o.devices))}</h2><p>${esc(t('ov.hero.text'))}</p>
          <div class="bar">${seg(o.ok, '#14B8A6')}${seg(o.attention, '#F59E0B')}${seg(o.threat, '#DC2626')}${seg(o.offline, '#64748B')}</div>
          <div class="legend"><span><i data-style="background:#14B8A6"></i>${esc(t('health.Ok'))} : ${o.ok}</span><span><i data-style="background:#F59E0B"></i>${esc(t('health.Attention'))} : ${o.attention}</span><span><i data-style="background:#DC2626"></i>${esc(t('health.Threat'))} : ${o.threat}</span><span><i data-style="background:#64748B"></i>${esc(t('health.Offline'))} : ${o.offline}</span></div></div>
        <div class="hero-side"><div class="hero-stat"><b>${o.online}</b><span>${esc(t('ov.online'))}</span></div><div class="hero-stat"><b>${o.activeThreats}</b><span>${esc(t('ov.activeThreats'))}</span></div><div class="hero-stat"><b>${o.quarantinedFiles}</b><span>${esc(t('ov.quarantine'))}</span></div><div class="hero-stat"><b>${o.pendingCommands}</b><span>${esc(t('ov.pending'))}</span></div></div></div>`;
    const kpi = (tile, ic, label, value, note) => `<div class="kpi"><div class="tile ${tile}">${icon(ic)}</div><div class="label">${esc(label)}</div><div class="value">${value}</div><div class="note">${esc(note)}</div></div>`;
    const max = Math.max(1, ...o.threatsPerDay.map((d) => d.count));
    const bars = o.threatsPerDay.map((d) => `<div class="b" title="${esc(fmtDay(d.day))} : ${d.count}"><span class="${d.count ? '' : 'zero'}" data-style="height:${d.count ? Math.max(6, (d.count / max) * 100) : 3}%"></span><em>${new Date(d.day).getDate()}</em></div>`).join('');
    const dist = (items) => items.length ? `<div class="dist">${items.map((c) => `<div class="line"><span class="mono">${esc(c.label)}</span><b>${c.count}</b><div class="track"><span data-style="width:${(c.count / total) * 100}%"></span></div></div>`).join('')}</div>` : empty(t('common.none'));
    const reasons = o.reasonCounts.length ? `<div class="dist">${o.reasonCounts.map((c) => `<div class="line"><span>${esc(t('reason.' + c.label))}</span><b>${c.count}</b><div class="track"><span data-style="width:${(c.count / total) * 100}%;background:${c.label === 'activeThreat' || c.label === 'engineFault' ? '#DC2626' : '#F59E0B'}"></span></div></div>`).join('')}</div>` : empty(t('ov.attentionNone'), 'check');
    const atRisk = o.atRisk.length ? `<div class="list">${o.atRisk.map((d) => `<a class="item" href="#/devices/${d.id}" data-style="color:inherit;text-decoration:none"><span class="dot ${d.health === 'Threat' ? 't-red' : 't-grey'}">${icon(d.health === 'Threat' ? 'bug' : 'wifiOff')}</span><span class="body"><span class="title">${esc(d.machineName)}</span><span class="desc tags" data-style="margin-top:4px">${d.reasons.map(reasonTag).join('')}</span></span><span class="when side-r">${esc(ago(d.lastSeenAt))}</span></a>`).join('')}</div>` : empty(t('ov.attentionNone'), 'check');
    const threats = o.recentThreats.length ? `<div class="list">${o.recentThreats.map((x) => `<div class="item"><span class="dot t-red">${icon('bug')}</span><span class="body"><span class="title">${esc(x.threatName)}</span><span class="desc">${esc(x.machineName)} · ${esc(x.filePath)}</span></span><span class="side-r">${actionPill(x.actionTaken)}<div class="when" data-style="margin-top:4px">${esc(ago(x.detectedAt))}</div></span></div>`).join('')}</div>` : empty(t('ov.noThreats'), 'shieldCheck');
    const cmds = o.recentCommands.length ? `<div class="list">${o.recentCommands.map((c) => `<div class="item"><span class="dot t-blue">${icon('command')}</span><span class="body"><span class="title">${esc(t('cmd.' + c.command))}</span><span class="desc">${esc(c.machineName)} · ${esc(c.resultMessage || c.createdBy)}</span></span><span class="side-r">${cstatPill(c.status)}<div class="when" data-style="margin-top:4px">${esc(ago(c.createdAt))}</div></span></div>`).join('')}</div>` : empty(t('ov.noCommands'));
    shell('overview', t('ov.title'), t('ov.sub'), `${hero}
      <div class="kpis" data-style="margin-bottom:20px">
        ${kpi('t-blue', 'devices', t('ov.kpi.devices'), o.devices, t('ov.kpi.devicesNote', o.online, o.offline))}
        ${kpi('t-teal', 'shieldCheck', t('ov.kpi.realtime'), `${o.realtimeEnabled}<small> / ${o.online}</small>`, t('ov.kpi.realtimeNote'))}
        ${kpi('t-orange', 'db', t('ov.kpi.signatures'), `${o.signaturesUpToDate}<small> / ${o.devices}</small>`, t('ov.kpi.signaturesNote', 7))}
        ${kpi('t-red', 'bug', t('ov.kpi.threats'), o.threats7Days, t('ov.kpi.threatsNote', o.activeThreats))}
      </div>
      <div class="cols" data-style="margin-bottom:20px">
        <div class="card"><h2>${esc(t('ov.chart'))}</h2><div class="sub">${esc(t('ov.chartSub'))}</div><div class="bars">${bars}</div></div>
        <div class="card"><h2>${esc(t('ov.attention'))}</h2><div class="sub">${esc(t('ov.attentionSub'))}</div>${atRisk}</div>
      </div>
      <div class="cols even" data-style="margin-bottom:20px">
        <div class="card"><h2>${esc(t('ov.recentThreats'))}</h2><div class="sub"></div>${threats}</div>
        <div class="card"><h2>${esc(t('ov.recentCommands'))}</h2><div class="sub"></div>${cmds}</div>
      </div>
      <div class="cols even" data-style="grid-template-columns:1fr 1fr 1fr">
        <div class="card"><h2>${esc(t('ov.reasons'))}</h2><div class="sub">${esc(t('ov.reasonsSub'))}</div>${reasons}</div>
        <div class="card"><h2>${esc(t('ov.versions'))}</h2><div class="sub"></div>${dist(o.signatureVersions)}</div>
        <div class="card"><h2>${esc(t('ov.agents'))}</h2><div class="sub"></div>${dist(o.agentVersions)}</div>
      </div>`);
  }

  // ------------------------------------------------------------ postes
  function policyCell(d) {
    if (!d.policyName) return `<span class="faint">${esc(t('dev.policy.none'))}</span>`;
    const status = d.policyHasErrors ? `<span class="tag warn">${esc(t('dev.policy.failed'))}</span>`
      : d.appliedPolicyRevision === d.policyRevision ? `<span class="tag">${esc(t('dev.policy.applied', d.policyRevision))}</span>`
      : `<span class="tag warn">${esc(t('dev.policy.pending', d.policyRevision))}</span>`;
    return `<div class="cell-main">${esc(d.policyName)}</div>${status}`;
  }

  const commandMenu = [['scan.quick', 'det.cmd.quick', 'scan'], ['scan.full', 'det.cmd.full', 'search'], ['updates.check', 'det.cmd.check', 'refresh'], ['updates.install', 'det.cmd.install', 'download'], ['scan.cancel', 'det.cmd.cancel', 'x']];

  async function sendCommand(ids, command, extra) {
    const res = await api.post('/commands', Object.assign({ deviceIds: ids, command }, extra || {}));
    toast(t('cmd.sentTo', res.length));
    return res;
  }

  async function pageDevices(params) {
    const [devices, groups] = await Promise.all([api.get('/devices' + (params.toString() ? '?' + params : '')), api.get('/groups')]);
    const rows = devices.map((d) => `<tr class="click" data-id="${d.id}">
        ${isAdmin() ? `<td class="selcell"><input type="checkbox" class="sel" value="${d.id}" aria-label="${esc(d.machineName)}"></td>` : ''}
        <td><div class="cell-main nowrap">${esc(d.machineName)}</div><div class="cell-sub">${esc(d.osName || '—')}${d.osVersion ? ' · ' + esc(d.osVersion) : ''}</div></td>
        <td>${healthPill(d.health)}<div class="tags" data-style="margin-top:5px">${d.reasons.filter((r) => r !== 'offline').map(reasonTag).join('')}</div></td>
        <td>${levelPill(d.protectionLevel)}<div class="cell-sub" data-style="margin-top:4px">${esc(t(d.realtimeEnabled ? 'dev.realtime.on' : 'dev.realtime.off'))}</div></td>
        <td><span class="mono">${esc(d.signaturesVersion || '—')}</span><div class="cell-sub">${esc(fmtDay(d.signaturesPublishedAt))}</div></td>
        <td>${d.activeThreats ? `<b class="sev-High">${d.activeThreats}</b>` : '0'}<span class="faint"> / ${d.threatsTotal}</span></td>
        <td>${d.scanRunning ? `<span class="pill p-info">${esc(t('dev.scanRunning'))}</span>` : esc(d.lastScanAt ? ago(d.lastScanAt) : t('common.never'))}</td>
        <td>${policyCell(d)}<div class="cell-sub">${esc(d.groupName || '')}</div></td>
        <td class="nowrap">${esc(ago(d.lastSeenAt))}<div class="cell-sub">${esc(d.lastAddress || '')}</div></td></tr>`).join('');
    const healthOpts = ['Ok', 'Attention', 'Threat', 'Offline', 'Revoked'].map((h) => `<option value="${h}" ${params.get('health') === h ? 'selected' : ''}>${esc(t('health.' + h))}</option>`).join('');
    const groupOpts = groups.map((g) => `<option value="${g.id}" ${params.get('groupId') === g.id ? 'selected' : ''}>${esc(g.name)}</option>`).join('');
    shell('devices', t('dev.title'), t('dev.sub'), `
      <div class="toolbar">
        <div class="search">${icon('search')}<input class="input" id="q" placeholder="${esc(t('dev.search'))}" value="${esc(params.get('search') || '')}"></div>
        <select class="input" id="fh"><option value="">${esc(t('dev.allStates'))}</option>${healthOpts}</select>
        <select class="input" id="fg"><option value="">${esc(t('dev.allGroups'))}</option>${groupOpts}</select>
        ${isAdmin() ? `<span data-style="margin-left:auto" class="row"><span class="muted" id="selcount">${esc(t('dev.selected', 0))}</span>
          <select class="input" id="bulkcmd">${commandMenu.slice(0, 4).map((c) => `<option value="${c[0]}">${esc(t(c[1]))}</option>`).join('')}</select>
          <button class="btn primary" id="bulkrun" disabled>${icon('command')}${esc(t('cmd.run'))}</button></span>` : ''}
      </div>
      <div class="card" data-style="padding-bottom:22px"><div class="table-wrap"><table class="t"><thead><tr>
        ${isAdmin() ? '<th><input type="checkbox" id="selall" aria-label="all"></th>' : ''}
        <th>${esc(t('dev.col.device'))}</th><th>${esc(t('dev.col.state'))}</th><th>${esc(t('dev.col.protection'))}</th><th>${esc(t('dev.col.signatures'))}</th><th>${esc(t('dev.col.threats'))}</th><th>${esc(t('dev.col.lastScan'))}</th><th>${esc(t('dev.col.policy'))}</th><th>${esc(t('dev.col.lastSeen'))}</th>
      </tr></thead><tbody>${rows || `<tr><td colspan="9">${empty(t('dev.none'), 'devices')}</td></tr>`}</tbody></table></div></div>`);
    const apply = () => {
      const p = new URLSearchParams();
      const q = document.getElementById('q').value.trim(); if (q) p.set('search', q);
      const h = document.getElementById('fh').value; if (h) p.set('health', h);
      const g = document.getElementById('fg').value; if (g) p.set('groupId', g);
      location.hash = '#/devices' + (p.toString() ? '?' + p : '');
    };
    document.getElementById('q').onchange = apply; document.getElementById('fh').onchange = apply; document.getElementById('fg').onchange = apply;
    app.querySelectorAll('tr.click').forEach((tr) => { tr.onclick = () => { location.hash = '#/devices/' + tr.dataset.id; }; });
    app.querySelectorAll('.selcell').forEach((td) => { td.onclick = (e) => e.stopPropagation(); });
    if (isAdmin()) {
      const sels = () => [...app.querySelectorAll('.sel:checked')].map((c) => c.value);
      const upd = () => { const n = sels().length; document.getElementById('selcount').textContent = t('dev.selected', n); document.getElementById('bulkrun').disabled = n === 0; };
      app.querySelectorAll('.sel').forEach((c) => { c.onchange = upd; });
      document.getElementById('selall').onchange = (e) => { app.querySelectorAll('.sel').forEach((c) => { c.checked = e.target.checked; }); upd(); };
      document.getElementById('bulkrun').onclick = async () => { try { await sendCommand(sels(), document.getElementById('bulkcmd').value); render(); } catch (e) { fail(e); } };
    }
  }

  async function pageDevice(id, tab) {
    const [d, groups] = await Promise.all([api.get('/devices/' + id), api.get('/groups')]);
    const dev = d.device, r = d.report;
    tab = tab || 'overview';
    const facts = [
      ['det.facts.os', (dev.osName || '—') + (dev.osVersion ? ' · ' + dev.osVersion : '')],
      ['det.facts.agent', dev.agentVersion + (r ? ' · ' + r.releaseName + ' · ' + r.edition : '')],
      ['det.facts.group', dev.groupName || '—'],
      ['det.facts.signatures', (dev.signaturesVersion || '—') + (r && r.detectionContent ? ' · ' + r.detectionContent.signatureCount + ' sig.' : '')],
      ['det.facts.yara', r && r.detectionContent ? (r.detectionContent.yaraRulesVersion || '—') + ' · ' + r.detectionContent.yaraRuleCount : '—'],
      ['det.facts.lastScan', r && r.lastScan ? fmtDate(r.lastScan.completedAt || r.lastScan.createdAt) + ' · ' + t('scantype.' + r.lastScan.scanType) + ' · ' + t('det.files', r.lastScan.filesScanned) : t('common.never')],
      ['det.facts.address', dev.lastAddress || '—'],
      ['det.facts.enrolled', fmtDate(dev.enrolledAt)],
      ['det.facts.started', r ? fmtDate(r.agentStartedAt) : '—'],
    ].map((f) => `<div><dt>${esc(t(f[0]))}</dt><dd>${esc(f[1])}</dd></div>`).join('');

    let banner = '';
    if (dev.health === 'Revoked') banner = `<div class="banner warn">${icon('ban')}<div>${esc(t('det.revokedBanner'))}</div></div>`;
    else if (dev.health === 'Offline') banner = `<div class="banner warn">${icon('wifiOff')}<div>${esc(t('det.offline', ago(dev.lastSeenAt).replace(/^il y a |ago$/g, '').trim()))}</div></div>`;
    else if (dev.activeThreats) banner = `<div class="banner bad">${icon('bug')}<div><b>${esc(t('reason.activeThreat'))}</b> · ${dev.activeThreats}</div></div>`;

    const canCmd = isAdmin() && dev.health !== 'Revoked';
    const supported = r ? r.supportedCommands : [];
    const actions = canCmd ? commandMenu.filter((c) => supported.includes(c[0]) && (c[0] !== 'scan.cancel' || dev.scanRunning)).map((c) => `<button class="btn small" data-cmd="${c[0]}">${icon(c[2])}${esc(t(c[1]))}</button>`).join('') : '';

    let body = '';
    if (!r) body = `<div class="card">${empty(t('det.noReport'), 'clock')}</div>`;
    else if (tab === 'overview') {
      const comps = r.components.map((c) => `<div class="m"><span>${esc(t('comp.' + c.component))}</span>${c.isEnabled ? '<span class="pill p-ok">' + esc(t('mstatus.Healthy')) + '</span>' : mstatusPill(c.status)}</div>`).join('');
      const healthy = r.modules.filter((m) => m.status === 'Healthy').length;
      const mods = r.modules.map((m) => `<div class="m"><span class="mono">${esc(m.moduleId)}</span>${mstatusPill(m.status)}</div>`).join('');
      body = `<div class="cols"><div class="card"><h2>${esc(t('det.modules'))}</h2><div class="sub">${esc(t('det.modulesSub', healthy, r.modules.length))}</div><div class="modules">${mods}</div></div>
        <div class="stack"><div class="card"><h2>${esc(t('det.protection'))}</h2><div class="sub">${levelPill(r.protectionLevel)}</div><div class="modules" data-style="grid-template-columns:1fr">${comps}</div></div>
        <div class="card"><h2>${esc(t('ov.reasons'))}</h2><div class="sub"></div>${dev.reasons.length ? `<div class="tags">${dev.reasons.map(reasonTag).join('')}</div>` : empty(t('ov.attentionNone'), 'check')}</div></div></div>`;
    } else if (tab === 'threats') {
      body = `<div class="card" data-style="padding-bottom:22px">${threatTable(d.threats, false)}</div>`;
    } else if (tab === 'quarantine') {
      const items = r.quarantine.map((q) => `<tr><td><div class="cell-main">${esc(q.threatName)}</div><div class="cell-sub mono">${esc(q.sha256.slice(0, 16))}…</div></td><td class="mono" data-style="max-width:420px;overflow-wrap:anywhere">${esc(q.originalPath)}</td><td class="nowrap">${esc(fmtDate(q.createdAt))}</td><td class="nowrap">${(q.fileSize / 1024).toFixed(1)} KB</td>
        <td class="nowrap">${canCmd && supported.includes('quarantine.restore') ? `<button class="btn small" data-q="quarantine.restore" data-item="${q.id}" data-name="${esc(q.originalPath)}">${icon('restore')}${esc(t('det.q.restore'))}</button> ` : ''}${canCmd && supported.includes('quarantine.delete') ? `<button class="btn small danger" data-q="quarantine.delete" data-item="${q.id}" data-name="${esc(q.originalPath)}">${icon('trash')}${esc(t('det.q.delete'))}</button>` : ''}</td></tr>`).join('');
      body = `<div class="card" data-style="padding-bottom:22px"><div class="table-wrap"><table class="t"><thead><tr><th>${esc(t('thr.col.threat'))}</th><th>${esc(t('thr.col.file'))}</th><th>${esc(t('thr.col.date'))}</th><th>${esc(t('det.size'))}</th><th></th></tr></thead><tbody>${items || `<tr><td colspan="5">${empty(t('det.q.none'), 'lock')}</td></tr>`}</tbody></table></div></div>`;
    } else if (tab === 'commands') {
      body = `<div class="card" data-style="padding-bottom:22px">${commandTable(d.commands, false)}</div>`;
    } else if (tab === 'config') {
      const sched = r.schedules.map((s) => `<div class="line"><span>${esc(s.name)}</span><b>${s.isEnabled ? esc(t('pol.scanSummary', t('scantype.' + s.scanType), s.frequency === 'Weekly' ? t('day.' + ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'].indexOf(s.day)) : t('pol.daily'), s.time)) : esc(t('common.no'))}</b></div>`).join('');
      const up = r.updateSettings ? `<div class="line"><span>${esc(t('pol.automatic'))}</span><b>${esc(t(r.updateSettings.automatic ? 'common.yes' : 'common.no'))}</b></div><div class="line"><span>${esc(t('pol.interval'))}</span><b>${r.updateSettings.checkIntervalHours}</b></div><div class="line"><span>${esc(t('pol.source'))}</span><b class="mono">${esc(r.updateSettings.source || '—')}</b></div>` : '';
      const pol = r.policy ? r.policy.directives.map((x) => `<div class="line"><span class="mono">${esc(x.setting)}</span><span class="pill ${x.outcome === 'Applied' ? 'p-ok' : x.outcome === 'Failed' ? 'p-bad' : 'p-off'}" title="${esc(x.message || '')}">${esc(t('outcome.' + x.outcome))}</span></div>`).join('') : `<div class="muted">${esc(t('dev.policy.none'))}</div>`;
      body = `<div class="cols even"><div class="card policy-card"><h2>${esc(t('det.schedule'))}</h2>${sched || empty(t('common.none'))}<h2 data-style="margin-top:12px">${esc(t('det.updates'))}</h2>${up}</div>
        <div class="stack"><div class="card policy-card"><h2>${esc(t('det.policyResult'))}</h2><div class="sub" data-style="margin:0">${esc(dev.policyName ? dev.policyName + ' · ' + t('pol.revision', r.policy ? r.policy.revision : '—') : '')}</div>${pol}</div>
        <div class="card"><h2>${esc(t('det.supported'))}</h2><div class="sub"></div><div class="tags">${r.supportedCommands.map((c) => `<span class="tag">${esc(t('cmd.' + c))}</span>`).join('')}${r.supportedPolicySettings.map((c) => `<span class="tag">${esc(c)}</span>`).join('')}</div></div></div></div>`;
    }

    const tabs = ['overview', 'threats', 'quarantine', 'commands', 'config'].map((k) => `<button data-tab="${k}" class="${tab === k ? 'on' : ''}">${esc(t('det.tab.' + k))}${k === 'quarantine' && r ? ' (' + r.quarantineCount + ')' : k === 'threats' ? ' (' + d.threats.length + ')' : ''}</button>`).join('');
    const groupSel = isAdmin() ? `<select class="input" id="mvgrp" data-style="width:auto">${groups.map((g) => `<option value="${g.id}" ${g.id === dev.groupId ? 'selected' : ''}>${esc(g.name)}</option>`).join('')}</select>` : '';
    shell('devices', dev.machineName, null, `
      <a class="back" href="#/devices">${icon('arrowLeft')}${esc(t('det.back'))}</a>
      <div class="row" data-style="margin:-8px 0 18px;gap:10px">${healthPill(dev.health)}<span class="muted">${esc(t('dev.col.lastSeen'))} : ${esc(fmtDate(dev.lastSeenAt))}</span>${dev.scanRunning ? `<span class="pill p-info">${esc(t('dev.scanRunning'))}</span>` : ''}</div>
      ${banner}
      <div class="card" data-style="margin-bottom:20px"><div class="card-head"><h2 class="nowrap">${esc(t('det.info'))}</h2><div class="row">${actions}${groupSel}${isAdmin() && dev.health !== 'Revoked' ? `<button class="btn small danger" id="revoke">${icon('ban')}${esc(t('det.revoke'))}</button>` : ''}</div></div><dl class="facts" data-style="margin:0">${facts}</dl></div>
      <div class="tabs">${tabs}</div>${body}`);
    app.querySelectorAll('[data-tab]').forEach((b) => { b.onclick = () => { location.hash = '#/devices/' + id + '/' + b.dataset.tab; }; });
    app.querySelectorAll('[data-cmd]').forEach((b) => { b.onclick = async () => { try { await sendCommand([id], b.dataset.cmd); location.hash = '#/devices/' + id + '/commands'; render(); } catch (e) { fail(e); } }; });
    app.querySelectorAll('[data-q]').forEach((b) => {
      b.onclick = () => confirmModal(t(b.dataset.q === 'quarantine.delete' ? 'det.q.delete' : 'det.q.restore'), t(b.dataset.q === 'quarantine.delete' ? 'det.q.deleteConfirm' : 'det.q.restoreConfirm') + ' ' + b.dataset.name, t(b.dataset.q === 'quarantine.delete' ? 'det.q.delete' : 'det.q.restore'),
        async () => { await sendCommand([id], b.dataset.q, { quarantineItemId: b.dataset.item, target: b.dataset.name }); location.hash = '#/devices/' + id + '/commands'; render(); }, b.dataset.q === 'quarantine.delete');
    });
    const mv = document.getElementById('mvgrp');
    if (mv) mv.onchange = async () => { try { await api.put('/devices/' + id + '/group', { groupId: mv.value }); toast(t('common.saved')); render(); } catch (e) { fail(e); } };
    const rv = document.getElementById('revoke');
    if (rv) rv.onclick = () => confirmModal(t('det.revoke'), t('det.revokeConfirm'), t('det.revoke'), async () => { await api.post('/devices/' + id + '/revoke'); toast(t('det.revoked')); render(); }, true);
  }

  // ------------------------------------------------------------ menaces, commandes
  function threatTable(items, withDevice) {
    const rows = items.map((x) => `<tr><td class="nowrap">${esc(fmtDate(x.detectedAt))}</td><td><div class="cell-main">${esc(x.threatName)}</div><div class="cell-sub">${esc(t('dstat.' + x.status))} · ${Math.round(x.confidenceScore * 100)} %</div></td>
      ${withDevice ? `<td><a href="#/devices/${x.deviceId}">${esc(x.machineName)}</a></td>` : ''}<td class="mono" data-style="max-width:380px;overflow-wrap:anywhere">${esc(x.filePath)}</td><td class="sev-${x.severity}">${esc(t('sev.' + x.severity))}</td><td>${actionPill(x.actionTaken)}</td></tr>`).join('');
    return `<div class="table-wrap"><table class="t"><thead><tr><th>${esc(t('thr.col.date'))}</th><th>${esc(t('thr.col.threat'))}</th>${withDevice ? `<th>${esc(t('thr.col.device'))}</th>` : ''}<th>${esc(t('thr.col.file'))}</th><th>${esc(t('thr.col.severity'))}</th><th>${esc(t('thr.col.action'))}</th></tr></thead><tbody>${rows || `<tr><td colspan="6">${empty(t('thr.none'), 'shieldCheck')}</td></tr>`}</tbody></table></div>`;
  }

  function commandTable(items, withDevice) {
    const rows = items.map((c) => `<tr><td class="nowrap">${esc(fmtDate(c.createdAt))}</td>${withDevice ? `<td><a href="#/devices/${c.deviceId}">${esc(c.machineName)}</a></td>` : ''}
      <td><div class="cell-main">${esc(t('cmd.' + c.command))}</div>${c.target ? `<div class="cell-sub mono">${esc(c.target)}</div>` : ''}</td><td>${cstatPill(c.status)}</td><td>${esc(c.createdBy)}</td>
      <td data-style="max-width:420px">${esc(c.resultMessage || '')}${c.completedAt ? `<div class="cell-sub">${esc(fmtDate(c.completedAt))}</div>` : ''}</td>
      <td>${isAdmin() && c.status === 'Pending' ? `<button class="btn small" data-cancel="${c.id}">${esc(t('cmd.cancelIt'))}</button>` : ''}</td></tr>`).join('');
    return `<div class="table-wrap"><table class="t"><thead><tr><th>${esc(t('cmd.col.date'))}</th>${withDevice ? `<th>${esc(t('cmd.col.device'))}</th>` : ''}<th>${esc(t('cmd.col.command'))}</th><th>${esc(t('cmd.col.status'))}</th><th>${esc(t('cmd.col.by'))}</th><th>${esc(t('cmd.col.result'))}</th><th></th></tr></thead><tbody>${rows || `<tr><td colspan="7">${empty(t('cmd.none'), 'command')}</td></tr>`}</tbody></table></div>`;
  }

  function bindCancel() {
    app.querySelectorAll('[data-cancel]').forEach((b) => { b.onclick = async () => { try { await api.post('/commands/' + b.dataset.cancel + '/cancel'); render(); } catch (e) { fail(e); } }; });
  }

  async function pageThreats(params) {
    const days = params.get('days') || '30';
    const active = params.get('active') === '1';
    const items = await api.get(`/threats?days=${encodeURIComponent(days)}&activeOnly=${active}`);
    shell('threats', t('thr.title'), t('thr.sub'), `<div class="toolbar"><label class="muted">${esc(t('thr.period'))}</label><select class="input" id="days">${['7', '30', '90', '365'].map((d) => `<option value="${d}" ${d === days ? 'selected' : ''}>${esc(t('common.days', d))}</option>`).join('')}</select>
      <label class="check"><input type="checkbox" id="act" ${active ? 'checked' : ''}>${esc(t('thr.activeOnly'))}</label></div>
      <div class="card" data-style="padding-bottom:22px">${threatTable(items, true)}</div>`);
    const go = () => { location.hash = `#/threats?days=${document.getElementById('days').value}${document.getElementById('act').checked ? '&active=1' : ''}`; };
    document.getElementById('days').onchange = go; document.getElementById('act').onchange = go;
  }

  async function pageCommands() {
    const items = await api.get('/commands');
    shell('commands', t('cmd.title'), t('cmd.sub'), `<div class="card" data-style="padding-bottom:22px">${commandTable(items, true)}</div>`);
    bindCancel();
  }

  // ------------------------------------------------------------ politiques, groupes
  const days = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
  const dayLabel = (d) => t('day.' + ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'].indexOf(d));

  function policyForm(p) {
    const s = (p && p.scheduledScan) || { frequency: 'Weekly', day: 'Wednesday', time: '12:30', isEnabled: true, scanType: 'Quick' };
    const u = (p && p.updates) || { automatic: true, checkIntervalHours: 4, source: null };
    return `<div class="field"><label>${esc(t('pol.name'))}</label><input class="input" id="pn" maxlength="100" value="${esc(p ? p.name : '')}"></div>
      <div class="field"><label>${esc(t('pol.description'))}</label><input class="input" id="pd" maxlength="500" value="${esc(p ? p.description || '' : '')}"></div>
      <label class="check" data-style="margin:6px 0 12px"><input type="checkbox" id="ps" ${!p || p.scheduledScan ? 'checked' : ''}>${esc(t('pol.schedule'))}</label>
      <div class="grid2"><div class="field"><label>${esc(t('pol.frequency'))}</label><select class="input" id="pf"><option value="Daily" ${s.frequency === 'Daily' ? 'selected' : ''}>${esc(t('pol.daily'))}</option><option value="Weekly" ${s.frequency === 'Weekly' ? 'selected' : ''}>${esc(t('pol.weekly'))}</option></select></div>
        <div class="field"><label>${esc(t('pol.day'))}</label><select class="input" id="pday">${days.map((d) => `<option value="${d}" ${s.day === d ? 'selected' : ''}>${esc(dayLabel(d))}</option>`).join('')}</select></div>
        <div class="field"><label>${esc(t('pol.time'))}</label><input class="input" id="ptime" value="${esc(s.time)}" pattern="[0-2][0-9]:[0-5][0-9]"></div>
        <div class="field"><label>${esc(t('pol.scanType'))}</label><select class="input" id="ptype"><option value="Quick" ${s.scanType === 'Quick' ? 'selected' : ''}>${esc(t('scantype.Quick'))}</option><option value="Full" ${s.scanType === 'Full' ? 'selected' : ''}>${esc(t('scantype.Full'))}</option></select></div></div>
      <label class="check" data-style="margin-bottom:12px"><input type="checkbox" id="pen" ${s.isEnabled ? 'checked' : ''}>${esc(t('pol.enabled'))}</label>
      <label class="check" data-style="margin:12px 0"><input type="checkbox" id="pu" ${!p || p.updates ? 'checked' : ''}>${esc(t('pol.updates'))}</label>
      <div class="grid2"><div class="field"><label>${esc(t('pol.interval'))}</label><input class="input" id="pint" type="number" min="1" max="168" value="${u.checkIntervalHours}"></div>
        <div class="field" data-style="justify-content:flex-end"><label class="check"><input type="checkbox" id="pauto" ${u.automatic ? 'checked' : ''}>${esc(t('pol.automatic'))}</label></div></div>
      <div class="field"><label>${esc(t('pol.source'))}</label><input class="input" id="psrc" value="${esc(u.source || '')}"><span class="hint">${esc(t('pol.sourceHint'))}</span></div>`;
  }

  function readPolicyForm(root) {
    const v = (id) => root.querySelector('#' + id);
    const freq = v('pf').value;
    return {
      name: v('pn').value, description: v('pd').value || null,
      scheduledScan: v('ps').checked ? { frequency: freq, day: freq === 'Weekly' ? v('pday').value : null, time: v('ptime').value, isEnabled: v('pen').checked, scanType: v('ptype').value } : null,
      updates: v('pu').checked ? { automatic: v('pauto').checked, checkIntervalHours: parseInt(v('pint').value, 10), source: v('psrc').value.trim() || null } : null,
    };
  }

  async function pagePolicies() {
    const items = await api.get('/policies');
    const cards = items.map((p) => {
      const s = p.scheduledScan, u = p.updates;
      const pct = p.deviceCount ? Math.round((p.devicesCompliant / p.deviceCount) * 100) : 0;
      return `<div class="card policy-card"><div class="card-head"><div><h2>${esc(p.name)}</h2><div class="cell-sub">${esc(p.description || '')}</div></div><span class="pill p-info plain">${esc(t('pol.revision', p.revision))}</span></div>
        <div><div class="line"><span>${esc(t('det.schedule'))}</span><b>${s ? esc(s.isEnabled ? t('pol.scanSummary', t('scantype.' + s.scanType), s.frequency === 'Weekly' ? dayLabel(s.day) : t('pol.daily'), s.time) : t('common.no')) : `<span class="faint">${esc(t('pol.notImposed'))}</span>`}</b></div>
        <div class="line"><span>${esc(t('det.updates'))}</span><b>${u ? esc(t('pol.updatesSummary', t(u.automatic ? 'common.yes' : 'common.no'), u.checkIntervalHours)) : `<span class="faint">${esc(t('pol.notImposed'))}</span>`}</b></div>
        ${u && u.source ? `<div class="line"><span>${esc(t('pol.source'))}</span><b class="mono">${esc(u.source)}</b></div>` : ''}
        <div class="line"><span>${esc(t('pol.groups', p.groupCount))}</span><b>${esc(t('pol.compliance', p.devicesCompliant, p.deviceCount))}</b></div></div>
        <div class="progress"><span data-style="width:${pct}%"></span></div>
        <div class="row" data-style="justify-content:space-between"><span class="cell-sub">${esc(t('pol.updatedBy', p.updatedBy, fmtDate(p.updatedAt)))}</span>${isAdmin() ? `<span class="row"><button class="btn small" data-edit="${p.id}">${esc(t('common.edit'))}</button><button class="btn small danger" data-del="${p.id}">${esc(t('common.delete'))}</button></span>` : ''}</div></div>`;
    }).join('');
    shell('policies', t('pol.title'), t('pol.sub'), `${!isAdmin() ? `<div class="banner info">${icon('info')}<div>${esc(t('common.readonly'))}</div></div>` : ''}
      <div class="cols even">${cards || `<div class="card">${empty(t('pol.none'), 'policy')}</div>`}</div>`,
      isAdmin() ? `<button class="btn primary" id="newpol">${icon('plus')}${esc(t('pol.new'))}</button>` : '');
    const open = (p) => modal(p ? p.name : t('pol.new'), policyForm(p), [{ label: t('common.cancel') }, { label: t('common.save'), primary: true, run: async (root) => { const body = readPolicyForm(root); if (p) await api.put('/policies/' + p.id, body); else await api.post('/policies', body); toast(t('common.saved')); render(); } }]);
    const nb = document.getElementById('newpol'); if (nb) nb.onclick = () => open(null);
    app.querySelectorAll('[data-edit]').forEach((b) => { b.onclick = () => open(items.find((p) => p.id === b.dataset.edit)); });
    app.querySelectorAll('[data-del]').forEach((b) => { b.onclick = () => confirmModal(t('common.delete'), t('pol.deleteConfirm'), t('common.delete'), async () => { await api.del('/policies/' + b.dataset.del); render(); }, true); });
  }

  async function pageGroups() {
    const [groups, policies] = await Promise.all([api.get('/groups'), api.get('/policies')]);
    const rows = groups.map((g) => `<tr><td><div class="cell-main">${esc(g.name)} ${g.isDefault ? `<span class="tag">${esc(t('grp.default'))}</span>` : ''}</div><div class="cell-sub">${esc(g.description || '')}</div></td>
      <td>${g.policyName ? `<span class="pill p-info plain">${esc(g.policyName)}</span>` : `<span class="faint">${esc(t('grp.noPolicy'))}</span>`}</td><td><a href="#/devices?groupId=${g.id}">${g.deviceCount}</a></td>
      <td class="nowrap">${isAdmin() ? `<button class="btn small" data-edit="${g.id}">${esc(t('common.edit'))}</button> ${g.isDefault ? '' : `<button class="btn small danger" data-del="${g.id}">${esc(t('common.delete'))}</button>`}` : ''}</td></tr>`).join('');
    shell('groups', t('grp.title'), t('grp.sub'), `<div class="card" data-style="padding-bottom:22px"><div class="table-wrap"><table class="t"><thead><tr><th>${esc(t('pol.name'))}</th><th>${esc(t('grp.policy'))}</th><th>${esc(t('grp.devices'))}</th><th></th></tr></thead><tbody>${rows}</tbody></table></div></div>`,
      isAdmin() ? `<button class="btn primary" id="newgrp">${icon('plus')}${esc(t('grp.new'))}</button>` : '');
    const form = (g) => `<div class="field"><label>${esc(t('pol.name'))}</label><input class="input" id="gn" maxlength="100" value="${esc(g ? g.name : '')}"></div>
      <div class="field"><label>${esc(t('pol.description'))}</label><input class="input" id="gd" maxlength="500" value="${esc(g ? g.description || '' : '')}"></div>
      <div class="field"><label>${esc(t('grp.policy'))}</label><select class="input" id="gp"><option value="">${esc(t('grp.noPolicy'))}</option>${policies.map((p) => `<option value="${p.id}" ${g && g.policyId === p.id ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</select></div>`;
    const open = (g) => modal(g ? g.name : t('grp.new'), form(g), [{ label: t('common.cancel') }, { label: t('common.save'), primary: true, run: async (root) => {
      const body = { name: root.querySelector('#gn').value, description: root.querySelector('#gd').value || null, policyId: root.querySelector('#gp').value || null };
      if (g) await api.put('/groups/' + g.id, body); else await api.post('/groups', body); toast(t('common.saved')); render(); } }]);
    const nb = document.getElementById('newgrp'); if (nb) nb.onclick = () => open(null);
    app.querySelectorAll('[data-edit]').forEach((b) => { b.onclick = () => open(groups.find((g) => g.id === b.dataset.edit)); });
    app.querySelectorAll('[data-del]').forEach((b) => { b.onclick = () => confirmModal(t('common.delete'), t('grp.deleteConfirm'), t('common.delete'), async () => { await api.del('/groups/' + b.dataset.del); render(); }, true); });
  }

  // ------------------------------------------------------------ inscription
  function agentSnippet(url, token) {
    return `"Upline": {\n  "Agent": {\n    "Management": {\n      "ServerUrl": "${url}",\n      "EnrollmentToken": "${token}",\n      "ServerCertificateSha256": ""\n    }\n  }\n}`;
  }

  async function pageEnrollment() {
    const [tokens, groups] = await Promise.all([api.get('/enrollment-tokens'), api.get('/groups')]);
    const rows = tokens.map((x) => `<tr><td><div class="cell-main">${esc(x.name)}</div><div class="cell-sub mono">${esc(x.prefix)}…</div></td><td>${esc(x.groupName || t('grp.default'))}</td><td>${x.uses} / ${x.maxUses}</td><td class="nowrap">${esc(fmtDate(x.expiresAt))}</td>
      <td>${x.isRevoked ? `<span class="pill p-off">${esc(t('enr.revoked'))}</span>` : x.isUsable ? `<span class="pill p-ok">${esc(t('enr.valid'))}</span>` : `<span class="pill p-off">${esc(t('enr.expired'))}</span>`}</td>
      <td class="cell-sub">${esc(x.createdBy)} · ${esc(fmtDay(x.createdAt))}</td><td>${x.isUsable ? `<button class="btn small danger" data-rev="${x.id}">${esc(t('common.revoke'))}</button>` : ''}</td></tr>`).join('');
    shell('enrollment', t('enr.title'), t('enr.sub'), `<div class="card" data-style="padding-bottom:22px"><div class="table-wrap"><table class="t"><thead><tr><th>${esc(t('enr.col.name'))}</th><th>${esc(t('enr.col.group'))}</th><th>${esc(t('enr.col.uses'))}</th><th>${esc(t('enr.col.expires'))}</th><th>${esc(t('enr.col.state'))}</th><th></th><th></th></tr></thead><tbody>${rows || `<tr><td colspan="7">${empty(t('enr.none'), 'key')}</td></tr>`}</tbody></table></div></div>
      <div class="card" data-style="margin-top:20px"><h2>${esc(t('enr.howto'))}</h2><div class="sub"></div><pre class="code">${esc(agentSnippet(location.origin, 'UPL-…'))}</pre></div>`,
      `<button class="btn primary" id="newtok">${icon('plus')}${esc(t('enr.new'))}</button>`);
    document.getElementById('newtok').onclick = () => modal(t('enr.new'), `<div class="field"><label>${esc(t('enr.col.name'))}</label><input class="input" id="tn" maxlength="100" placeholder="Siège — déploiement"></div>
      <div class="field"><label>${esc(t('enr.col.group'))}</label><select class="input" id="tg">${groups.map((g) => `<option value="${g.id}" ${g.isDefault ? 'selected' : ''}>${esc(g.name)}</option>`).join('')}</select></div>
      <div class="grid2"><div class="field"><label>${esc(t('enr.validDays'))}</label><input class="input" id="td" type="number" min="1" max="90" value="7"></div><div class="field"><label>${esc(t('enr.maxUses'))}</label><input class="input" id="tm" type="number" min="1" max="10000" value="25"></div></div>`,
      [{ label: t('common.cancel') }, { label: t('common.create'), primary: true, run: async (root) => {
        const res = await api.post('/enrollment-tokens', { name: root.querySelector('#tn').value, groupId: root.querySelector('#tg').value, validDays: parseInt(root.querySelector('#td').value, 10), maxUses: parseInt(root.querySelector('#tm').value, 10) });
        setTimeout(() => {
          render();
          const m = modal(t('enr.created'), `<div class="banner warn">${icon('info')}<div>${esc(t('enr.createdText'))}</div></div><div class="secret"><span id="tokval">${esc(res.token)}</span><button class="btn small" id="cp">${icon('copy')}${esc(t('common.copy'))}</button></div><p class="muted" data-style="margin:16px 0 8px">${esc(t('enr.howto'))}</p><pre class="code">${esc(agentSnippet(res.consoleUrl, res.token))}</pre>`);
          m.querySelector('#cp').onclick = async () => { try { await navigator.clipboard.writeText(res.token); toast(t('common.copied')); } catch (_) { /* presse-papiers refusé */ } };
        }, 0);
      } }]);
    app.querySelectorAll('[data-rev]').forEach((b) => { b.onclick = async () => { try { await api.post('/enrollment-tokens/' + b.dataset.rev + '/revoke'); render(); } catch (e) { fail(e); } }; });
  }

  // ------------------------------------------------------------ comptes, audit
  async function pageUsers() {
    const users = await api.get('/users');
    const rows = users.map((u) => `<tr><td><div class="row" data-style="gap:10px"><span class="avatar">${esc(u.userName.slice(0, 1).toUpperCase())}</span><span class="cell-main">${esc(u.userName)}</span></div></td><td>${esc(t('role.' + u.role))}</td><td>${esc(fmtDate(u.lastLoginAt))}</td>
      <td>${u.isDisabled ? `<span class="pill p-off">${esc(t('usr.disabled'))}</span>` : u.isLocked ? `<span class="pill p-bad">${esc(t('usr.locked'))}</span>` : `<span class="pill p-ok">${esc(t('usr.active'))}</span>`} ${u.mustChangePassword ? `<span class="tag warn">${esc(t('usr.mustChange'))}</span>` : ''}</td>
      <td>${u.userName.toLowerCase() === state.session.userName.toLowerCase() ? '' : `<button class="btn small" data-tog="${u.id}" data-dis="${u.isDisabled}">${esc(t(u.isDisabled ? 'usr.enable' : 'usr.disable'))}</button>`}</td></tr>`).join('');
    shell('users', t('usr.title'), t('usr.sub'), `<div class="card" data-style="padding-bottom:22px"><div class="table-wrap"><table class="t"><thead><tr><th>${esc(t('usr.col.user'))}</th><th>${esc(t('usr.col.role'))}</th><th>${esc(t('usr.col.last'))}</th><th>${esc(t('usr.col.state'))}</th><th></th></tr></thead><tbody>${rows}</tbody></table></div></div>`,
      `<button class="btn primary" id="newusr">${icon('plus')}${esc(t('usr.new'))}</button>`);
    document.getElementById('newusr').onclick = () => modal(t('usr.new'), `<div class="field"><label>${esc(t('login.user'))}</label><input class="input" id="un" maxlength="64"></div>
      <div class="field"><label>${esc(t('usr.tempPassword'))}</label><input class="input" id="up" type="password" autocomplete="new-password"><span class="hint">${esc(t('pwd.rules'))}</span></div>
      <div class="field"><label>${esc(t('usr.col.role'))}</label><select class="input" id="ur"><option value="Viewer">${esc(t('role.Viewer'))}</option><option value="Administrator">${esc(t('role.Administrator'))}</option></select></div>`,
      [{ label: t('common.cancel') }, { label: t('common.create'), primary: true, run: async (root) => { await api.post('/users', { userName: root.querySelector('#un').value, password: root.querySelector('#up').value, role: root.querySelector('#ur').value }); render(); } }]);
    app.querySelectorAll('[data-tog]').forEach((b) => { b.onclick = async () => { try { await api.post('/users/' + b.dataset.tog + (b.dataset.dis === 'true' ? '/enable' : '/disable')); render(); } catch (e) { fail(e); } }; });
  }

  async function pageAudit() {
    const res = await api.get('/audit?pageSize=200');
    const rows = res.items.map((a) => `<tr><td class="nowrap">${esc(fmtDate(a.at))}</td><td>${esc(a.actor)}</td><td><span class="mono">${esc(a.action)}</span> ${a.success ? '' : `<span class="pill p-bad">${esc(t('aud.failed'))}</span>`}</td><td>${esc(a.target || '')}</td><td class="cell-sub" data-style="max-width:380px">${esc(a.details || '')}</td><td class="mono">${esc(a.remoteAddress || '')}</td></tr>`).join('');
    shell('audit', t('aud.title'), t('aud.sub'), `<div class="card" data-style="padding-bottom:22px"><div class="table-wrap"><table class="t"><thead><tr><th>${esc(t('aud.col.date'))}</th><th>${esc(t('aud.col.actor'))}</th><th>${esc(t('aud.col.action'))}</th><th>${esc(t('aud.col.target'))}</th><th>${esc(t('aud.col.details'))}</th><th>${esc(t('aud.col.address'))}</th></tr></thead><tbody>${rows}</tbody></table></div></div>`);
  }

  // ------------------------------------------------------------ routage
  async function render() {
    clearTimeout(state.timer);
    const hash = location.hash.replace(/^#\/?/, '') || 'overview';
    const [path, query] = hash.split('?');
    const params = new URLSearchParams(query || '');
    const parts = path.split('/');
    if (!state.session) {
      try { state.session = await api.get('/auth/me'); } catch (_) { state.session = null; }
    }
    if (!state.session) return renderLogin();
    if (state.session.mustChangePassword) return renderChangePassword();
    if (parts[0] === 'login') { location.hash = '#/overview'; return; }
    try {
      switch (parts[0]) {
        case 'devices': await (parts[1] ? pageDevice(parts[1], parts[2]) : pageDevices(params)); break;
        case 'threats': await pageThreats(params); break;
        case 'commands': await pageCommands(); break;
        case 'policies': await pagePolicies(); break;
        case 'groups': await pageGroups(); break;
        case 'enrollment': await pageEnrollment(); break;
        case 'users': await pageUsers(); break;
        case 'audit': await pageAudit(); break;
        default: await pageOverview();
      }
      bindCancel();
    } catch (e) {
      if (e.status === 401) { state.session = null; return renderLogin(); }
      fail(e);
    }
    // Actualisation automatique (sans perdre une saisie en cours).
    state.timer = setTimeout(() => { if (!document.querySelector('.modal-bg') && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'SELECT') render(); }, 30000);
  }

  window.addEventListener('hashchange', render);
  window.addEventListener('upline:unauthorized', () => { if (state.session) { state.session = null; render(); } });
  render();
})();
