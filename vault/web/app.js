'use strict';
// Credential vault web UI. English is the source language; a Spanish catalog is loaded from /i18n.json when configured.
let CSRF = '', ENTRIES = [], SEL = '', VIEW = 'entries', FILTER = '', GROUP = '', CAT = {};
const app = document.getElementById('app');
const t = s => (CAT[s] !== undefined ? CAT[s] : s);

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') n.className = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (v === true) n.setAttribute(k, '');
    else if (v !== false && v != null) n.setAttribute(k, v);
  }
  for (const c of kids.flat()) n.append(c instanceof Node ? c : document.createTextNode(c == null ? '' : String(c)));
  return n;
}
async function api(method, path, body) {
  const r = await fetch(path, {method, credentials: 'same-origin',
    headers: {'Content-Type': 'application/json', 'X-CSRF': CSRF}, body: body ? JSON.stringify(body) : undefined});
  let d = {};
  try { d = await r.json(); } catch (e) {}
  if (!r.ok) { const e = new Error(d.error || 'error ' + r.status); e.status = r.status; throw e; }
  return d;
}
function render(...nodes) { app.replaceChildren(...nodes); }
function modal(title, body, buttons) {
  const bg = el('div', {class: 'modal-bg'}, el('div', {class: 'card modal'}, el('h2', {}, title), body, el('div', {class: 'row', style: 'margin-top:14px;justify-content:flex-end'}, buttons(() => bg.remove()))));
  document.body.append(bg);
  return bg;
}
function confirmBox(msg, okLabel, onOk, danger) {
  modal(t('Confirm'), el('p', {}, msg), close => [
    el('button', {onclick: close}, t('Cancel')),
    el('button', {class: danger ? 'danger' : 'primary', onclick: async () => { close(); await onOk(); }}, okLabel)]);
}
function fmt(ts) { return (ts || '').replace('T', ' ').slice(0, 19); }
const flash = (box, ok, text) => { box.className = ok ? 'okmsg' : 'err'; box.textContent = text; };

async function boot() {
  try { CAT = await (await fetch('/i18n.json')).json(); } catch (e) { CAT = {}; }
  document.title = t('Credential vault');
  let st;
  try { st = await api('GET', '/api/status'); } catch (e) { return render(el('div', {class: 'center card'}, t('Cannot reach the vault: ') + e.message)); }
  CSRF = st.csrf || '';
  if (!st.exists) return setupScreen();
  if (!st.unlocked || !st.authed) return unlockScreen(st.unlocked);
  await loadEntries(); mainScreen();
}
function setupScreen() {
  const pw = el('input', {type: 'password', autocomplete: 'new-password', id: 'pw1'}), pw2 = el('input', {type: 'password', autocomplete: 'new-password', id: 'pw2'});
  const msg = el('div', {class: 'err'});
  const go = async () => {
    if (pw.value !== pw2.value) return msg.textContent = t('The two passphrases do not match');
    try { const d = await api('POST', '/api/setup', {passphrase: pw.value}); CSRF = d.csrf; await loadEntries(); mainScreen(); } catch (e) { msg.textContent = e.message; }
  };
  render(el('div', {class: 'center card'}, el('h1', {}, t('Create the vault')),
    el('p', {class: 'muted'}, t('Choose a master passphrase of at least 12 characters. It is not stored anywhere: if you lose it, the data cannot be recovered.')),
    el('label', {for: 'pw1'}, t('Master passphrase')), pw, el('label', {for: 'pw2'}, t('Repeat the passphrase')), pw2,
    el('div', {class: 'row', style: 'margin-top:14px'}, el('button', {class: 'primary', onclick: go}, t('Create and enter'))), msg));
  pw2.addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
}
function unlockScreen(already) {
  const pw = el('input', {type: 'password', autocomplete: 'current-password', id: 'pw', autofocus: true}), msg = el('div', {class: 'err'});
  const go = async () => {
    try { const d = await api('POST', '/api/unlock', {passphrase: pw.value}); CSRF = d.csrf; await loadEntries(); mainScreen(); } catch (e) { msg.textContent = e.message; }
  };
  render(el('div', {class: 'center card'}, el('h1', {}, already ? t('Sign in') : t('Unlock the vault')),
    el('p', {class: 'muted'}, already ? t('The vault is unlocked for the agent. Type the passphrase to open this session.') : t('Until you unlock it, the agent and the services cannot read anything.')),
    el('label', {for: 'pw'}, t('Master passphrase')), pw, el('div', {class: 'row', style: 'margin-top:14px'}, el('button', {class: 'primary', onclick: go}, already ? t('Sign in') : t('Unlock'))), msg));
  pw.addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
}
async function loadEntries() { ENTRIES = await api('GET', '/api/entries'); }

function mainScreen() {
  const tabs = [['entries', t('Entries')], ['audit', t('Audit')], ['settings', t('Settings')]];
  const top = el('header', {class: 'top'}, el('h1', {}, t('Credential vault')),
    el('nav', {class: 'tabs'}, tabs.map(([k, label]) => el('button', {class: VIEW === k ? 'on' : '', onclick: () => { VIEW = k; mainScreen(); }}, label))),
    el('div', {class: 'row'}, el('button', {onclick: async () => { await api('POST', '/api/logout'); boot(); }}, t('Sign out')),
      el('button', {class: 'danger', onclick: () => confirmBox(t('The vault will be locked: the agent and the services cannot read anything until you unlock it.'), t('Lock'), async () => { await api('POST', '/api/lock'); boot(); })}, t('Lock'))));
  const body = el('div', {});
  render(el('div', {class: 'wrap'}, top, body));
  ({entries: entriesView, audit: auditView, settings: settingsView})[VIEW](body);
}

function entriesView(host) {
  const search = el('input', {type: 'search', placeholder: t('Search…'), value: FILTER, 'aria-label': t('Search')});
  const NOGRP = t('no group');
  const groups = [...new Set(ENTRIES.map(e => e.group || NOGRP))].sort();
  const list = el('div', {class: 'list'}), detail = el('div', {class: 'card'});
  const draw = () => {
    const q = FILTER.toLowerCase();
    const items = ENTRIES.filter(e => (!GROUP || (e.group || NOGRP) === GROUP) && (!q || [e.name, e.username, e.host, e.url, e.group, e.purpose, (e.tags || []).join(' ')].join(' ').toLowerCase().includes(q)));
    const nodes = []; let last = null;
    for (const e of items.sort((a, b) => (a.group || '~').localeCompare(b.group || '~') || a.name.localeCompare(b.name))) {
      const g = e.group || NOGRP;
      if (g !== last) { nodes.push(el('div', {class: 'grp'}, g)); last = g; }
      nodes.push(el('div', {class: 'item' + (e.name === SEL ? ' sel' : ''), onclick: () => { SEL = e.name; draw(); showDetail(); }},
        el('div', {}, el('strong', {}, e.name), ' ', e.has_secret ? '' : el('span', {class: 'tag warn'}, t('no secret'))),
        el('div', {class: 'muted small'}, [e.purpose, e.username, e.host || e.url].filter(Boolean).join(' · '))));
    }
    list.replaceChildren(...(nodes.length ? nodes : [el('p', {class: 'muted'}, t('No results.'))]));
  };
  search.addEventListener('input', () => { FILTER = search.value; draw(); });
  const gsel = el('select', {'aria-label': t('Group')}, el('option', {value: ''}, t('All groups')), groups.map(g => el('option', {value: g, selected: g === GROUP}, g)));
  gsel.addEventListener('change', () => { GROUP = gsel.value; draw(); });
  host.append(el('div', {class: 'grid'},
    el('div', {class: 'card'}, el('div', {class: 'row'}, el('div', {class: 'grow'}, search), el('button', {class: 'primary', onclick: () => editForm(detail, null)}, t('New'))), el('div', {style: 'margin:8px 0'}, gsel), list), detail));
  draw(); showDetail();

  async function showDetail() {
    if (!SEL || !ENTRIES.find(e => e.name === SEL)) return detail.replaceChildren(el('p', {class: 'muted'}, t('Pick an entry or create a new one.')));
    const e = await api('GET', '/api/entry?name=' + encodeURIComponent(SEL));
    const secretCell = el('span', {class: 'mono'}, e.has_secret ? '••••••••' : t('(empty)'));
    const row = el('div', {class: 'row'}, secretCell);
    const reveal = async () => (await api('GET', '/api/entry?name=' + encodeURIComponent(SEL) + '&reveal=1')).secret;
    if (e.has_secret) {
      let timer;
      row.append(el('button', {onclick: async () => { secretCell.textContent = await reveal(); clearTimeout(timer); timer = setTimeout(() => secretCell.textContent = '••••••••', 15000); }}, t('Show')),
        el('button', {onclick: async (ev) => { const v = await reveal(); try { await navigator.clipboard.writeText(v); ev.target.textContent = t('Copied'); setTimeout(() => ev.target.textContent = t('Copy'), 1500); } catch (x) { secretCell.textContent = v; } }}, t('Copy')));
    }
    const kv = (k, v) => v ? [el('dt', {}, k), el('dd', {}, v)] : [];
    detail.replaceChildren(el('div', {class: 'row', style: 'justify-content:space-between'}, el('h2', {class: 'mono'}, e.name),
      el('div', {class: 'row'}, el('button', {onclick: () => editForm(detail, e)}, t('Edit')), el('button', {onclick: () => historyView(e)}, t('History') + (e.history_count ? ' (' + e.history_count + ')' : '')),
        el('button', {class: 'danger', onclick: () => confirmBox(t('Delete «') + e.name + t('»? This cannot be undone.'), t('Delete'), async () => { await api('DELETE', '/api/entry?name=' + encodeURIComponent(e.name)); SEL = ''; await loadEntries(); mainScreen(); }, true)}, t('Delete')))),
      el('dl', {class: 'kv'}, kv(t('Group'), e.group), kv(t('Type'), e.kind), kv(t('User'), e.username), el('dt', {}, t('Secret')), el('dd', {}, row), kv('Host', e.host), kv('URL', e.url),
        kv(t('Purpose'), e.purpose), kv(t('Agent rules'), e.rules), kv(t('How to access'), e.access), kv(t('Related'), (e.related || []).join(', ')),
        kv(t('Allowed commands'), (e.allow_cmds || []).join(', ')), kv(t('Forbidden commands'), (e.deny_cmds || []).join(', ')),
        kv(t('Tags'), (e.tags || []).join(', ')), kv(t('Notes'), e.notes), kv(t('Updated'), fmt(e.updated))));
  }
}
function editForm(detail, e) {
  const isNew = !e; e = e || {kind: 'password', tags: []};
  const f = {name: el('input', {value: e.name || '', readonly: !isNew, placeholder: 'router/admin', id: 'f_name'}), group: el('input', {value: e.group || '', id: 'f_group'}),
    kind: el('select', {id: 'f_kind'}, ['password', 'ssh', 'api', 'note'].map(k => el('option', {value: k, selected: k === e.kind}, k))),
    username: el('input', {value: e.username || '', id: 'f_user'}), secret: el('input', {type: 'password', autocomplete: 'new-password', placeholder: isNew ? '' : t('(unchanged)'), id: 'f_secret'}),
    host: el('input', {value: e.host || '', id: 'f_host'}), url: el('input', {value: e.url || '', id: 'f_url'}), tags: el('input', {value: (e.tags || []).join(', '), id: 'f_tags'}),
    notes: el('textarea', {id: 'f_notes'}, e.notes || ''),
    purpose: el('input', {value: e.purpose || '', id: 'f_purpose', placeholder: t('e.g. admin of the home router')}), rules: el('textarea', {id: 'f_rules', style: 'min-height:70px'}, e.rules || ''),
    access: el('textarea', {id: 'f_access', style: 'min-height:70px'}, e.access || ''), related: el('input', {value: (e.related || []).join(', '), id: 'f_related'}),
    allow: el('input', {value: (e.allow_cmds || []).join(', '), id: 'f_allow'}), deny: el('input', {value: (e.deny_cmds || []).join(', '), id: 'f_deny'})};
  const msg = el('div', {class: 'err'});
  const save = async () => {
    const body = {name: f.name.value.trim(), group: f.group.value.trim(), kind: f.kind.value, username: f.username.value, host: f.host.value.trim(), url: f.url.value.trim(),
      tags: f.tags.value.split(',').map(x => x.trim()).filter(Boolean), notes: f.notes.value, purpose: f.purpose.value.trim(), rules: f.rules.value, access: f.access.value,
      related: f.related.value.split(',').map(x => x.trim()).filter(Boolean), allow_cmds: f.allow.value.split(',').map(x => x.trim()).filter(Boolean), deny_cmds: f.deny.value.split(',').map(x => x.trim()).filter(Boolean)};
    if (f.secret.value) body.secret = f.secret.value;
    try { const r = await api('POST', '/api/entry', body); SEL = r.name; await loadEntries(); mainScreen(); } catch (x) { msg.textContent = x.message; }
  };
  const L = (label, id, n) => [el('label', {for: id}, label), n];
  detail.replaceChildren(el('h2', {}, isNew ? t('New entry') : t('Edit ') + e.name), L(t('Name (lowercase letters, digits, . _ / -)'), 'f_name', f.name), L(t('Group'), 'f_group', f.group), L(t('Type'), 'f_kind', f.kind),
    L(t('User'), 'f_user', f.username),
    el('label', {for: 'f_secret'}, t('Secret')), el('div', {class: 'row'}, el('div', {class: 'grow'}, f.secret), el('button', {onclick: async () => { const d = await api('GET', '/api/genpass?len=24'); f.secret.type = 'text'; f.secret.value = d.value; }}, t('Generate'))),
    L(t('Host / IP'), 'f_host', f.host), L('URL', 'f_url', f.url), L(t('Purpose'), 'f_purpose', f.purpose),
    L(t('Agent rules (what it may and must never do with this)'), 'f_rules', f.rules), L(t('How to access (endpoints, login method; no secrets)'), 'f_access', f.access),
    L(t('Related entries (comma separated)'), 'f_related', f.related), L(t('Allowed commands (empty = any)'), 'f_allow', f.allow), L(t('Forbidden commands'), 'f_deny', f.deny),
    L(t('Tags (comma separated)'), 'f_tags', f.tags), L(t('Notes'), 'f_notes', f.notes),
    el('div', {class: 'row', style: 'margin-top:14px'}, el('button', {class: 'primary', onclick: save}, t('Save')), el('button', {onclick: () => mainScreen()}, t('Cancel'))), msg);
}
async function historyView(e) {
  const h = await api('GET', '/api/history?name=' + encodeURIComponent(e.name));
  modal(t('History of ') + e.name, h.length ? el('table', {}, el('tr', {}, el('th', {}, t('Date')), el('th', {}, t('Who')), el('th', {}, t('Fields')), el('th', {})),
    h.map(v => el('tr', {}, el('td', {}, fmt(v.ts)), el('td', {}, v.by), el('td', {}, v.fields.join(', ')),
      el('td', {}, el('button', {onclick: () => confirmBox(t('Restore this version (the current one goes to the history).'), t('Restore'), async () => { await api('POST', '/api/restore', {name: e.name, i: v.i}); await loadEntries(); mainScreen(); })}, t('Restore')))))) : el('p', {class: 'muted'}, t('No earlier versions.')),
    close => [el('button', {onclick: close}, t('Close'))]);
}
async function auditView(host) {
  const rows = await api('GET', '/api/audit?n=200');
  host.append(el('div', {class: 'card scroll'}, el('h2', {}, t('Audit log (no secret values)')), el('table', {}, el('tr', {}, [t('Date'), t('Who'), t('Action'), t('Entry'), t('Detail')].map(x => el('th', {}, x))),
    rows.map(r => el('tr', {}, el('td', {class: 'mono'}, fmt(r.ts)), el('td', {}, r.actor), el('td', {}, r.action), el('td', {class: 'mono'}, r.name), el('td', {}, r.extra))))));
}
async function settingsView(host) {
  const s = await api('GET', '/api/settings'), pol = await api('GET', '/api/policy'), ag = await api('GET', '/api/agent');
  const gr = el('textarea', {id: 's_rules', style: 'min-height:110px'}, s.global_rules || ''), m6 = el('div', {});
  const hours = el('input', {type: 'number', min: 0, max: 720, step: 1, value: s.autolock_hours || 0, id: 's_hours'}), m1 = el('div', {});
  const polTa = el('textarea', {id: 's_policy', style: 'min-height:200px'}, JSON.stringify(pol, null, 2)), m2 = el('div', {});
  const o = el('input', {type: 'password', autocomplete: 'current-password', id: 'p_old'}), n = el('input', {type: 'password', autocomplete: 'new-password', id: 'p_new'}), m3 = el('div', {});
  const file = el('input', {type: 'file', accept: 'application/json', id: 'imp'}), m4 = el('div', {});
  const agMode = el('select', {id: 'a_mode'}, el('option', {value: 'local', selected: ag.mode !== 'host'}, t('In this container (simple; container copies include it)')), el('option', {value: 'host', selected: ag.mode === 'host'}, t('On the Proxmox host (safer; needs setup on the host)')));
  const agPw = el('input', {type: 'password', autocomplete: 'current-password', id: 'a_pw'}), agUids = el('input', {id: 'a_uids', value: (ag.uids && ag.uids.length ? ag.uids : [1000]).join(', ')}), m5 = el('div', {});
  const agentCard = el('div', {class: 'card', style: 'grid-column:1/-1'}, el('h2', {}, t('Automatic unlock by the agent')),
    el('p', {class: 'small'}, t('Status: '), el('span', {class: 'tag ' + (ag.enabled ? 'warn' : 'ok')}, ag.enabled ? t('ENABLED') : t('disabled')), ag.enabled ? el('span', {class: 'muted'}, t(' · mode ') + (ag.mode === 'host' ? 'host' : t('container')) + t(' · key at ') + ag.key_path + (ag.key_present ? '' : t(' (key file MISSING)'))) : ''),
    el('p', {class: 'muted small'}, t('After the container or the service restarts, the vault unlocks itself and the agent can keep working while you are away. In exchange, a key is kept for the service (readable only by it), so whoever gets a copy of the disk, a snapshot or a backup of the container can open the vault without your passphrase. Disable it to require your passphrase after every restart.')),
    el('label', {for: 'a_mode'}, t('Where the key is kept')), agMode,
    ag.mode === 'host' ? el('p', {class: 'muted small'}, t('Host mode: the key only exists in this container\'s memory and on the Proxmox host, which hands it over at every start. Container copies do not include it. After enabling it, ask the agent to finish the setup on the host (it needs your authorisation).') + (ag.host_dir_ok ? '' : t(' Warning: this container does not have the key folder prepared yet.'))) : '',
    el('label', {for: 'a_uids'}, t('System users (uid) that may request the unlock with «vault unlock-agent»')), agUids,
    el('label', {for: 'a_pw'}, t('Your master passphrase (to confirm)')), agPw,
    el('div', {class: 'row', style: 'margin-top:10px'}, el('button', {class: ag.enabled ? '' : 'primary', onclick: async () => { try { await api('POST', '/api/agent', {enable: true, mode: agMode.value, passphrase: agPw.value, uids: agUids.value.split(',').map(x => parseInt(x.trim(), 10)).filter(x => !isNaN(x))}); mainScreen(); } catch (e) { flash(m5, false, e.message); } }}, ag.enabled ? t('Update') : t('Enable')),
      ag.enabled ? el('button', {class: 'danger', onclick: async () => { try { await api('POST', '/api/agent', {enable: false, passphrase: agPw.value}); mainScreen(); } catch (e) { flash(m5, false, e.message); } }}, t('Disable and delete the key')) : ''), m5);
  host.append(el('div', {class: 'grid', style: 'grid-template-columns:1fr 1fr'}, agentCard,
    el('div', {class: 'card', style: 'grid-column:1/-1'}, el('h2', {}, t('Rules for the agent (apply to everything)')),
      el('p', {class: 'muted small'}, t('Plain-language instructions the agent reads before acting: what it may do on its own, what needs your approval, what is forbidden. Example: «Never open ports to the internet without asking me; never reboot servers».')),
      gr, el('div', {class: 'row', style: 'margin-top:10px'}, el('button', {class: 'primary', onclick: async () => { try { await api('POST', '/api/settings', {autolock_hours: Number(hours.value), global_rules: gr.value}); flash(m6, true, t('Saved')); } catch (e) { flash(m6, false, e.message); } }}, t('Save'))), m6),
    el('div', {class: 'card'}, el('h2', {}, t('Automatic lock')), el('p', {class: 'muted small'}, t('Hours without use after which the vault locks itself (0 = never, only on restart or with «Lock»).')),
      el('label', {for: 's_hours'}, t('Hours')), hours, el('div', {class: 'row', style: 'margin-top:10px'}, el('button', {class: 'primary', onclick: async () => { try { await api('POST', '/api/settings', {autolock_hours: Number(hours.value), global_rules: gr.value}); flash(m1, true, t('Saved')); } catch (e) { flash(m1, false, e.message); } }}, t('Save'))), m1,
      el('h2', {style: 'margin-top:22px'}, t('Change the master passphrase')), el('label', {for: 'p_old'}, t('Current passphrase')), o, el('label', {for: 'p_new'}, t('New passphrase (12+)')), n,
      el('div', {class: 'row', style: 'margin-top:10px'}, el('button', {onclick: async () => { try { await api('POST', '/api/passphrase', {old: o.value, new: n.value}); flash(m3, true, t('Passphrase changed')); o.value = n.value = ''; } catch (e) { flash(m3, false, e.message); } }}, t('Change'))), m3,
      el('h2', {style: 'margin-top:22px'}, t('Backup')), el('p', {class: 'muted small'}, t('The exported file stays encrypted: it only opens with the master passphrase.')),
      el('div', {class: 'row'}, el('a', {class: 'btn', href: '/api/export'}, t('Download encrypted backup'))),
      el('label', {for: 'imp'}, t('Import entries (JSON: [{"name":…,"secret":…}])')), file,
      el('div', {class: 'row', style: 'margin-top:10px'}, el('button', {onclick: async () => { try { const items = JSON.parse(await file.files[0].text()); const r = await api('POST', '/api/import', {entries: items}); flash(m4, true, t('Imported ') + r.imported); await loadEntries(); } catch (e) { flash(m4, false, e.message); } }}, t('Import'))), m4),
    el('div', {class: 'card'}, el('h2', {}, t('Services with access (policy)')),
      el('p', {class: 'muted small'}, t('Each service is a system user of the container (uid). «read» are name patterns it may read (e.g. "router/*"); «write» is false, true or "confirm" (writes only with your confirmation). A uid that is not listed here cannot use the vault.')),
      polTa, el('div', {class: 'row', style: 'margin-top:10px'}, el('button', {class: 'primary', onclick: async () => { try { await api('POST', '/api/policy', JSON.parse(polTa.value)); flash(m2, true, t('Policy saved')); } catch (e) { flash(m2, false, e.message); } }}, t('Save policy'))), m2)));
}
boot();
