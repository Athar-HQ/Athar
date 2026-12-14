// The query browser. data/index.json lists the services and their rules;
// data/<target>.json has the queries for one target and is loaded when that
// target is picked. What is shown is kept in the URL's hash, so every view
// can be linked: #t=<target>&s=<service>&r=<rule>&q=<search>&c=<category>.
//
// Rules come from contributors: their text only ever goes into text nodes.
'use strict';

const REPO = 'https://github.com/Athar-HQ/Athar';
const STORE = 'athar-target';
const MEANING = {
  exact: 'Finds the same services as the rule, in the data the platform has.',
  approximate: 'Same intent with a looser operator, such as whole words instead of a substring.',
  superset: 'Some conditions can’t be expressed and were dropped, so it can return more than the rule matches.',
  unsupported: 'Nothing meaningful is left, so there is no query.',
};
// The same for scanners, which have templates rather than queries.
const SCANNER_MEANING = {
  exact: 'Matches the same responses as the rule.',
  approximate: 'Same intent with a looser or slightly different check.',
  superset: 'Some conditions can’t be expressed and were dropped, so it can match more than the rule.',
  unsupported: 'Nothing meaningful is left, so there is no template.',
};

// Links that open a query on the engine's website (checked 2026-12-14). The
// parameters after Hunt.io's query are the ones its portal sets itself.
const base64 = q => btoa(String.fromCharCode(...new TextEncoder().encode(q)));
const SEARCH = {
  fofa: q => 'https://en.fofa.info/result?qbase64=' + encodeURIComponent(base64(q)),
  shodan: q => 'https://www.shodan.io/search?query=' + encodeURIComponent(q),
  censys: q => 'https://platform.censys.io/search?q=' + encodeURIComponent(q),
  zoomeye: q => 'https://www.zoomeye.ai/searchResult?q=' + encodeURIComponent(base64(q)),
  modat: q => 'https://magnify.modat.io/search?query=' + encodeURIComponent(q),
  urlscan: q => 'https://urlscan.io/search/#' + encodeURIComponent(q),
  huntio: q => 'https://portal.hunt.io/sql?' + new URLSearchParams({
    sql: q, run: true, page: 0, size: 25, sizeWasCapped: false, hl: true, ec: true, tf: 30, hasExplicitTimeframe: false, tab: 'results',
  }),
};

const $ = id => document.getElementById(id);
const state = { t: '', s: '', r: '', q: '', c: '' };
let index, shown = {};
const loaded = {}; // target -> promise of its data

function el(tag, props, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  e.append(...children.flat().filter(c => c != null && c !== false));
  return e;
}

const plural = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;
const target = () => index.targets.find(t => t.id === state.t);
const service = () => index.services.find(s => s.id === state.s);
const fidelity = (rule, t) => rule.fidelity[index.targets.findIndex(x => x.id === t)];
const usable = (s, t) => s.rules.filter(r => fidelity(r, t) !== 'unsupported').length;
const ruleURL = r => `${REPO}/blob/main/${r.path}`;

async function getJSON(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: ${res.status}`);
  return res.json();
}

function conversions(t) {
  loaded[t] ||= getJSON(`data/${t}.json`).catch(err => { delete loaded[t]; throw err; });
  return loaded[t];
}

/* URL */

function hash(change) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries({ ...state, ...change })) if (v) p.set(k, v);
  return '#' + p;
}

function readHash() {
  const p = new URLSearchParams(location.hash.slice(1));
  for (const k in state) state[k] = p.get(k) || '';
  if (!target()) {
    state.t = '';
    try { state.t = localStorage.getItem(STORE) || ''; } catch { /* storage is off */ }
    if (!target()) state.t = 'censys';
  }
  if (!service()) state.s = state.r = '';
  if (!categories().includes(state.c)) state.c = '';
}

// go changes the view. Typing replaces the history entry, picking adds one.
function go(change, replace) {
  Object.assign(state, change);
  // Safari throws when the URL changes too often, for example on fast typing.
  try { history[replace ? 'replaceState' : 'pushState'](null, '', hash()); } catch { /* the next change sets it */ }
  render();
}

/* List */

const categories = () => [...new Set(index.services.flatMap(s => s.categories))].sort();

function matches(s) {
  if (state.c && !s.categories.includes(state.c)) return false;
  s.text ||= [s.name, s.id, ...s.products || [], ...s.rules.flatMap(r => [r.title, r.name, r.author, ...r.tags || []])].join('\n').toLowerCase();
  return state.q.toLowerCase().split(/\s+/).every(w => s.text.includes(w));
}

function row(s) {
  const n = usable(s, state.t), all = s.rules.length;
  return el('tr', { 'aria-current': s.id === state.s && 'true', class: n ? '' : 'none' },
    el('td', {},
      el('button', { type: 'button', onclick: () => { go({ s: s.id, r: '' }); $('detail').focus({ preventScroll: true }); } }, s.name),
      s.products && el('span', { class: 'also' }, s.products.join(', '))),
    el('td', { class: 'cat' }, s.categories.join(', ')),
    el('td', { class: 'have' }, n ? `${n} of ${all}` : 'none',
      el('span', { class: 'ticks', 'aria-hidden': 'true' }, s.rules.map(r => el('i', { class: fidelity(r, state.t), title: fidelity(r, state.t) })))));
}

function renderList() {
  const found = index.services.filter(matches);
  $('count').textContent = `${plural(found.length, 'service')}, ${plural(found.reduce((n, s) => n + s.rules.length, 0), 'rule')}`;
  $('col').textContent = `On ${target().name}`;
  $('rows').replaceChildren(...found.length ? found.map(row) : [el('tr', {}, el('td', { colspan: 3, class: 'message' }, 'No service matches this search.'))]);
}

/* Detail */

function copyButton(label, text, cls) {
  const b = el('button', { type: 'button', class: cls || 'btn' }, label);
  b.addEventListener('click', async () => {
    let done = 'Copied';
    try { await navigator.clipboard.writeText(text()); } catch { done = 'Copy failed'; }
    b.textContent = done;
    setTimeout(() => { b.textContent = label; }, 1600);
  });
  return b;
}

function download(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  const a = el('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const reference = u => /^https?:\/\//i.test(u) ? el('a', { href: u, rel: 'noopener noreferrer' }, u) : u;

function card(r, conv) {
  const t = target(), kind = conv.fidelity;
  const text = conv.query || conv.template;
  const others = index.targets.filter(x => x.id !== t.id && fidelity(r, x.id) !== 'unsupported');
  const notes = conv.notes || [];
  const list = el('ul', {}, notes.map(n => el('li', {}, n)));
  return el('article', { id: 'rule-' + r.name, class: `card ${kind === 'exact' ? '' : kind === 'unsupported' ? kind : 'loose'} ${r.name === state.r ? 'target' : ''}` },
    el('h3', {}, r.title),
    el('p', { class: 'fidelity' }, el('b', { class: kind }, kind), (t.scanner ? SCANNER_MEANING : MEANING)[kind]),
    text ? [
      el('pre', { class: conv.template ? 'template' : '', tabindex: 0, 'aria-label': `${t.name}: ${r.title}` }, text),
      el('div', { class: 'actions' },
        copyButton(conv.template ? 'Copy' : 'Copy query', () => text),
        conv.file && el('button', { type: 'button', class: 'btn', onclick: () => download(conv.file, text) }, `Download ${conv.file}`),
        conv.query && SEARCH[t.id] && el('a', {
          class: 'btn quiet', href: SEARCH[t.id](conv.query), target: '_blank', rel: 'noopener noreferrer',
          title: `Runs this query on ${t.name} in a new tab. Some searches need an account there.`,
        }, `Open in ${t.name} ↗`),
        copyButton('Copy link', () => new URL(hash({ r: r.name, q: '', c: '' }), location.href).href, 'btn quiet')),
    ] : [
      list,
      others.length > 0 && el('div', { class: 'actions' }, el('span', { class: 'label' }, 'Works on'), others.map(x => el('button', { type: 'button', class: 'btn quiet', onclick: () => go({ t: x.id, r: r.name }) }, x.name))),
    ],
    el('p', { class: 'credit' }, `Author: ${r.author} · ${r.modified || r.date} · `, el('a', { href: ruleURL(r) }, r.path.split('/').pop())),
    text && notes.length > 0 && el('details', {}, el('summary', {}, plural(notes.length, 'conversion note')), list),
    el('details', {}, el('summary', {}, 'About this rule'),
      el('p', {}, r.description),
      el('dl', {},
        el('dt', {}, 'Confidence'), el('dd', {}, r.confidence),
        el('dt', {}, 'Status'), el('dd', {}, r.status),
        r.falsepositives && [el('dt', {}, 'False positives'), r.falsepositives.map(f => el('dd', {}, f))],
        r.references && [el('dt', {}, 'References'), r.references.map(u => el('dd', {}, reference(u)))])));
}

function welcome() {
  const meaning = target().scanner ? SCANNER_MEANING : MEANING;
  return [
    el('div', { class: 'head' }, el('div', {},
      el('p', { class: 'label' }, target().name),
      el('h2', {}, 'Pick a service'),
      el('p', {}, `${target().rules} of ${index.rules} rules work on ${target().name}. Each one states how close it is to the rule:`))),
    el('div', { class: 'legend' }, Object.keys(meaning).map(k => el('div', { class: k }, el('b', {}, k), el('p', {}, meaning[k])))),
  ];
}

function nseHint() {
  return el('div', { class: 'hint' }, 'Save ', el('a', { href: 'athar.nse', download: 'athar.nse' }, 'athar.nse'),
    ' and put the rules’ files into a folder ', el('code', {}, 'athar-rules'), ' next to it. Then run ',
    el('code', {}, 'nmap -sT -Pn -p 80,443 --script ./athar.nse <host>'), '. Only scan hosts you are allowed to test.');
}

async function renderDetail() {
  const box = $('detail'), s = service(), t = target();
  document.body.classList.toggle('open', !!s);
  document.title = (s ? `${s.name} on ${t.name} – ` : '') + 'Athar – service fingerprints as search queries';
  if (!s) return box.replaceChildren(...welcome());

  let conv;
  try {
    conv = await conversions(t.id);
  } catch {
    if (s !== service() || t !== target()) return;
    return box.replaceChildren(el('p', { class: 'message', role: 'alert' }, `The ${t.name} data didn’t load. `,
      el('button', { type: 'button', class: 'btn', onclick: renderDetail }, 'Try again')));
  }
  if (s !== service() || t !== target()) return; // something else was picked meanwhile

  // Rules without a query for this target go last.
  const rules = [...s.rules].sort((a, b) => (fidelity(a, t.id) === 'unsupported') - (fidelity(b, t.id) === 'unsupported'));
  const withQuery = rules.filter(r => conv[r.name].query);
  box.replaceChildren(
    el('button', { type: 'button', class: 'btn quiet back', onclick: () => go({ s: '', r: '' }) }, '← All services'),
    el('div', { class: 'head' },
      el('div', {},
        el('p', { class: 'label' }, `${t.name}  //  ${s.categories.join(', ')}`),
        el('h2', {}, s.name),
        el('p', {}, `${usable(s, t.id)} of ${plural(s.rules.length, 'rule')} ${t.scanner ? (s.rules.length === 1 ? 'converts' : 'convert') : (s.rules.length === 1 ? 'has a query' : 'have a query')}`)),
      withQuery.length > 1 && copyButton(`Copy all ${withQuery.length} queries`, () =>
        withQuery.map(r => `# ${r.title}\n# ${r.author}, ${ruleURL(r)} (DRL 1.1)\n${conv[r.name].query}\n`).join('\n'))),
    t.id === 'nse' && usable(s, t.id) > 0 ? nseHint() : '',
    ...rules.map(r => card(r, conv[r.name])));

  const view = `${s.id} ${state.r}`;
  if (shown.view !== view) {
    box.scrollTop = 0;
    const linked = state.r && document.getElementById('rule-' + state.r);
    if (matchMedia('(max-width: 900px)').matches) (linked || box).scrollIntoView({ block: 'start' });
    else if (linked) box.scrollTop = linked.getBoundingClientRect().top - box.getBoundingClientRect().top;
  }
  shown.view = view;
}

/* Page */

function render() {
  for (const b of document.querySelectorAll('.chip')) b.setAttribute('aria-pressed', b.dataset.target === state.t);
  if ($('search').value !== state.q) $('search').value = state.q;
  $('category').value = state.c;
  // On a narrow screen the list comes back where it was left.
  const back = document.body.classList.contains('open') && !state.s;
  if (!document.body.classList.contains('open') && state.s) shown.scroll = scrollY;
  renderList();
  renderDetail();
  if (back) {
    shown.view = '';
    if (matchMedia('(max-width: 900px)').matches) scrollTo(0, shown.scroll || 0);
  }
}

async function start() {
  try {
    index = await getJSON('data/index.json');
  } catch {
    $('detail').replaceChildren(el('p', { class: 'message', role: 'alert' }, 'The rules didn’t load. Reload the page to try again.'));
    return;
  }
  for (const t of index.targets) {
    $(t.scanner ? 'scanners' : 'engines').append(el('button', {
      type: 'button', class: 'chip', 'data-target': t.id, title: `${t.rules} of ${index.rules} rules`,
      onclick: () => {
        try { localStorage.setItem(STORE, t.id); } catch { /* storage is off */ }
        go({ t: t.id });
      },
    }, t.name));
  }
  $('category').append(el('option', { value: '' }, 'All categories'), ...categories().map(c => el('option', { value: c }, c)));
  $('category').addEventListener('change', e => go({ c: e.target.value }));
  $('search').addEventListener('input', e => go({ q: e.target.value.trimStart() }, true));
  document.addEventListener('keydown', e => {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName)) return;
    e.preventDefault();
    $('search').focus();
  });
  if (index.commit) {
    $('build').append('Built from ', el('a', { href: `${REPO}/commit/${index.commit}` }, index.commit.slice(0, 7)));
  }
  // The detail pane sticks below the platform bar, whose height depends on
  // how its buttons wrap.
  new ResizeObserver(([e]) => document.documentElement.style.setProperty('--bar', `${Math.ceil(e.target.offsetHeight) + 20}px`)).observe($('platforms'));
  addEventListener('popstate', () => { readHash(); render(); });
  readHash();
  render();
}

start();
