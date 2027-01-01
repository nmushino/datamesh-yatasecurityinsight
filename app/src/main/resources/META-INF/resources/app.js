'use strict';
// 値はすべて文字として入れる。HTML として組み立てない
function h(tag, attrs, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...children.flat(Infinity).filter(c => c != null && c !== false));
  return e;
}

const view = document.getElementById('view');
const message = document.getElementById('message');
const SEVERITY = { HIGH: '高', MEDIUM: '中', LOW: '低' };
const OUTCOME = { PASS: '合格', FAIL: '不合格', UNDETERMINED: '判定できない',
  REFERENCE_OK: '参考 (問題なし)', REFERENCE_PROBLEM: '参考 (問題あり)',
  REFERENCE_UNDETERMINED: '参考 (判定できない)' };
const DIFF = { added: '新規', continuing: '継続', unconfirmed: '未確認', resolved: '解消' };
const STATUS = { QUEUED: '待っています', RUNNING: '実行中', DONE: '完了', FAILED: '失敗', STOPPED: '中止',
  PENDING: '承認待ち', ACTIVE: '有効', REJECTED: '却下', APPROVED: '承認', OPEN: '未対応', RESOLVED: '解消' };
const WEEK = ['', '月', '火', '水', '木', '金', '土', '日'];
let me, timer;

async function api(path, method = 'GET', body) {
  let response;
  try {
    response = await fetch('/api' + path, { method,
      headers: { 'X-Yata': '1', 'Content-Type': 'application/json', 'X-Requested-With': 'JavaScript' },
      body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e) {
    throw new Error('サーバーに接続できません。再起動中の可能性があります。少し待ってから、もう一度操作してください。');
  }
  if (response.status === 499 || response.status === 401) { location.reload(); throw new Error('ログインし直します'); }
  const text = await response.text();
  const data = text ? JSON.parse(text) : null;
  if (!response.ok) throw new Error(data && data.message || '失敗しました (' + response.status + ')');
  return data;
}

function say(text) { message.textContent = text || ''; message.hidden = !text; translate(message); }
// 操作は、失敗の理由を画面に出し、成功したら描き直す
function act(fn, done) {
  return async event => {
    if (event) event.preventDefault();
    say('');
    try { await fn(event); if (done !== false) await render(); } catch (e) { say(e.message); }
  };
}
const button = (label, fn, cls) => h('button', { type: 'button', class: cls, onclick: act(fn) }, label);
// 線画のアイコン (CSP のため、文字列を innerHTML に入れない)
function icon(d) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', d);
  svg.append(path);
  return svg;
}
const PATHS = {
  target: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm0 5a4 4 0 1 0 0 8 4 4 0 0 0 0-8z',
  pin: 'M12 21s-7-6.2-7-11.5a7 7 0 0 1 14 0C19 14.8 12 21 12 21zm0-14a2.500 2.500 0 1 0 0 5 2.500 2.500 0 0 0 0-5z',
  flask: 'M9 3h6M10 3v6l-5.5 9.500A1.700 1.700 0 0 0 6 21h12a1.700 1.700 0 0 0 1.500-2.500L14 9V3M7.500 15h9',
  check: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM8 12.500l2.800 2.800L16.500 9.500',
  pen: 'M4 20h4L19 9l-4-4L4 16v4zM13.500 6.500l4 4' };
// 入り切りの切り替え。今の状態を形で示し、押すと反対にする
const toggleSwitch = (label, on, change) => h('button', { type: 'button', class: 'switch', role: 'switch', 'aria-checked': String(!!on),
  onclick: act(() => change(!on), false) }, h('span', { class: 'knob', 'aria-hidden': 'true' }), h('span', {}, label));

// 判定の理由を、直すもの、確かめるもの、補足の順に並べる。色のほかに札の文字でも分ける
function reasonList(reasons, tone) {
  const kind = x => /参考扱い|件数に入れていません|まとめて数えています|理由: /.test(x) ? 'note'
    : /できていません|できません|できなかった|していません/.test(x) || tone === 'unknown' ? 'check' : tone === 'bad' ? 'fix' : 'note';
  const names = { fix: '要対応', check: '要確認', note: '補足' };
  return h('ul', { class: 'reasons' }, Object.keys(names).flatMap(k => reasons.filter(x => kind(x) === k)
    .map(x => h('li', { class: 'r-' + k }, h('span', { class: 'tag' }, names[k]), h('span', {}, x)))));
}

// 設定の表示。管理者は JSON のまま直せる。確かめるのはサーバー (画面で編集する場合と同じ)
function configJson(t, me, before, after) {
  const root = h('div', { class: 'config-json' });
  const show = (...children) => { root.replaceChildren(...children.filter(Boolean)); translate(root); };
  const text = JSON.stringify(t.config, null, 2);
  const view = () => show(h('pre', {}, text),
    h('div', { class: 'actions' }, [before, me.admin && h('button', { type: 'button', onclick: edit }, 'JSON を直接編集'), after]
      .filter(Boolean)));
  const edit = () => {
    const box = h('textarea', { rows: Math.min(30, text.split('\n').length + 2), spellcheck: 'false', 'aria-label': translated('設定') }, text);
    show(box, h('p', { class: 'muted' }, '項目を消すと、その診断の設定を外します。秘密の値は書かず、環境変数の名前を書きます。'),
      h('div', { class: 'actions' }, h('button', { type: 'button', class: 'primary', onclick: act(async () => {
        let next;
        try { next = JSON.parse(box.value); } catch (e) { throw new Error('JSON の形が正しくありません: ' + e.message); }
        if (!next || typeof next !== 'object' || Array.isArray(next)) throw new Error('JSON の形が正しくありません: {…} で書きます');
        const removed = Object.fromEntries(Object.keys(t.config).filter(k => !(k in next)).map(k => [k, null]));
        const saved = await api(`/admin/targets/${encodeURIComponent(t.name)}/config`, 'PUT', { ...removed, ...next });
        await render();
        if (saved && saved.pending) say(translated('変更を申請しました。承認するまで使いません'));
      }, false) }, '保存'), h('button', { type: 'button', onclick: view }, 'やめる')));
  };
  view();
  return root;
}

// 対象の画面の見出し。名前とサイトは、押すとその場で変えられる
async function targetHead(t, me) {
  const sites = me.admin ? [...new Set((await api('/targets')).map(x => x.site))].sort() : [];
  const editor = h('div', { class: 'hero-edit', hidden: true });
  const open = (label, value, extra, save) => {
    const input = h('input', { name: 'v', value, maxlength: '100', 'aria-label': translated(label), ...extra });
    editor.replaceChildren(h('form', { onsubmit: act(() => save(input.value.trim())) },
      h('label', {}, translated(label), input),
      h('button', { type: 'submit', class: 'primary' }, translated('保存')),
      h('button', { type: 'button', onclick: () => { editor.hidden = true; } }, translated('やめる'))),
      extra.list && h('datalist', { id: extra.list }, sites.map(s => h('option', { value: s }))));
    editor.hidden = false;
    input.focus();
    input.select();
  };
  const fact = (ico, label, value, tone, edit) => h(edit ? 'button' : 'div',
    { class: 'fact ' + tone, type: edit ? 'button' : null, onclick: edit, title: edit ? translated('クリックして変更') : null },
    h('span', { class: 'fact-icon' }, icon(PATHS[ico])),
    h('span', { class: 'fact-text' }, h('small', {}, translated(label)), h('b', {}, value)),
    edit && h('span', { class: 'fact-pen' }, icon(PATHS.pen)));
  const pen = (label, onclick) => h('button', { type: 'button', class: 'pen', 'aria-label': translated(label),
    title: translated(label), onclick }, icon(PATHS.pen));
  return h('section', { class: 'hero' },
    h('div', { class: 'hero-top' },
      h('span', { class: 'hero-mark' }, icon(PATHS.target)),
      h('div', { class: 'hero-name' }, h('small', {}, translated('診断対象')),
        h('h1', {}, t.label || t.name, me.admin && pen('表示名を変える', () => open('表示名 (空にすると外します)', t.label || '', {},
          label => api(`/admin/targets/${t.name}/label`, 'PUT', { label })))),
        h('p', { class: 'hero-id' }, translated('名前'), ': ', h('code', {}, t.name),
          me.admin && pen('名前を変える', () => open('新しい名前 (英小文字、数字、-)', t.name, {}, async name => {
            await api(`/admin/targets/${t.name}/name`, 'PUT', { name });
            location.hash = '#target/' + name;
          })))),
      t.config && t.status === 'ACTIVE' && button('今すぐ診断する', async () => {
        await api(`/targets/${t.name}/jobs`, 'POST');
        location.hash = '#progress';
      }, 'primary')),
    h('div', { class: 'facts-row' },
      fact('pin', 'サイト', t.site, '', me.admin && (() => open('サイト', t.site, { list: 'site-list' },
        site => api(`/admin/targets/${t.name}/site`, 'PUT', { site })))),
      fact('flask', '環境', translated(t.environment), t.environment === '本番' ? 'warn' : 'info'),
      fact('check', '状態', translated(STATUS[t.status]), { ACTIVE: 'ok', PENDING: 'warn', REJECTED: 'bad' }[t.status] || '')),
    editor);
}
const duration = s => s < 60 ? `${Math.round(s)}秒` : `${Math.floor(s / 60)}分${Math.round(s % 60)}秒`;
const time = t => t ? new Date(t).toLocaleString('ja-JP') : '-';
const badge = s => h('span', { class: 's ' + s }, SEVERITY[s] || s);
const link = (href, text) => h('a', { href }, text);

// HAR を読んで、画面と除外の欄に足す。ファイルは送らず、ブラウザの中で読む
// fields は baseUrl、screens、excludes の入力欄。なければ、ファイル欄を置いたフォームから取る
function harInput(fields) {
  const note = h('div', { class: 'muted' });
  const input = h('input', { type: 'file', accept: '.har,.json', onchange: act(async e => {
    const form = fields || e.target.form;
    const found = Logic.fromHar(JSON.parse(await e.target.files[0].text()), form.baseUrl.value);
    e.target.value = '';
    const add = (field, list) => { field.value = [...new Set([...field.value.split('\n').filter(Boolean), ...list])].join('\n'); };
    if (!form.baseUrl.value) form.baseUrl.value = found.origin;
    add(form.screens, found.screens);
    add(form.excludes, found.excludes.map(p => `^${p.replace(/[.*+?^$()|[\]\\{}]/g, '\\$&')}$ 操作の記録から除外`));
    note.textContent = `画面 ${found.screens.length}、除外 ${found.excludes.length}、API ${found.apis.length}: ${found.apis.join(', ')}`;
  }, false) });
  input.hidden = true;
  return h('div', { class: 'har' }, h('button', { type: 'button', onclick: () => input.click() }, '操作記録 (HAR) から取り込む'), input, note);
}

// 診断の前に、届くか、ログインできるか、所有確認の値があるかを確かめる
function toolsCard(t, me) {
  const out = h('div');
  const check = me.admin && t.status === 'ACTIVE' && ['web', 'mcp', 'postgres', 'iceberg'].some(k => t.config[k]);
  const load = t.environment === '検証' && t.config && t.config.web && (me.admin || me.operator);
  const minutes = load && h('input', { type: 'number', min: '1', max: '10', value: '3', 'aria-label': translated('時間 (分、1〜10)') });
  return card('確認と証跡', h('div', { class: 'actions tools' },
    check && h('button', { type: 'button', onclick: act(async () => {
      const items = await api(`/targets/${encodeURIComponent(t.name)}/check`, 'POST');
      out.replaceChildren(table(['項目', '状態', '内容'], items.map(i => [i.item,
        h('span', { class: 's ' + (i.ok ? 'OK' : 'HIGH') }, i.ok ? '問題なし' : '問題あり'), i.message])));
      translate(out);
    }, false) }, '接続を確かめる'),
    load && h('span', { class: 'load' }, h('label', {}, '時間 (分)', minutes),
      h('button', { type: 'button', onclick: act(() => api(`/targets/${t.name}/under-load`, 'POST', { minutes: Number(minutes.value) })) },
        '負荷中の確認を始める')),
    h('a', { class: 'button', href: `/api/targets/${t.name}/evidence` }, '証跡をダウンロード')),
  load && h('p', { class: 'muted' }, '負荷中の確認: 先に Gangi などで負荷を流してから始めます。「API の試験」に保存した API を、決めた時間くり返し参照し、拒否が続くかを確かめます。負荷はここでは作りません。'),
  h('p', { class: 'muted' }, '証跡: 権限の表のバージョンと承認者、最新の診断で試した組、判定、除外、修正の連絡をまとめた JSON です。値は含みません。'),
  out);
}

// 到達の一覧: 行が資源、列が役割。期待と違う行を上に出す
function reachCard(cells) {
  if (!cells.length) return null;
  const roles = [...new Set(cells.map(c => c.role))];
  const mark = { over: ['HIGH', '許可外で届く'], short: ['MEDIUM', '届かない'], open: ['NONE', '未定'],
    skipped: ['NONE', ''], same: ['OK', '期待どおり'] };
  const order = ['over', 'short', 'skipped', 'open', 'same'];
  const rows = [...new Set(cells.map(c => c.resource))].map(name => {
    const list = roles.map(role => cells.find(c => c.resource === name && c.role === role));
    return { name, list, pii: list.some(c => c && c.pii),
      rank: Math.min(...list.filter(Boolean).map(c => order.indexOf(Logic.reach(c).state))) };
  }).sort((a, b) => a.rank - b.rank || a.name.localeCompare(b.name));
  const cell = c => {
    if (!c) return '-';
    const x = Logic.reach(c), [tone, note] = mark[x.state];
    return h('span', {}, h('span', { class: 's ' + tone }, x.label), note && [' ', h('span', { class: 'muted' }, note)]);
  };
  return card('到達の一覧', h('p', { class: 'muted' }, '各ますは、実際にできたことです。期待と違う行を上に出します。'),
    table(['資源', ...roles], rows.map(r => [h('span', {}, r.name, r.pii && h('span', { class: 'muted' }, ' 個人情報')),
      ...r.list.map(cell)])));
}
// CVE 番号は、NVD の説明へのリンクにする。ほかの形の番号は文字のまま
const cveRef = id => /^CVE-\d{4}-\d{4,}$/.test(id || '')
  ? h('a', { href: 'https://nvd.nist.gov/vuln/detail/' + id, target: '_blank', rel: 'noopener noreferrer', title: 'NVD' }, id)
  : id || '-';
const toneOf = o => ['FAIL', 'REFERENCE_PROBLEM'].includes(o) ? 'bad' : ['PASS', 'REFERENCE_OK'].includes(o) ? 'good' : 'unknown';
// 判定の表示。色とアイコンで良し悪しを示し、手元モードの結果は「参考」の札を添える
const verdictBadge = o => {
  const tone = toneOf(o), reference = o.startsWith('REFERENCE_');
  const mark = { bad: 'M12 4 2.5 20h19L12 4ZM12 10v4M12 17v.5', good: 'M5 12.5 10 17l9-10', unknown: 'M9 9a3 3 0 1 1 4 2.8c-.7.3-1 .8-1 1.7M12 17v.5' }[tone];
  return h('span', { class: 'badge ' + tone }, icon(mark),
    h('span', {}, reference ? { bad: '問題あり', good: '問題なし', unknown: '判定できない' }[tone] : OUTCOME[o]),
    reference && h('small', {}, '参考'));
};
const counts = c => c ? h('span', { class: 'tally' }, h(c.HIGH ? 'strong' : 'span', { class: c.HIGH ? 'high' : null }, `高 ${c.HIGH}`), ' / ',
  h(c.MEDIUM ? 'strong' : 'span', { class: c.MEDIUM ? 'medium' : null }, `中 ${c.MEDIUM}`), ' / ', h('span', {}, `低 ${c.LOW}`)) : '-';

function table(heads, rows, empty = 'ありません') {
  if (!rows.length) return h('p', { class: 'muted' }, empty);
  return h('div', { class: 'scroll' }, h('table', {},
    h('thead', {}, h('tr', {}, heads.map(x => h('th', { scope: 'col' }, x)))),
    h('tbody', {}, rows.map(r => h('tr', {}, r.map(c => h('td', {}, c)))))));
}
const SCREEN = 'M3 4h18v13H3zM3 8h18M9 21h6M12 17v4';
// 画面遷移の図。左から右へ、たどった順に並べる
function screenMap(byPath, roots, children, stateOf = path => byPath.get(path).examined ? 'seen' : 'missed') {
  const W = 190, H = 40, GX = 80, GY = 14;
  const at = new Map();
  let row = 0, depth = 0;
  const place = (path, level) => {
    depth = Math.max(depth, level);
    const next = children.get(path) || [];
    next.forEach(n => place(n, level + 1));
    const y = next.length ? (at.get(next[0]).y + at.get(next[next.length - 1]).y) / 2 : row++ * (H + GY);
    at.set(path, { x: level * (W + GX), y });
  };
  roots.forEach(r => place(r, roots.some(isLogin) && !isLogin(r) ? 1 : 0));
  const svg = (tag, attrs, ...inner) => {
    const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    e.append(...inner);
    return e;
  };
  // 画面は毎秒描き直すので、動きの位相を時刻に合わせて、途切れないようにする
  const moving = (e, shift = 0) => { e.style.animationDelay = `-${(Date.now() + shift) % 2000}ms`; return e; };
  const width = depth * (W + GX) + W + 2, height = row * (H + GY) - GY + 2;
  const lines = [...children].flatMap(([from, next]) => next.map(to => {
    const a = at.get(from), b = at.get(to), x = a.x + W + GX / 2;
    return svg('path', { class: 'edge', d: `M${a.x + W} ${a.y + H / 2} H${x} V${b.y + H / 2} H${b.x - 7}` });
  }));
  const heads = [...children.values()].flat().map(to => {
    const b = at.get(to);
    return svg('path', { class: 'arrow', d: `M${b.x - 8} ${b.y + H / 2 - 5} L${b.x} ${b.y + H / 2} L${b.x - 8} ${b.y + H / 2 + 5} Z` });
  });
  // 調べている画面へ向かう線には、流れる点線を重ねる
  const flows = [...children].flatMap(([from, next]) => next.filter(to => stateOf(to) === 'now').map(to => {
    const a = at.get(from), b = at.get(to), x = a.x + W + GX / 2;
    return moving(svg('path', { class: 'flow', d: `M${a.x + W} ${a.y + H / 2} H${x} V${b.y + H / 2} H${b.x - 7}` }));
  }));
  const stop = (offset, color) => svg('stop', { offset, 'stop-color': color });
  const defs = svg('defs', {},
    svg('linearGradient', { id: 'nowfill', x1: 0, y1: 0, x2: 1, y2: 1 }, stop(0, '#ff9f2e'), stop(1, '#e0560b')),
    svg('linearGradient', { id: 'shine' }, stop(0, 'rgba(255,255,255,0)'), stop(.5, 'rgba(255,255,255,.55)'), stop(1, 'rgba(255,255,255,0)')));
  const nodes = [...at].map(([path, p], i) => {
    const state = stateOf(path), now = state === 'now';
    const box = cls => ({ class: cls, x: p.x, y: p.y, width: W, height: H, rx: 8 });
    return svg('g', { class: state }, svg('title', {}, path),
      ...(now ? [moving(svg('rect', box('ripple'))), moving(svg('rect', box('ripple')), 1000),
        svg('clipPath', { id: 'clip' + i }, svg('rect', box('')))] : []),
      svg('rect', box('box')),
      ...(now ? [svg('g', { 'clip-path': `url(#clip${i})` },
        moving(svg('rect', { class: 'shine', x: p.x - 70, y: p.y, width: 70, height: H })))] : []),
      svg('path', { class: 'glyph', d: SCREEN, transform: `translate(${p.x + 10} ${p.y + 9}) scale(.9)` }),
      svg('text', { x: p.x + 40, y: p.y + H / 2 + 5 }, path.length > 20 ? path.slice(0, 19) + '…' : path));
  });
  return h('div', { class: 'screenmap' }, svg('svg', { width: width + 18, height: height + 18, viewBox: `-10 -10 ${width + 18} ${height + 18}`, role: 'img', 'aria-label': '画面遷移の図' }, defs, ...lines, ...flows, ...heads, ...nodes));
}

// 画面の並び。ログインを先頭に、次にトップ、あとはパスの順
const isLogin = path => /\/log-?in$/i.test(path);
const screenRank = path => isLogin(path) ? 0 : path === '/' ? 1 : 2;
const byScreen = (a, b) => screenRank(a) - screenRank(b) || a.localeCompare(b);

function screenTree(screens) {
  const byPath = new Map(screens.map(s => [s.path, s]));
  // ログインすると先頭に移るので、図ではログインを一番左にする
  const login = [...byPath.keys()].find(isLogin);
  if (login && byPath.has('/')) byPath.set(login, { ...byPath.get(login), next: ['/', ...byPath.get(login).next] });
  const placed = new Set(), children = new Map(), roots = [];
  for (const start of [...byPath.keys()].sort(byScreen)) {
    if (placed.has(start)) continue;
    placed.add(start);
    roots.push(start);
    const queue = [start];
    while (queue.length) {
      const from = queue.shift();
      for (const to of byPath.get(from).next) {
        if (!byPath.has(to) || placed.has(to)) continue;
        placed.add(to);
        children.set(from, [...children.get(from) || [], to]);
        queue.push(to);
      }
    }
  }
  return { byPath, roots, children };
}

// 実行中の画面の図と一覧。前回の一覧を土台に、記録に出た画面へ順に印を付ける
function liveScreens(job, lines) {
  const normalize = p => p.replace(/\?.*?(?=#|$)/, '').replace(/\/\d+(?=\/|#|$)/g, '/{id}');
  const touched = lines.map(l => / (?:画面を開きました|GET|POST) (\/\S*)/.exec(l)).filter(Boolean).map(m => normalize(m[1]));
  const previous = typeof job.previous === 'string' ? JSON.parse(job.previous) : job.previous;
  const registered = (typeof job.registered === 'string' ? JSON.parse(job.registered) : job.registered) || [];
  const known = previous && previous.length ? previous
    : [...new Set(registered.map(normalize))].map(path => ({ path, next: [] }));
  const paths = new Set(known.map(s => s.path));
  const added = [...new Set(touched)].filter(p => !paths.has(p) && !/\.(js|css|png|jpe?g|gif|svg|ico|woff2?|map|json|xml|txt)$/i.test(p));
  const screens = [...known, ...added.map(path => ({ path, next: [] }))].sort((a, b) => byScreen(a.path, b.path));
  if (!screens.length) return null;
  const listed = new Set(screens.map(s => s.path));
  const current = [...touched].reverse().find(p => listed.has(p));
  const done = new Set(touched);
  // すべて別の画面へ移された画面は、中身を見ていない
  const codes = lines.map(l => / GET (\/\S*) → (\d{3})/.exec(l)).filter(Boolean).map(m => [normalize(m[1]), m[2]]);
  const turned = new Set(codes.filter(([p]) => !isLogin(p) && codes.every(([q, c]) => q !== p || c.startsWith('3'))).map(([p]) => p));
  const state = path => path === current ? 'now' : turned.has(path) ? 'missed' : done.has(path) ? 'seen' : 'waiting';
  // 記録の参照元 (どの画面から来たか) も線にする。初めての診断でも、つながりが出る
  const came = lines.map(l => / GET (\/\S*) → \d+ ← (\/\S*)/.exec(l)).filter(Boolean).map(m => [normalize(m[2]), normalize(m[1])]);
  // 開いた画面の中のリンクも線にする
  came.push(...lines.map(l => / リンク (\/\S*) ⇒ (\/\S*)/.exec(l)).filter(Boolean).map(m => [normalize(m[1]), normalize(m[2])]));
  const linked = screens.map(s => ({ ...s,
    next: [...new Set([...s.next, ...came.filter(([from, to]) => from === s.path && to !== from).map(([, to]) => to)])] }));
  const { byPath, roots, children } = screenTree(linked);
  const label = { now: '調べています', seen: '確認済み', missed: '別の画面へ移された', waiting: 'これから' };
  return h('div', {}, h('h3', {}, `画面 (${screens.filter(s => done.has(s.path) && !turned.has(s.path)).length} / ${screens.length})`),
    h('p', { class: 'muted' }, previous && previous.length ? '前回の診断の画面をもとにしています。'
      : known.length ? '登録した画面を始めから並べ、たどった元の画面と線で結びます。' : '初めての診断のため、見つかった順に足し、たどった元の画面と線で結びます。'),
    h('div', { class: 'legend' }, ['now', 'seen', 'missed', 'waiting'].map(k => h('span', { class: 'key ' + k }, label[k]))),
    screenMap(byPath, roots, children, state),
    h('ul', { class: 'livelist' }, screens.map(s => {
      const item = h('li', { class: state(s.path) },
        h('span', { class: 'screenname' }, icon(SCREEN), s.path), h('em', {}, label[state(s.path)]));
      item.style.setProperty('--phase', `-${Date.now() % 2000}ms`);
      return item;
    })));
}

// 画面の一覧と評価表、画面遷移
function screenCards(r) {
  const screens = r.results.flatMap(x => x.coverage && x.coverage.screens || []).sort((a, b) => byScreen(a.path, b.path));
  if (!screens.length) return [];
  const columns = [['WEB-HEADERS', 'ヘッダー'], ['WEB-CLICKJACKING', '枠'], ['WEB-COOKIE', 'Cookie'], ['WEB-PII', '個人情報'],
    ['WEB-SERVER-VERSION', 'バージョン'], ['WEB-ERROR-DISPLAY', 'エラー'], ['WEB-JS-LIB', 'JSコンポーネント'], ['WEB-OTHER', 'その他']];
  const verdict = r.verdict;
  const open = r.findings.filter(f => f.diff !== 'resolved').map(f => f.finding);
  const reported = r.findings.filter(f => f.fix && f.diff !== 'resolved').map(f => f.finding);
  const cell = (screen, check) => {
    const here = f => f.checkId === check && f.location === 'web://' + screen.path;
    const found = ['HIGH', 'MEDIUM', 'LOW'].find(s => open.some(f => here(f) && f.severity === s));
    if (found) return [h('span', { class: 's ' + found }, SEVERITY[found]),
      reported.some(here) && h('div', { class: 'fixnote' }, '修正の連絡あり')];
    const ran = screen.examined && verdict.checks.some(c => c.id === check && ['PASSED', 'FAILED'].includes(c.status));
    return h('span', { class: 's ' + (ran ? 'OK' : 'NONE'), title: ran ? '指摘なし' : '調べていません' }, ran ? '○' : '−');
  };
  const { byPath, roots, children } = screenTree(screens);
  // OS やコンポーネントの指摘は画面に結び付かないので、表の下に分けて出す
  const others = r.findings.filter(f => f.diff !== 'resolved' && !f.finding.location.startsWith('web://'));
  return [
    card('画面の一覧と評価表', h('p', { class: 'muted' }, '高・中・低は、その画面の指摘の最も高い重要度。○ は指摘なし、− は調べていません。'),
      h('div', { class: 'matrix' }, table(['画面', ...columns.map(c => c[1])], screens.map(s => [h('span', { class: 'screenname' }, icon(SCREEN), s.path), ...columns.map(c => cell(s, c[0]))]))),
      others.length > 0 && h('details', { class: 'fold' }, h('summary', {}, h('h3', {}, '画面以外の指摘'), h('span', { class: 'muted' }, `${others.length}件`)),
        h('p', { class: 'muted' }, '画面に結び付かないため、上の表には出ません。合否には含まれます。'),
        table(['重要度', '指摘', '場所', '修正の連絡'], others.map(f => [badge(f.finding.severity),
          link(`#finding/${r.id}/${f.engine}/${f.finding.fingerprint}`, f.finding.summary), f.finding.location, fixMark(f.fix)])))),
    card('画面遷移', h('p', { class: 'muted' }, '画面の中のリンクから作った図です。各画面は1回だけ描きます。ボタンやフォームでの移動は含みません。'),
      h('div', { class: 'legend' }, h('span', { class: 'key seen' }, '調べた画面'), h('span', { class: 'key missed' }, '調べられなかった画面')),
      screenMap(byPath, roots, children))];
}
// 診断レポートの一覧と、対象ごとの「これまでの結果」で同じ表を使う
function reportTable(runs, jobs, withTarget = true) {
  const target = name => withTarget ? [link('#target/' + name, name)] : [];
  // 結果が残らなかった依頼 (失敗、中止) も、理由と一緒に並べる
  const rows = runs.map(r => ({ at: r.evaluated_at, key: ['runs', r.id], cells: [link('#runs/' + r.id, time(r.evaluated_at)),
    r.name ? link('#runs/' + r.id, r.name) : '-', ...target(r.target), verdictBadge(r.outcome), counts(r.counts), ''] }))
    .concat(jobs.filter(j => !j.run_id && j.status !== 'RUNNING' && j.status !== 'QUEUED').map(j => {
      const at = j.finished_at || j.started_at;
      // 削除は担当者と管理者だけ (サーバーでも確かめる)
      const remove = (me.admin || me.operator) && button('削除', async () => {
        if (confirm(translated('この行を削除します。元に戻せません。'))) await api('/jobs/' + j.id, 'DELETE');
      }, 'danger');
      // 巡回だけの回は、指摘はないが中身を開ける
      const crawl = j.scope === 'crawl' && j.status === 'DONE';
      return { at, key: ['jobs', j.id], cells: [crawl ? link('#crawl/' + j.id, time(at)) : time(at), crawl ? link('#crawl/' + j.id, '巡回のレポート') : '-',
        ...target(j.target), STATUS[j.status], '-',
        h('span', { class: 'failed-row' }, h('span', {}, j.message || ''), remove)] };
    }))
    .sort((x, y) => new Date(y.at || 0) - new Date(x.at || 0));
  const heads = ['日時', '名前', ...(withTarget ? ['対象'] : []), '判定', '指摘', '内容'];
  if (!me.admin || !rows.length) return table(heads, rows.map(r => r.cells), '結果がまだありません');
  return selectable(heads, rows);
}
// 行を選んで、まとめて削除する。行のクリックか、押したままなぞって選ぶ。リンクとボタンは今までどおり動く
function selectable(heads, rows) {
  const picks = rows.map(r => ({ key: r.key, box: h('input', { type: 'checkbox', 'aria-label': translated('この行を選ぶ') }) }));
  const all = h('input', { type: 'checkbox', 'aria-label': translated('すべて選ぶ') });
  const count = h('span', { class: 'muted' });
  const chosen = () => picks.filter(p => p.box.checked);
  const remove = h('button', { type: 'button', class: 'danger', disabled: true, onclick: act(async () => {
    const list = chosen();
    if (!confirm(translated(`選んだ ${list.length} 件を削除します。元に戻せません。対象ごとの最新の結果は残ります。`))) return;
    const ids = kind => list.filter(p => p.key[0] === kind).map(p => p.key[1]);
    const done = await api('/runs/delete', 'POST', { runs: ids('runs'), jobs: ids('jobs') });
    await render();
    say(translated(`${done.deleted} 件を削除しました。最新の結果 ${done.kept} 件は残しました`));
  }, false) }, 'まとめて削除');
  const view = table([all, ...heads], rows.map((r, i) => [picks[i].box, ...r.cells]));
  const update = () => {
    const n = chosen().length;
    remove.disabled = n === 0;
    count.textContent = translated(`${n} 件を選択`);
    all.checked = n === picks.length;
    picks.forEach(p => p.box.closest('tr').classList.toggle('picked', p.box.checked));
  };
  // なぞっている間は、最初の行と同じ状態にそろえる
  let painting = null;
  picks.forEach(p => {
    const row = p.box.closest('tr');
    row.addEventListener('mousedown', e => {
      if (e.button !== 0 || e.target.closest('a, button, input')) return;
      e.preventDefault();
      painting = !p.box.checked;
      p.box.checked = painting;
      update();
      addEventListener('mouseup', () => { painting = null; }, { once: true });
    });
    row.addEventListener('mouseenter', e => {
      if (painting === null || !(e.buttons & 1)) return;
      p.box.checked = painting;
      update();
    });
    p.box.addEventListener('change', update);
  });
  all.addEventListener('change', () => { picks.forEach(p => { p.box.checked = all.checked; }); update(); });
  update();
  return h('div', { class: 'selectable' }, h('div', { class: 'actions' }, remove, count), view);
}
// 画面キャプチャ (撮る設定の対象だけ。担当者と管理者が見られる)
async function shotCard(r) {
  if (!r.operates) return null;
  const shots = await api(`/runs/${r.id}/screenshots`);
  if (!shots.length) return null;
  const url = s => `/api/runs/${r.id}/screenshots/${s.id}`;
  return card('画面キャプチャ', h('p', { class: 'muted' }, '画面の値がそのまま写っています。外に渡さないでください。印刷用レポートには入りません。'),
    h('div', { class: 'shots' }, shots.map(s => h('figure', {},
      h('a', { href: url(s), target: '_blank', rel: 'noopener' }, h('img', { src: url(s), alt: s.path, loading: 'lazy' })),
      h('figcaption', {}, h('span', { class: 'screenname' }, icon(SCREEN), s.path))))));
}
// 修正の連絡の印
const fixMark = fix => fix ? h('span', { class: 'fix ' + fix.state.toLowerCase() }, fix.label) : '-';
const card = (title, ...children) => h('section', {}, title && h('h2', {}, title), ...children);
const title = (text, ...right) => h('div', { class: 'head' }, h('h1', {}, text), h('div', { class: 'actions' }, right));
const field = (label, name, attrs = {}) => h('label', {}, label, h('input', { name, ...attrs }));
const choose = (label, name, options) => h('label', {}, label,
  h('select', { name }, options.map(([v, t]) => h('option', { value: v }, t))));
// done が false なら、送信の後に描き直さない (作った結果を画面に残す)
function form(children, submit, fn, done) {
  return h('form', { onsubmit: act(e => fn(Object.fromEntries(new FormData(e.target))), done) },
    h('div', { class: 'grid' }, children), h('div', { class: 'actions' },
      h('button', { type: 'submit', class: 'primary' }, submit)));
}

// 手元のモデルの評価。答えは文字としてだけ表示する
// AI の回答を項目ごとに分けて出す。「理由:」は行を分ける
function answer(text) {
  const line = s => {
    const [main, reason] = s.split(/\s*理由\s*[:：]\s*/);
    return reason ? [main, h('span', { class: 'reason' }, h('b', {}, translated('理由')), reason)] : [s];
  };
  return h('div', { class: 'advice' }, Logic.advice(text).map((s, i) => h('section', {},
    s.title && h('h3', {}, h('span', { class: 'no', 'aria-hidden': 'true' }, String(i + 1)), translated(s.title)),
    s.blocks.map(b => b.list ? h('ul', {}, b.items.map(x => h('li', {}, line(x)))) : h('p', {}, line(b.items[0]))))));
}

function advice(runId, fingerprint) {
  const out = h('div', { 'aria-live': 'polite' });
  const run = h('button', { type: 'button', class: 'primary', onclick: async () => {
    run.disabled = true;
    // 答えが返るまで、動きと経過した時間を出す
    const elapsed = h('span', { class: 'muted' }, '経過 0 秒');
    const started = Date.now();
    const ticking = setInterval(() => {
      elapsed.textContent = `経過 ${Math.floor((Date.now() - started) / 1000)} 秒`;
      translate(elapsed);
    }, 1000);
    out.replaceChildren(h('div', { class: 'thinking' },
      h('div', { class: 'thinking-head' }, h('span', { class: 'orb', 'aria-hidden': 'true' }),
        h('p', {}, '評価を作っています。数分かかることがあります。'), elapsed),
      h('div', { class: 'skeleton', 'aria-hidden': 'true' }, h('i', {}), h('i', {}), h('i', {}), h('i', {}))));
    translate(out);
    try {
      show(await api(`/runs/${runId}/advice`, 'POST', { fingerprint: fingerprint || null }));
    } catch (e) {
      out.replaceChildren(h('p', { class: 'warn' }, e.message));
      translate(out);
    } finally {
      clearInterval(ticking);
    }
    run.disabled = false;
  } }, 'AI で評価する');
  const show = a => {
    out.replaceChildren(answer(a.text),
      h('p', { class: 'muted' }, `モデル ${a.model}、指摘 ${a.count} / ${a.total} 件を見ています。`),
      h('p', { class: 'muted' }, `${time(a.at)} ${a.by}`));
    run.textContent = '再評価する';
    translate(run);
    translate(out);
  };
  // 一度評価した内容は、再評価するまで出し続ける
  api(`/runs/${runId}/advice` + (fingerprint ? '?fingerprint=' + encodeURIComponent(fingerprint) : ''))
    .then(a => { if (a.text && !run.disabled) show(a); }).catch(() => {});
  return card('AI の評価 (参考)', h('p', { class: 'muted' },
    '手元のモデルが指摘の種類と場所を読んで作ります。間違うことがあります。合否には使いません。'), h('div', { class: 'actions' }, run), out);
}

const pages = {
  async targets() {
    const targets = await api('/targets');
    const actions = t => h('div', { class: 'ops' },
      (me.admin || me.operator) && t.status === 'ACTIVE' && h('button', { type: 'button', class: 'primary pill', onclick: act(async () => {
        await api(`/targets/${t.name}/jobs`, 'POST');
        location.hash = '#progress';
      }, false) }, icon('M8 5v14l11-7z'), '診断する'),
      me.admin && h('a', { class: 'button pill', href: '#settings/' + t.name }, '編集'),
      me.admin && h('button', { type: 'button', class: 'danger pill', onclick: act(async () => {
        if (!confirm(translated(`対象 ${t.name} を削除します。診断の結果と予定も消え、元に戻せません。`))) return;
        await api('/admin/targets/' + encodeURIComponent(t.name), 'DELETE');
        await render();
      }, false) }, icon('M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5'), '削除'));
    return [title('診断対象', (me.admin || me.operator) && h('a', { class: 'button primary', href: '#register' }, '診断対象登録')),
      h('section', { class: 'list' }, h('h2', {}, '登録済みの診断対象', h('span', { class: 'count' }, `${targets.length}件`)),
        table(['対象', 'サイト', '環境', '診断', '登録日時', '操作'], targets.map(t => [
          [h('b', {}, link('#target/' + t.name, t.label || t.name)), t.label && h('span', { class: 'list-id' }, t.name)], t.site,
          t.status === 'ACTIVE' ? t.environment : `${t.environment} (${STATUS[t.status]})`,
          h('a', { class: 'chip', href: '#target/' + t.name }, `${t.run_count}件 一覧`),
          time(t.created_at), actions(t)]),
          '対象がありません。担当サイトがない場合は、管理者に依頼してください'))];
  },

  async register() {
    const head = {};
    const input = (key, label, attrs) => h('label', {}, label, head[key] = h('input', attrs));
    const parts = Editor.kinds.map(kind => [kind, Editor.section(kind)]);
    const me = await api('/me');
    const basic = Editor.basic({}, me.admin && (() => head.environment.value));
    return [title('診断対象登録'),
      card(null, h('fieldset', { class: 'part one-row' }, h('legend', {}, '対象の名前と担当'),
        input('name', '対象の名前 (英小文字、数字、-)'), input('site', '担当するサイト', { placeholder: '担当の名前 (URL ではありません)' }),
        h('label', {}, '環境', head.environment = h('select', {},
          ['検証', '本番'].map(v => h('option', { value: v }, translated(v))))))),
      h('p', { class: 'muted' }, '下のボタンで項目を切り替えます。使う項目だけを入れてください。'),
      Editor.tabs({ 画面: [basic.groups.web], イメージ: [basic.groups.image],
        Kafka: [basic.groups.kafka], 環境設定: Editor.layout(parts) }),
      h('div', { class: 'actions' }, h('button', { type: 'button', class: 'primary', onclick: act(async () => {
        const name = head.name.value.trim();
        const config = Object.fromEntries(Object.entries(basic.value()).filter(([, v]) => v));
        for (const [kind, part] of parts) if (part.value()) config[kind] = part.value();
        await api('/targets', 'POST', { name, site: head.site.value.trim(), environment: head.environment.value, config });
        location.hash = '#target/' + name;
      }, false) }, '登録する')),
      h('p', { class: 'muted' }, '管理者以外の登録は、管理者の承認の後で使えます。')];
  },

  async target(name) {
    const t = await api('/targets/' + encodeURIComponent(name));
    const me = await api('/me');
    return [await targetHead(t, me),
    (t.held || []).length > 0 && card('承認待ちの定義と取り込み', h('p', { class: 'warn' }, '承認するまで、診断には使いません。'),
      h('ul', {}, t.held.map(k => h('li', {}, k.slice(0, k.lastIndexOf(':'))))),
      me.admin && h('div', { class: 'actions' },
        button('承認して使う', () => api(`/admin/targets/${t.name}/holds`, 'POST'), 'primary'),
        button('申請を取り下げる', () => api(`/admin/targets/${t.name}/holds`, 'DELETE'), 'danger'))),
    me.admin && t.environment === '検証' && t.status === 'ACTIVE' && t.config && t.config.kafka && await KafkaExpectation(t.name),
    t.config && card('設定', configJson(t, me,
      me.admin && t.environment === '検証' && h('a', { class: 'button', href: '#settings/' + t.name }, '設定を編集する'),
      // 巡回だけを実行して、画面の一覧を新しくする。指摘と合否は変えない
      t.config.web && t.status === 'ACTIVE' && (me.admin || me.operator) && button('画面を取り直す', async () => {
        await api(`/targets/${t.name}/jobs?scope=crawl`, 'POST');
        location.hash = '#progress';
      }))),
    t.ownership_token && (t.config.web || t.config.mcp || t.config.postgres || t.config.iceberg) && card('所有の確認',
      (t.config.web || t.config.mcp) && h('p', {}, '対象の /.well-known/yata-scan-allowed に、次の値を置きます。'),
      t.config.postgres && h('p', {}, 'Postgres は、データベースの説明 (COMMENT ON DATABASE) に次の値を置きます。'),
      t.config.iceberg && h('p', {}, 'Iceberg は、設定した名前空間のプロパティ yata-scan-allowed に次の値を置きます。'),
      h('pre', {}, t.ownership_token)),
    // 画面の調べ方の切り替えは、1つの枠にまとめる。能動的な検査は検証環境だけ
    me.admin && t.config && t.config.web && card('検査の切り替え',
      h('div', { class: 'switches' }, t.environment === '検証' && h('div', {}, h('div', { class: 'actions' }, toggleSwitch('能動的な検査', t.config.web.activeScan, async on => {
        if (on && !confirm(translated('この対象に攻撃の要求を送ります。データが壊れてもよい検証環境ですか？'))) return;
        await api(`/admin/targets/${t.name}/active-scan`, 'PUT', { on });
        await render();
      })), h('p', { class: 'muted' }, t.config.web.activeScan
        ? '有効です。診断のときに、SQL インジェクションや XSS などの攻撃の要求を送ります。データが壊れることがあるので、戻せるテスト用のデータを使ってください。'
        : '無効です。画面をたどって応答を見るだけで、攻撃の要求は送りません。')),
      h('div', {}, t.environment === '検証' && h('div', { class: 'actions' }, toggleSwitch('画面キャプチャを撮る', t.config.web.screenshots, async on => {
        await api(`/admin/targets/${t.name}/screenshots`, 'PUT', { on });
        await render();
      })), h('p', { class: 'muted' }, t.config.web.screenshots
        ? '撮ります。画像には画面の値がそのまま写ります。担当者と管理者だけが見られ、最新の1回分を残します。'
        : '撮りません。画像には画面の値がそのまま写るため、テスト用のデータを使う検証環境だけで撮れます。')))),
    toolsCard(t, me),
    me.admin && t.status === 'ACTIVE' && t.environment === '検証' && t.config.kafka && aclCard(t),
    me.admin && t.status === 'ACTIVE' && t.environment === '検証' && (t.config.postgres || t.config.iceberg)
      && revocationCard(t),
    t.config.postgres && card('権限の設定', h('p', { class: 'muted' }, '役割ごとに読んでよい表を決めて、診断の期待値にします。'),
      h('p', {}, link('#permissions/' + t.name, '権限の表を開く'))),
    card('これまでの結果', reportTable(t.runs, (await api('/jobs')).filter(j => j.target === t.name), false)),
    // 診断に足すファイルは、一番下の1つの枠にまとめる
    me.admin && await filesCard(t.name)];
  },

  async crawl(id) {
    const j = await api(`/jobs/${id}/crawl`);
    const c = j.crawl;
    const list = (label, rows) => card(label, table(['画面'], (rows || []).map(s => [s.replace(/^screen:/, '')]), 'ありません'));
    const calls = (label, rows) => (rows || []).length > 0 && card(label, table(['要求'], rows.map(r => [r]), 'ありません'));
    return [title('巡回のレポート', h('a', { class: 'button', href: '#target/' + j.target }, '対象へ戻る')),
      card(null, h('p', {}, `${j.target} ${time(j.finished_at)}`), h('p', {}, j.message || ''),
        h('p', { class: 'muted' }, '巡回は画面をたどるだけで、指摘も合否も出しません。')),
      ...(c ? [calls('API の仕様にない呼び出し', c && c.undefined), calls('前は成功して、今回は失敗した操作', c && c.broken),
      list('増えた画面', c.added), list('なくなった画面', c.removed), list('調べた画面の一覧', c.screens),
        list('調べられなかった画面', c.missed)] : [card(null, h('p', {}, 'この回の画面の一覧は、記録していません。'))])];
  },

  async progress() {
    const all = await api('/jobs');
    const jobs = all.filter(j => j.status === 'RUNNING' || j.status === 'QUEUED').sort((a, b) => a.id - b.id);
    // すぐ終わる診断は実行中の表示に残らないので、10分以内に終わった分も出す
    const recent = all.filter(j => j.finished_at && Date.now() - new Date(j.finished_at) < 600000).slice(0, 5);
    if (jobs.length) timer = setTimeout(render, 1000);
    let free = Date.now();   // 次の依頼が始められる時刻の目安 (実行は1件ずつ)
    const cards = jobs.map(j => {
      const expected = Number(j.expected) || 0;
      const running = j.status === 'RUNNING';
      const elapsed = running ? Math.max(0, (Date.now() - new Date(j.started_at)) / 1000) : 0;
      const start = running ? Date.now() - elapsed * 1000 : free;
      const end = expected ? Math.max(Date.now(), start + expected * 1000) : null;
      free = end || free;
      const steps = [...(j.web ? ['所有の確認', '診断の準備', 'リンクの巡回', 'ブラウザで巡回', '# の画面を開く', '指摘の解析', '結果のまとめ'] : []),
        ...(j.image ? ['コンポーネントの検査', '署名の確認'] : []), ...(j.mcp ? ['MCP の試験'] : []), ...(j.postgres ? ['Postgres の試験'] : []), ...(j.iceberg ? ['Iceberg の試験'] : []), ...(j.kafka ? ['Kafka の試験'] : []), '判定'];
      const at = running ? steps.indexOf(j.stage) : -1;
      const plan = !expected ? '完了予定: 初めての対象のため、まだ分かりません'
        : running && elapsed > expected ? `完了予定: 過去の平均 (${duration(expected)}) を過ぎています`
          : `完了予定: ${new Date(end).toLocaleTimeString('ja-JP')} ごろ (残り約${duration((end - Date.now()) / 1000)})`;
      const lines = (j.log || '').split('\n').filter(Boolean);
      const screens = lines.filter(l => l.includes('画面を開きました')).length;
      return card(null, h('div', { class: 'head' }, h('h2', {}, link('#target/' + j.target, j.target)),
          h('span', { class: 'muted' }, `番号 ${j.id}、依頼 ${j.requested_by}`)),
        h('ol', { class: 'steps' }, steps.map((name, i) => h('li', { class: i < at ? 'done' : i === at ? 'now' : null,
          'aria-current': i === at ? 'step' : null }, name))),
        h('progress', { max: '100', value: running && expected ? Math.min(95, Math.round(elapsed / expected * 100)) : running ? null : '0' }),
        h('p', {}, running ? `経過 ${duration(elapsed)}。${plan}` : `順番待ちです。${plan}`),
        running && j.web && liveScreens(j, lines),
        running && h('h3', {}, '実行の記録'),
        running && screens > 0 && h('p', { class: 'muted' }, `開いた画面: ${screens}件`),
        running && h('pre', { class: 'console' }, lines.slice(-300).join('\n')));
    });
    // 流れる画面は、いつも最新の行を見せる
    setTimeout(() => document.querySelectorAll('.console').forEach(c => { c.scrollTop = c.scrollHeight; }));
    return [title('診断状況', h('a', { href: '#results' }, '終わった診断は診断レポート')),
      cards.length ? cards : card(null, h('p', { class: 'muted' }, '診断中のものはありません')),
      recent.length > 0 && card('直前に終わった診断', table(['対象', '終了', '状態', '結果'], recent.map(j => [
        link('#target/' + j.target, j.target), time(j.finished_at),
        j.status === 'DONE' ? '完了' : j.status === 'STOPPED' ? '停止' : `失敗: ${j.message || ''}`,
        j.run_id ? link('#runs/' + j.run_id, 'レポートを開く') : '-'])))];
  },

  async results() {
    const [runs, jobs] = await Promise.all([api('/runs'), api('/jobs')]);
    return [title('診断レポート'), card(null, reportTable(runs, jobs))];
  },

  async runs(id) {
    const r = await api('/runs/' + encodeURIComponent(id));
    const v = r.verdict;
    const covered = r.results.map(x => x.coverage).find(Boolean);
    const count = d => r.findings.filter(f => f.diff === d).length;
    const order = { HIGH: 0, MEDIUM: 1, LOW: 2 };
    // 同じコンポーネントの同じ CVE を複数の道具が指摘した行は、重い方の1行にまとめて、道具の名前を並べる
    const merged = new Map();
    for (const f of [...r.findings].sort((a, b) => order[a.finding.severity] - order[b.finding.severity])) {
      const e = f.finding.evidence;
      const key = e.cve && e.component ? JSON.stringify([e.cve, e.component, f.diff === 'resolved']) : f;
      const found = merged.get(key);
      if (!found) merged.set(key, { ...f, engines: [f.engine] });
      else if (!found.engines.includes(f.engine)) found.engines.push(f.engine);
      else merged.set(f, { ...f, engines: [f.engine] });
    }
    const rows = [...merged.values()];
    const exploit = rows.some(f => f.finding.evidence.cve) ? await api(`/runs/${r.id}/exploit`) : {};
    const known = cve => {
      const x = exploit[cve];
      return x && [x.kev && h('span', { class: 'pill bad' }, translated('悪用確認')),
        x.epss != null && h('span', { class: 'muted' }, ` EPSS ${(x.epss * 100).toFixed(1)}%`)];
    };
    const tone = toneOf(r.outcome);
    const libraries = await libraryCard(r);
    // レポートの名前は、見出しの横のペンで直す (対象の画面と同じ形)
    const rename = h('div', { class: 'rename', hidden: true });
    const editName = () => {
      const input = h('input', { name: 'v', value: r.name || '', maxlength: '100', 'aria-label': translated('レポートの名前') });
      rename.replaceChildren(h('form', { onsubmit: act(() => api(`/runs/${r.id}/name`, 'PUT', { name: input.value.trim() })) },
        h('label', {}, translated('名前 (空にすると元の表示)'), input),
        h('button', { type: 'submit', class: 'primary' }, translated('保存')),
        h('button', { type: 'button', onclick: () => { rename.hidden = true; } }, translated('やめる'))));
      rename.hidden = false;
      input.focus();
      input.select();
    };
    const pen = r.operates && h('button', { type: 'button', class: 'pen', 'aria-label': translated('名前を変える'),
      title: translated('名前を変える'), onclick: editName }, icon(PATHS.pen));
    return [title([r.name || r.target + ' の診断レポート', pen],
        h('a', { class: 'button primary', href: `/api/runs/${r.id}/report.html`, target: '_blank', rel: 'noopener' }, 'レポート (印刷で PDF)'),
        h('a', { class: 'button', href: `/api/runs/${r.id}/report.json` }, 'JSON'),
        h('a', { class: 'button', href: `/api/runs/${r.id}/report.sarif` }, 'SARIF'),
        r.sbom && h('a', { class: 'button', href: `/api/runs/${r.id}/sbom/cyclonedx` }, 'SBOM (CycloneDX)'),
        r.sbom && h('a', { class: 'button', href: `/api/runs/${r.id}/sbom/spdx-json` }, 'SBOM (SPDX)'),
        r.operates && r.findings.some(f => f.finding.evidence.cve) && h('a', { class: 'button', href: `/api/runs/${r.id}/vex` }, 'VEX (OpenVEX)')),
      rename,
      r.name && h('p', {}, `対象: ${r.target}`),
      h('p', { class: 'muted' }, `${time(r.evaluated_at)} 判定、ルールのバージョン ${r.policy_version}` +
        (covered ? `、見つけた${covered.total}画面のうち${covered.examined}画面を調べました` : '')),
      h('section', { class: 'verdict ' + tone }, h('strong', {}, OUTCOME[r.outcome]), reasonList(v.reasons, tone)),
      card(null, h('div', { class: 'counts' },
        ['HIGH', 'MEDIUM', 'LOW'].map(s => h('span', { class: v.severityCounts[s] ? 'n' + s : null }, SEVERITY[s], h('b', {}, v.severityCounts[s]))),
        Object.entries(DIFF).map(([k, t]) => h('span', {}, t, h('b', {}, count(k)))))),
      r.operates && rows.length > 0 && advice(r.id),
      r.results.some(x => x.engine === 'tech' && x.subjects.length) && card('使われている技術 (外から分かる範囲)',
        table(['名前', 'バージョン', '分かった根拠'], r.results.find(x => x.engine === 'tech').subjects.map(line => line.split('\t'))),
        h('p', { class: 'muted' }, 'バージョンを出していないコンポーネントと、サーバー側のコンポーネントのほとんどは、外からは分かりません。バージョンの分かった JavaScript のコンポーネントだけを、公表済みの脆弱性と照合します。')),
      r.operates && r.results.some(x => x.engine === 'mcp-probe' && x.subjects.length) && card('MCP のツールの定義',
        h('p', { class: 'muted' }, 'この結果の定義を承認すると、次の診断から、定義が変わったツールと増えたツールを指摘します。'),
        form([], 'この定義を承認する', () => api(`/runs/${r.id}/mcp-pin`, 'POST'))),
      ...screenCards(r),
      libraries,
      card('指摘', h('div', { class: 'findings' }, table(['重要度', '指摘', '場所', '差分', '担当', '期限', '修正の連絡'], rows.map(f => [
        badge(f.finding.severity),
        [link(`#finding/${r.id}/${f.engine}/${f.finding.fingerprint}`, f.finding.summary +
          (!f.finding.evidence.cve && f.finding.evidence.rule ? ': ' + f.finding.evidence.rule : '')),
          f.finding.evidence.cve && [' ', cveRef(f.finding.evidence.cve), ' ', known(f.finding.evidence.cve)],
          f.engines.length > 1 && h('span', { class: 'muted' }, ` (${f.engines.join(', ')})`)],
        f.finding.location, DIFF[f.diff] + (f.exclusion && f.exclusion.status === 'APPROVED' ? ' (除外)' : ''),
        f.record && f.record.assignee || '-', f.record && f.record.due || '-', fixMark(f.fix)]), '指摘はありません'))),
      reachCard(r.reach || []),
      covered && covered.missed.length > 0 && card('調べられなかった画面', h('ul', {}, covered.missed.map(m => h('li', {}, m)))),
      card('確認の一覧', table(['確認', '状態', '理由'], v.checks.map(c => [c.id,
        { PASSED: '合格', FAILED: '不合格', ERROR: '失敗', NOT_RUN: '未実施' }[c.status], c.reason || '']))),
      await shotCard(r)];
  },

  async finding(runId, engine, fingerprint) {
    const r = await api('/runs/' + encodeURIComponent(runId));
    const f = r.findings.find(x => x.engine === engine && x.finding.fingerprint === fingerprint);
    if (!f) return [title('指摘が見つかりません')];
    const key = { target: r.target, engine, fingerprint };
    const e = f.exclusion;
    return [title(f.finding.summary, h('a', { class: 'button', href: '#runs/' + r.id }, '結果へ戻る')),
      card(null, table(['項目', '内容'], [['重要度', badge(f.finding.severity)], ['場所', f.finding.location],
        ['確認', f.finding.checkId], ['エンジン', engine],
        ...Object.entries(f.finding.evidence).map(([k, v]) => [k, k === 'cve' ? cveRef(String(v)) : String(v)]),
        ['状態', f.record ? STATUS[f.record.status] : '-'], ['期限', f.record && f.record.due || '-']])),
      r.operates && advice(r.id, fingerprint),
      r.operates && card('担当', form([field('担当者', 'assignee', { value: f.record && f.record.assignee })], '記録する',
        v => api('/findings', 'PUT', { ...key, assignee: v.assignee || null }))),
      (r.operates || f.fix) && card('修正の連絡', f.fix && h('p', {}, fixMark(f.fix),
          ` ${f.fix.reported_on} ${f.fix.reported_by} ${f.fix.note}`),
        r.operates && form([field('連絡してきた人', 'reportedBy', { required: true, maxlength: '100', value: f.fix && f.fix.reported_by }),
          field('連絡の日付', 'reportedOn', { type: 'date', required: true, value: f.fix ? f.fix.reported_on : new Date().toLocaleDateString('sv-SE') }),
          field('対応の内容 (チケット番号など)', 'note', { maxlength: '500', value: f.fix && f.fix.note })],
          '修正の連絡あり', v => api('/findings/fix', 'PUT', { run: r.id, engine, fingerprint, ...v })),
        r.operates && f.fix && h('div', { class: 'actions' }, button('連絡の記録を取り消す',
          async () => { await api(`/runs/${r.id}/fix/${engine}/${fingerprint}`, 'DELETE'); reload(); })),
        h('p', { class: 'muted' }, '連絡だけでは直ったことにしません。次の診断で確かめます。')),
      card('除外', e && h('p', {}, `${STATUS[e.status]}: ${e.reason} (期限 ${e.expires}、申請 ${e.requested_by}` +
          (e.approved_by ? `、判断 ${e.approved_by}` : '') + (e.self_approved ? '、自己承認' : '') + ')'),
        r.operates && form([field('理由', 'reason', { required: true }), field('期限', 'expires', { type: 'date', required: true })],
          '除外を申請する', v => api('/exclusions', 'POST', { ...key, ...v })),
        h('p', { class: 'muted' }, '承認された除外は、次の判定から件数に入れません。'))];
  },

  // part: 'settings' は試算に使う値、'test' は結果と条件
  async loss(part = 'settings') {
    const [saved, components] = await Promise.all([api('/loss'), api('/components')]);
    let state = saved.state || Loss.initial();
    let note = '';
    // 参考値から条件を反映した CVE。条件を手で変えたら外す
    let applied = '';
    const canSave = me.admin || me.operator;
    const root = h('div', { class: 'stack' });
    const results = h('div', { 'aria-live': 'polite' });
    const references = h('div', {});
    const warnings = h('p', { role: 'status', class: 'warn' });
    const input = (value, label, onchange, type = 'number') => h('input', { type, min: type === 'number' ? '0' : null, value,
      'aria-label': label, oninput: e => { onchange(e.target.value); update(); } });
    const toggle = (on, label, onclick) => h('button', { type: 'button', class: on ? 'on' : null, 'aria-pressed': String(on), onclick }, label);
    const result = (name, note, r) => h('section', { class: 'result' }, h('h2', {}, name), h('p', { class: 'muted' }, note),
      h('strong', { class: r.net >= 0 ? 'gain' : 'lose' }, Loss.signed(r.net)),
      h('p', {}, `直さない ${Loss.yen(r.unfixed)}、直す ${Loss.yen(r.fixed)}`), h('p', {}, `事故1回の損失 ${Loss.yen(r.loss)}`));

    // 入力のたびに、結果の部分だけを描き直す (入力欄の位置を保つ)
    function update() {
      const b = Loss.calc(state, 1);
      results.replaceChildren(h('div', { class: 'results' },
        result('直す効果を小さく見た場合', '損失と事故確率は低め、直す費用は高め', Loss.calc(state, 0)),
        result('普通', 'すべて普通の値', b),
        result('直す効果を大きく見た場合', '損失と事故確率は高め、直す費用は低め', Loss.calc(state, 2))),
      h('p', {}, `直さない場合の年間確率 (普通) ${Loss.percent(Math.min(1, Number(state.values.pu.v[1]) / 100 || 0))} → ${Loss.percent(b.pu)}。`
        + `損得が分かれる年間確率 ${b.breakEven <= 1 ? Loss.percent(b.breakEven) : '100%超'}。`
        + `${state.years}年間に1回以上起きる確率は、直さない ${Loss.percent(b.hitUnfixed)}、直す ${Loss.percent(b.hitFixed)}`));
      references.replaceChildren(table(['コンポーネント', '深刻度', '悪用の状況', '修正済みのバージョン', '影響する条件', '年間確率', '直す場合の損益', '試算'],
        Loss.LIBRARIES.map(([name, cve, score, status, fixed, when, flags, reachable]) => {
          const on = [...flags, ...(reachable && state.conditions.net.on ? ['net'] : [])];
          const r = Loss.calc(state, 1, on.reduce((a, k) => a + Number(state.conditions[k].points || 0), 0));
          return [h('span', {}, h('b', {}, name), ' ', cveRef(cve)), score, status, fixed, when, Loss.percent(r.pu),
            h('b', { class: r.net >= 0 ? 'gain' : 'lose' }, Loss.signed(r.net)),
            h('button', { type: 'button', class: 'nowrap' + (applied === cve ? ' on' : ''), 'aria-pressed': String(applied === cve),
              onclick: () => apply(name, cve, flags) }, applied === cve ? '反映中' : '条件に反映')];
        })));
      const left = Loss.ITEMS.filter(([k]) => state.values[k].st === '仮').length;
      const problems = Loss.ITEMS.flatMap(([k, name]) => {
        const x = state.values[k], v = x.v.map(Number);
        return [...(v[0] > v[1] || v[1] > v[2] ? [`${name}: 低め、普通、高めの順に大きくしてください。`] : []),
          ...(x.st === '確認' && (!x.why.trim() || !x.who.trim()) ? [`${name}: 根拠と担当を入力してください。`] : [])];
      });
      warnings.textContent = [left ? `仮の値が${left}件残っています。` : '', problems[0] || ''].join(' ').trim();
    }

    // 条件だけを写す。インターネットから届くかは、利用者の選択を残す
    function apply(name, cve, flags) {
      for (const k of ['kev', 'epss', 'noauth']) state.conditions[k].on = flags.includes(k);
      applied = cve;
      draw();
      // 変わる条件と結果は画面の外にあるので、その場で知らせる
      say(translated(`${name} の条件を反映しました。普通の場合の直す損益は ${Loss.signed(Loss.calc(state, 1).net)} です`));
    }

    function row(key, name, unit) {
      const x = state.values[key];
      const changed = () => { x.at = Loss.today(); };
      return [h('span', {}, h('b', {}, name), ` (${unit})`),
        ...[0, 1, 2].map(i => input(x.v[i], `${name} ${['低め', '普通', '高め'][i]}`, v => { x.v[i] = v; changed(); })),
        h('select', { 'aria-label': `${name} 状態`, class: x.st === '仮' ? 'on' : null, onchange: e => { x.st = e.target.value; changed(); draw(); } },
          [['仮', '仮の値'], ['調査', '公開調査'], ['確認', '社内で確認']].map(([v, t]) => h('option', { value: v, selected: x.st === v }, t))),
        input(x.why, `${name} 根拠`, v => { x.why = v; changed(); }, 'text'),
        input(x.who, `${name} 担当`, v => { x.who = v; changed(); }, 'text'), x.at || '-'];
    }

    // コンポーネントの検査で見つけた脆弱性。悪用の状況は調べていないので、条件は自分で選ぶ
    const found = () => card('診断で見つかった脆弱性', table(['重要度', 'コンポーネント', 'CVE', '対象'],
      components.slice(0, 50).map(c => [badge(c.severity), c.component || '-', cveRef(c.cve), link('#target/' + c.target, c.target)]),
      'コンポーネントの指摘はありません (イメージの対象を診断すると出ます)'),
    h('p', { class: 'muted' }, '悪用の状況 (KEV、EPSS) は自動では調べません。CVE を確かめて、下の条件を選んでください。'));

    function draw() {
      const period = card(null, h('p', {}, '重大な指摘を直さない場合と直す場合の費用を、同じ期間で比べます。プラスなら直すほうが得です。'),
        h('div', { class: 'actions' }, Loss.SIZES.map((s, i) => toggle(state.size === i, s.label, () => { Loss.pick(state, i); draw(); })),
          h('label', { class: 'small' }, '比べる期間 (年)', input(state.years, '比べる期間 (年)', v => { state.years = v; })),
          h('label', { class: 'small' }, '影響するシステム数', input(state.systems, '影響するシステム数', v => { state.systems = v; }))),
        h('p', {}, link('#tests/impact', '試算の結果を見る')));
      const values = card('試算に使う値', warnings, table(['項目', '低め', '普通', '高め', '状態', '根拠', '担当', '更新日'],
        Loss.ITEMS.map(([k, name, unit]) => row(k, name, unit))),
      h('p', { class: 'muted' }, '金額は期待値です。1年に起きる事故は最大1回として計算します。影響するシステム数は、停止の損失、漏えい人数、最初に直す費用に掛けます。'));
      const test = () => [results, found(),
        card('悪用されやすい脆弱性の条件', h('p', { class: 'muted' }, '当てはまる条件を選ぶと、直さない場合の年間確率が上がります。足すポイントは仮の値です。'),
          h('div', { class: 'conditions' }, Loss.CONDITIONS.map(([k, label]) => {
            const c = state.conditions[k];
            return h('div', {}, toggle(c.on, label, () => { c.on = !c.on; applied = ''; draw(); }),
              h('label', { class: 'small' }, '足すポイント', input(c.points, `${label} 足すポイント`, v => { c.points = v; })));
          }))),
        card('コンポーネントの参考値', h('p', { class: 'muted' },
          'その脆弱性が1つ残っていた場合の試算です。「条件に反映」を押すと、その条件が上の「悪用されやすい脆弱性の条件」と結果に入ります。公開情報の参考値 (2026-12-30 時点) で、EPSS は日々変わります。'), references),
        card(null, link('#admin/loss', '試算に使う値を変える'))];
      // 保存するたびにバージョンが残る。呼び出しただけでは、保存しない
      const versions = card('保存したバージョン', table(['バージョン', '名前', '保存日時', '保存した人', ''], (saved.versions || []).map(v => [String(v.no),
        v.note || '-', time(v.saved_at), v.saved_by, h('button', { type: 'button', onclick: () => {
          state = structuredClone(v.state);
          draw();
          say(translated(`バージョン ${v.no} を呼び出しました。使うには保存してください`));
        } }, '呼び出す')]), 'まだ保存していません'),
      canSave && h('label', { class: 'small' }, '次に保存するバージョンの名前 (任意)', h('input', { type: 'text', maxLength: 100, value: note,
        oninput: e => { note = e.target.value; } })));
      root.replaceChildren(...(part === 'test' ? test() : [period, values, versions]));
      update();
      translate(root);
    }

    draw();
    return [title(part === 'test' ? '影響シミュレーション' : '影響シミュレーションの設定', saved.saved_by && h('span', { class: 'muted' }, `保存: ${saved.saved_by}`),
      canSave && h('button', { type: 'button', onclick: act(async () => { await api('/loss', 'DELETE'); }) }, '初期値に戻す'),
      canSave && h('button', { type: 'button', class: 'primary', onclick: act(async () => { await api('/loss', 'PUT', { state, note }); await render(); }) }, '保存する')),
      root];
  },

  async rules() {
    const r = await api('/rules');
    return [title('ルール設定'), await ExploitCard(), card('合格の条件 (バージョン ' + r.version + ')', h('ul', {}, r.conditions.map(c => h('li', {}, c))),
      me.admin ? form([field('画面の割合の下限 (%)', 'percent', { type: 'number', min: '50', max: '100', value: r.coverageMin })],
        '下限を保存', v => api('/admin/coverage-min', 'PUT', { percent: Number(v.percent) }))
        : h('p', { class: 'muted' }, '画面の割合の下限は、管理者が変えられます。')),
      card('必要な確認', table(['種類', '確認'], Object.entries(r.checks).map(([k, v]) => [
        { WEB: '画面', API: 'API', MCP: 'MCP', POSTGRES: 'Postgres', ICEBERG: 'Iceberg', IMAGE: 'イメージ', KAFKA: 'Kafka', OS: 'OS' }[k] || k, v.join('、')])))];
  },

  async schedules() {
    const [rows, targets] = await Promise.all([api('/schedules'), api('/targets')]);
    return [title('定期実行'), card(null, table(['対象', '内容', '頻度', '時刻', '登録', ''], rows.map(s => [s.target,
      { parts: 'コンポーネントの検査だけ', crawl: '巡回だけ' }[s.scope] || 'すべて',
      s.weekday ? '毎週 ' + WEEK[s.weekday] + '曜' : '毎日', s.time, s.created_by,
      button('削除', () => api('/schedules/' + s.id, 'DELETE'), 'danger')])),
      h('p', { class: 'muted' }, '予定の時刻から1時間以内に始められなければ、見送って通知します。'),
      h('p', { class: 'muted' }, 'コンポーネントの検査だけの回は、画面などの結果を前の回から使います。元の結果が7日以上前になると「判定できない」になります。'),
      h('p', { class: 'muted' }, '巡回だけの回は、画面の増減を通知します。合否も指摘も変えません。')),
      (me.admin || me.operator) && card('予定の追加', form([
        choose('対象', 'target', targets.filter(t => t.status === 'ACTIVE').map(t => [t.name, t.name])),
        choose('内容', 'scope', [['all', 'すべて'], ['parts', 'コンポーネントの検査だけ'], ['crawl', '巡回だけ']]),
        choose('頻度', 'weekday', [['', '毎日'], ...WEEK.slice(1).map((w, i) => [i + 1, '毎週 ' + w + '曜'])]),
        field('時刻', 'time', { type: 'time', required: true, value: '02:00' })], '追加する',
        v => api('/schedules', 'POST', { target: v.target, scope: v.scope, weekday: v.weekday ? Number(v.weekday) : null, time: v.time })))];
  },

  async admin(tab = 'rules') {
    // 影響シミュレーションとルール設定はだれでも開ける。ほかの項目は管理者だけ
    if (tab !== 'loss' && tab !== 'rules' && !me.admin) return [title('権限がありません')];
    const tabs = h('nav', { class: 'tabs', 'aria-label': '設定' }, [['rules', 'ルール設定'], ['loss', '影響シミュレーション'], ...(me.admin
      ? [['status', '状態'], ['approvals', '承認待ち'], ['sites', '担当サイト'], ['audit', '操作の記録'], ['notify', '通知先'], ['login', 'ログイン'], ['zap', 'ZAP の検査ルール'], ['reset', '初期化とダミー']] : [])]
      .map(([k, t]) => h('a', { href: '#admin/' + k, 'aria-current': k === tab ? 'page' : null }, t)));
    // どの項目も「設定」の見出し、タブ、中身の順。中身の見出しは一段下げる
    if (tab === 'loss' || tab === 'rules') {
      const [head, ...rest] = await pages[tab]();
      const h1 = head.querySelector('h1');
      h1.replaceWith(h('h2', {}, ...h1.childNodes));
      return [title('設定'), tabs, head, ...rest];
    }
    let body;
    if (tab === 'approvals') {
      const a = await api('/admin/approvals');
      const decide = (path, approve) => () => api(path, 'POST', { approve });
      body = [card('対象の登録', table(['対象', 'サイト', '申請', '設定', ''], a.targets.map(t => [t.name, t.site,
          t.requested_by, h('pre', {}, JSON.stringify(t.config, null, 2)), [
            button('承認', decide('/admin/targets/' + t.name, true), 'primary'),
            button('却下', decide('/admin/targets/' + t.name, false), 'danger')]]))),
        card('除外', table(['対象', '指摘', '理由', '期限', '申請', '状態', ''], a.exclusions.map(e => [e.target,
          [badge(e.severity), ' ', e.summary, ' ', e.location], e.reason, e.expires, e.requested_by, STATUS[e.status], [
            e.status === 'PENDING' && button('承認', decide('/admin/exclusions/' + e.id, true), 'primary'),
            button(e.status === 'PENDING' ? '却下' : '取り消す', decide('/admin/exclusions/' + e.id, false), 'danger')]])))];
    } else if (tab === 'sites') {
      const rows = await api('/admin/sites');
      body = [card('担当サイト', table(['利用者', 'サイト', ''], rows.map(s => [s.username, s.site, button('外す',
          () => api(`/admin/sites/${encodeURIComponent(s.username)}/${encodeURIComponent(s.site)}`, 'DELETE'), 'danger')]))),
        card('追加', form([field('利用者名', 'username', { required: true }), field('サイト', 'site', { required: true })],
          '追加する', v => api('/admin/sites', 'POST', v)))];
      body.push(await SiteSecretsCard());
    } else if (tab === 'audit') {
      const rows = await api('/admin/audit');
      body = [card('操作の記録', table(['日時', '利用者', '操作', '対象', '内容'],
        rows.map(x => [time(x.at), x.actor, x.action, x.target || '', x.detail || ''])))];
    } else if (tab === 'login') {
      const s = await api('/admin/login');
      const set = off => async () => { await api('/admin/login', 'POST', { off }); location.reload(); };
      body = [card('ログイン', h('p', {}, s.off ? 'ログインを外しています。この Mac でアクセスできる人やプログラムは、だれでも管理者として操作できます。'
          : 'ログインが必要です。'),
        s.available ? h('div', { class: 'actions' }, s.off ? button('ログインを有効にする', set(false), 'primary')
          : button('ログインを外す (手元の開発用)', set(true), 'danger'))
          : h('p', { class: 'muted' }, 'ログインを外せるのは、手元モードで 127.0.0.1 だけで動かしているときです。'))];
    } else if (tab === 'reset') {
      const s = await api('/admin/dummy');
      const add = kind => async () => { const names = await api('/admin/dummy', 'POST', { kind }); alert(translated(`${names.length}件のダミーを登録しました`)); };
      body = [
        s.dummy && card('ダミーを登録',
          h('p', { class: 'muted' }, '練習用の対象を登録し、所有確認の値をダミーに渡します。ダミーの起動は deploy/dummy.sh up で行います。'),
          h('div', { class: 'actions' }, button('Web のダミー', add('web')), button('データ基盤のダミー', add('data')),
            button('Kafka のダミー', add('kafka')), button('イメージのダミー', add('image')))),
        s.reset ? card('すべてを初期化',
          h('p', {}, '対象、診断の結果、指摘、除外、定期実行、通知、権限の表、データの経路を消します。元に戻せません。'),
          h('p', { class: 'muted' }, '操作の記録、担当サイト、ログインと影響シミュレーションの設定、ZAP のルールは残ります。'),
          form([field('確認のため「初期化する」と入力', 'confirm', { required: true })], '初期化する', async v => {
            await api('/admin/reset', 'POST', { confirm: v.confirm });
            location.hash = '#';
          })) : card('すべてを初期化', h('p', { class: 'muted' }, '初期化は、手元モードだけで使えます。'))];
    } else if (tab === 'zap') {
      let rules = [], problem = null;
      try { rules = await api('/admin/zap-rules'); } catch (e) { problem = e.message; }
      const old = rules.filter(r => r.behind);
      const update = async () => {
        const list = old.map(r => `${r.file} (${(r.size / 1e6).toFixed(1)} MB)`).join(', ');
        if (!confirm(translated(`github.com/zaproxy/zap-extensions から取得します: ${list}`))) return;
        await api('/admin/zap-rules', 'POST');
        reload();
      };
      body = [card('ZAP の検査ルール',
        h('p', { class: 'muted' }, '押した時だけ公式のリリースから取得し、大きさとハッシュ値が一覧と一致したものを、次の診断から使います。'),
        problem ? h('p', {}, problem) : table(['ルール', '今のバージョン', '公開バージョン', '状態'],
          rules.map(r => [r.name, r.installed || '', r.latest, r.behind ? '古い' : '最新'])),
        old.length ? h('div', { class: 'actions' }, button('最新のルールを取り込む', update, 'primary')) : null)];
    } else if (tab === 'notify') {
      const s = await api('/admin/status');
      body = [card('通知先', h('p', {}, s.webhook ? '外部の送り先 (YATA_WEBHOOK_URL) を設定しています。'
          : '外部の送り先は未設定です。画面の通知だけです。起動時の YATA_WEBHOOK_URL で指定します。'),
        h('div', { class: 'actions' }, button('通知を試す', () => api('/admin/notify-test', 'POST'))))];
    } else {
      const s = await api('/admin/status');
      const retentionCard = await RetentionCard();
      body = [card('緊急停止', h('p', {}, s.stopped ? '停止しています。新しい診断は始まりません。' : '停止していません。'),
          h('div', { class: 'actions' }, s.stopped
            ? button('停止を解除する', () => api('/admin/stop', 'POST', { stopped: false }).then(reload), 'primary')
            : button('緊急停止する', () => api('/admin/stop', 'POST', { stopped: true }).then(reload), 'danger'))), retentionCard,
        card('エンジンと情報の日付', table(['エンジン', 'バージョン', '情報の日付', '最後の実行'],
          s.engines.map(e => [e.engine, e.version, time(e.feed_date), time(e.last_used)]), 'まだ実行していません')),
        card('動かし方', table(['項目', '値'], [['モード', s.mode], ['ZAP のイメージ', s.zapImage]]))];
    }
    return [title('設定'), tabs, body];
  },
};

// 通知のベル。開いている間は未読の印を残し、閉じたら既読にする
const SEEN = 'yata.seen';
let notices = [];
function bellDraw() {
  const seen = Number(localStorage.getItem(SEEN) || 0);
  const unread = notices.filter(n => n.id > seen).length;
  const count = document.getElementById('bellCount');
  count.textContent = unread > 9 ? '9+' : unread;
  count.hidden = !unread;
  const list = document.getElementById('bellList');
  list.replaceChildren(...(notices.length ? notices.map(n => h('li', { class: n.id > seen ? 'unread' : null },
    h('a', { href: n.run_id ? '#runs/' + n.run_id : '#results' }, n.message, h('span', { class: 'muted' }, time(n.at)))))
    : [h('li', { class: 'muted' }, '通知はありません。')]));
  translate(list);
}
function bellStart() {
  const bell = document.getElementById('bell');
  const panel = document.getElementById('bellPanel');
  const open = show => { panel.hidden = !show; bell.setAttribute('aria-expanded', String(show)); };
  const close = () => {
    if (panel.hidden) return;
    open(false);
    if (notices.length) localStorage.setItem(SEEN, notices[0].id);
    bellDraw();
  };
  bell.onclick = () => panel.hidden ? open(true) : close();
  document.addEventListener('click', e => { if (!e.target.closest('.bellWrap') || e.target.closest('#bellList a')) close(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
  const tick = () => api('/notifications').then(n => { notices = n; bellDraw(); }).catch(() => {})
    .finally(() => setTimeout(tick, 15000));
  tick();
}

async function reload() {
  me = await api('/me');
  const banner = document.getElementById('banner');
  banner.textContent = (me.loginOff ? 'ログインを外しています (手元の開発用)。 ' : '') + (me.stopped ? '緊急停止中です。 ' : '') + (me.mode === 'local' ? '手元モードです。結果は参考扱いです。' : '');
  banner.hidden = !banner.textContent;
  translate(banner);
}

async function render() {
  clearTimeout(timer);
  const [page, ...args] = (location.hash.slice(1) || 'targets').split('/');
  try {
    if (!me) {
      await reload();
      const logout = document.getElementById('logout');
      logout.hidden = me.loginOff;
      logout.title = 'ログアウト: ' + me.name + (me.admin ? ' (管理者)' : me.operator ? ' (診断担当)' : ' (閲覧者)');
      translate(document.querySelector('header'));
      bellStart();
    }
    const content = await (pages[page] || pages.targets)(...args.map(decodeURIComponent));
    view.replaceChildren(...content.flat().filter(Boolean));
    translate(view);
    for (const a of document.querySelectorAll('header nav > a, header nav a.gear')) {
      a.getAttribute('href').split('/')[0] === '#' + page ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
    }
  } catch (e) {
    say(e.message);
  }
}

addEventListener('hashchange', () => { say(''); render(); });
render();

// 保持期間を過ぎた記録の削除。初期値はオフで、件数を見てから手で実行する
const RetentionCard = async () => {
  const r = await api('/admin/retention');
  const total = r.items.reduce((n, i) => n + i.count, 0);
  return card('保持期間を過ぎた記録の削除',
    h('p', { class: 'muted' }, '初期値では自動では消しません。対象ごとの最新の1回分と、操作の記録は残します。消した記録は元に戻せません。'),
    table(['記録', '保持期間', '今消える件数'], r.items.map(i => [i.label, i.period, i.count])),
    h('div', { class: 'actions' },
      r.enabled && total > 0 && button('削除を実行する', async () => {
        if (confirm(translated('表示した件数の記録を削除します。元に戻せません。'))) await api('/admin/retention', 'POST');
      }, 'danger'),
      button(r.enabled ? '削除を使わない' : '削除を使えるようにする',
        () => api('/admin/retention', 'PUT', { enabled: !r.enabled })),
      r.enabled && button(r.auto ? '自動の削除をやめる' : '毎日自動で削除する', async () => {
        if (!r.auto && !confirm(translated('毎日、保持期間を過ぎた記録を自動で削除します。元に戻せません。'))) return;
        await api('/admin/retention', 'PUT', { enabled: true, auto: !r.auto });
      })));
};

// サイトごとに使える秘密の値の名前。値は扱わない
const SiteSecretsCard = async () => {
  const rows = await api('/admin/site-secrets');
  const split = text => text.split(/[\s,]+/).filter(Boolean);
  const edit = s => {
    const box = h('textarea', { rows: '3', 'aria-label': s.site }, s.allowed.join('\n'));
    const missing = s.used.filter(n => !s.allowed.includes(n));
    return [s.site, box, missing.join(', ') || '-',
      button('保存する', () => api('/admin/site-secrets', 'PUT', { site: s.site, names: split(box.value) }), 'primary')];
  };
  return card('サイトで使える秘密の値の名前',
    h('p', { class: 'muted' }, 'ここに割り当てた名前だけを、そのサイトの対象の設定に指定できます。1行に1つ書きます。値は保存しません。'),
    table(['サイト', '使える名前', '使っていて未割り当て', ''], rows.map(edit)),
    form([field('サイト', 'site', { required: true }), field('使える名前 (空白かカンマで区切る)', 'names', { required: true })],
      '追加する', v => api('/admin/site-secrets', 'PUT', { site: v.site, names: split(v.names) })));
};

// この回のコンポーネントの指摘を、コンポーネント (バージョン) ごとに1行にまとめる。コンポーネントの指摘がない回には出さない
const libraryCard = async r => {
  const rows = r.findings.filter(f => ['trivy', 'rhacs', 'deps'].includes(f.engine) && f.diff !== 'resolved')
    .map(f => ({ ...f.finding.evidence, severity: f.finding.severity, due: f.record && f.record.due }))
    .filter(c => c.component);
  // 画面が読み込んでいる弱点のある JavaScript コンポーネント。バージョンは場所のファイル名から読む
  const web = r.findings.filter(f => f.finding.checkId === 'WEB-JS-LIB' && f.diff !== 'resolved').map(f => {
    const path = f.finding.location.replace(/^web:\/\//, '');
    const lib = Logic.jsLibrary(path);
    return { component: lib.name, installed: lib.version, severity: f.finding.severity, due: f.record && f.record.due,
      screen: path };
  });
  rows.push(...web);
  if (!rows.length) return null;
  // この回で調べた画面の数
  const screens = new Set((r.results || []).flatMap(x => x.scope || []).filter(s => s.startsWith('screen:'))).size;
  const saved = await api('/loss');
  // 影響シミュレーションの保存した入力値で試算する。保存がなければ初期値
  const state = saved.state || Loss.initial();
  // 参考値がある CVE だけ試算する。インターネットから届くかは、保存した選択を使う
  const estimate = list => {
    const hits = Loss.LIBRARIES.filter(l => list.some(c => c.cve === l[1])).map(([, , , , , , flags, reachable]) => {
      const on = [...flags, ...(reachable && state.conditions.net.on ? ['net'] : [])];
      return Loss.calc(state, 1, on.reduce((a, k) => a + Number(state.conditions[k].points || 0), 0));
    }).sort((a, b) => b.pu - a.pu);
    return hits.length ? [Loss.percent(hits[0].pu), ' / ', h('b', { class: hits[0].net >= 0 ? 'gain' : 'lose' }, Loss.signed(hits[0].net))] : '-';
  };
  const order = ['HIGH', 'MEDIUM', 'LOW'];
  const groups = new Map();
  for (const c of rows) {
    const key = JSON.stringify([c.component, c.installed]);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(c);
  }
  // 同じコンポーネントを、イメージと依存ファイルの両方で調べると、同じ CVE が2回出る。1つにし、依存の情報がある方を残す
  const unique = list => [...list.reduce((m, c) => {
    const key = c.cve || c.screen;
    return m.has(key) && !c.relation ? m : m.set(key, c);
  }, new Map()).values()];
  // 画面の診断との関連。画面で見つけたものは「確認」、CVE の性質から推すものは「可能性」
  const screenLink = list => {
    const seen = list.map(c => c.screen).filter(Boolean);
    if (seen.length) return h('span', { title: seen.join('、') }, h('b', {}, '画面で確認'),
      h('span', { class: 'muted' }, ` ${seen[0]}${seen.length > 1 ? ' ほか' : ''}`));
    const hits = screens ? Logic.fromInput(list.map(c => c.cve)) : [];
    if (!hits.length) return '-';
    return h('span', { title: hits.map(x => `${x.cve}: ${translated(x.how)}`).join('\n') }, h('b', { class: 'maybe' }, '可能性'),
      h('span', { class: 'muted' }, ' ', hits[0].how));
  };
  const dependency = list => {
    if (list.every(x => x.screen)) return '画面で読み込み';
    const c = list.find(x => x.relation === 'direct') || list.find(x => x.relation === 'indirect') || list.find(x => x.relation);
    if (!c) return h('span', { class: 'muted' }, '不明');
    const label = { direct: '直接', indirect: '間接', os: 'OS のコンポーネント' }[c.relation];
    if (!c.via) return label;
    const [first, ...rest] = c.via.split(', ');
    return h('span', { class: 'one-line', title: c.via }, label,
      h('span', { class: 'muted' }, ` ← ${first.split(':').pop()}${rest.length ? ` ほか` : ''}`));
  };
  const parts = [...groups.values()].map(unique).map(list => ({ list, first: list[0],
    level: Math.min(...list.map(c => order.indexOf(c.severity))),
    count: order.map(s => list.filter(c => c.severity === s).length),
    fixed: [...new Set(list.map(c => c.fixed).filter(Boolean))],
    unfixed: list.filter(c => !c.fixed).length,
    due: list.map(c => c.due).filter(Boolean).sort()[0] }))
    .sort((a, b) => a.level - b.level || b.count[0] - a.count[0] || b.list.length - a.list.length);
  const ids = list => { const all = list.map(c => c.cve).filter(Boolean); return all.length ? h('span', { class: 'one-line' }, cveRef(all[0]), all.length > 1 ? h('span', { class: 'muted', title: all.slice(1).join('、') }, ` ほか ${all.length - 1}件`) : null) : '-'; };
  // 直ったバージョンは1行にまとめ、元の一覧は開いて見る
  const upgrade = p => {
    const to = Logic.upgradeTo(p.first.installed, p.fixed);
    if (!to) return h('span', { class: 'muted' }, p.list.every(c => c.screen) ? '新しいバージョンを確かめてください' : 'まだありません');
    return h('div', { class: 'fix-to' }, h('b', {}, `${to} 以上で解消`),
      p.unfixed && !p.list.every(c => c.screen) ? h('span', { class: 'muted' }, `ほか ${p.unfixed}件は直ったバージョンなし`) : null,
      p.fixed.length > 1 ? h('details', {}, h('summary', {}, `バージョンの一覧 (${p.fixed.length})`), h('div', {}, p.fixed.join('、'))) : null);
  };
  // 横にスクロールせずに読めるように、コンポーネントの欄に依存と画面との関連を、バージョンの欄に直ったバージョンをまとめる
  const part = p => {
    const [artifact, group] = p.first.component.split(':').reverse();
    const link = screenLink(p.list);
    return h('div', { class: 'part' }, h('b', { title: p.first.component }, artifact),
      h('div', { class: 'sub' }, group ? h('span', { class: 'muted' }, group) : null, dependency(p.list)),
      link === '-' ? null : h('div', { class: 'sub' }, link));
  };
  const versions = p => h('div', { class: 'part' }, h('span', {}, p.first.installed || '-'), upgrade(p));
  const counts = p => h('span', { class: 'counts' }, [['t-bad', '高'], ['t-warn', '中'], ['t-low', '低']]
    .map(([tone, name], i) => p.count[i] ? h('span', { class: tone }, h('span', {}, name), ` ${p.count[i]}`) : null));
  return card('コンポーネント', h('div', { class: 'findings-wide libraries' }, table(['重要度', 'コンポーネント', 'バージョン', '件数', 'CVE / 期限', '年間確率 / 損益'],
    parts.map(p => [badge(order[p.level]), part(p), versions(p), counts(p),
      h('div', { class: 'part' }, ids(p.list), h('span', { class: 'muted' }, p.due || '-')), estimate(p.list)]))),
    h('p', { class: 'muted' }, '年間確率と損益は、参考値がある CVE だけに表示します。その脆弱性が1つ残っていた場合の試算です。'),
    h('p', { class: 'muted' }, '「画面との関連」の「可能性」は、CVE の性質から推したものです。攻撃はしないので、実際に画面から届くかは確かめていません。表示がないコンポーネントが安全とは限りません。'),
    h('p', { class: 'muted' }, '間接のコンポーネントは、← の右にある親のコンポーネントを上げるか、バージョンを固定して直します。イメージの中の jar は依存の関係が分からないため、依存ファイルに pom.xml やロックファイルを登録すると表示できます。'));
};

// 依存関係のファイル (ロックファイル、SBOM) と VEX の登録。次の診断から使う
const filesCard = async name => {
  const box = Editor.tabs({ ...await dependencyCard(name), ...await Imports(name) }, 'files.tab');
  box.prepend(h('h2', {}, '診断に足すファイルと結果'));
  return box;
};

const dependencyCard = async name => {
  const saved = await api(`/admin/targets/${name}/dependencies`);
  const upload = (label, accept, path) => h('label', {}, label, h('input', { type: 'file', accept, onchange: act(async e => {
    const file = e.target.files[0];
    if (!file) return;
    await api(`/admin/targets/${name}/${path}`, 'PUT', { name: file.name, content: await file.text() });
    await render();
  }) }));
  const remove = path => button('登録を消す', async () => { await api(`/admin/targets/${name}/${path}`, 'DELETE'); await render(); }, 'danger');
  const panel = (help, state, label, accept, path, registered) => h('div', {}, h('p', { class: 'muted' }, help),
    h('p', {}, state), upload(label, accept, path), registered && h('div', { class: 'actions' }, remove(path)));
  const none = text => h('span', { class: 'muted' }, text);
  return {
    依存ファイル: panel('pom.xml、package-lock.json、requirements.txt などのロックファイルか、SBOM (.cdx.json、.spdx.json) を登録すると、次の診断で脆弱性を調べます。requirements.txt は書いてあるコンポーネントだけで、間接の依存は分かりません。',
      saved.files.length ? saved.files.join('、') : none('まだありません'), 'ファイルを足す', '.xml,.json,.txt,.lock,.lockfile,.mod,.yaml', 'dependencies', saved.files.length > 0),
    VEX: panel('VEX で「影響なし」などと申告された脆弱性は、指摘から外し、外した件数を確認の一覧に出します。',
      saved.vex ? 'VEX を登録しています' : none('VEX はありません'), 'VEX を登録する', '.json', 'vex', saved.vex),
    'API の仕様': panel('検証環境の画面の対象は、OpenAPI (JSON) を登録すると、参照 (GET) の API を境界の値や型の違う値で呼びます。「API の試験」に役割があれば、最初の役割でログインします。',
      saved.openapi ? 'API の仕様を登録しています' : none('API の仕様はありません'), 'API の仕様を登録する', '.json', 'openapi', saved.openapi)
  };
};

// 悪用が確認された脆弱性 (KEV) と EPSS のファイルを読み込む。Yata は外から取得しない
const ExploitCard = async () => {
  const saved = await api('/exploit');
  const row = (kind, label, accept) => h('div', {}, h('h3', {}, label),
    h('p', { class: 'muted' }, saved[kind] ? `読み込み済み: ${saved[kind].n} 件 (${saved[kind].date})` : '未読み込み'),
    me.admin && h('input', { type: 'file', accept, 'aria-label': label, onchange: act(async e => {
      const file = e.target.files[0];
      if (file) await api('/exploit/' + kind, 'PUT', { content: await file.text() });
    }) }));
  return card('悪用の情報の照合',
    h('p', { class: 'muted' }, '配布元からファイルを取得して読み込むと、診断レポートの CVE に「悪用確認」と EPSS を出します。合否には使いません。'),
    row('kev', 'CISA KEV (known_exploited_vulnerabilities.json)', '.json'), row('epss', 'FIRST EPSS (展開した CSV)', '.csv'));
};
