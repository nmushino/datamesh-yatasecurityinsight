'use strict';
// 第2バージョンの画面: ダッシュボードと試験 (権限の比較、個人情報の到達、検知、OpenAPI との照合)
const testTabs = tab => h('div', { class: 'tabs' }, [['authz', '権限の比較'], ['api', 'API の試験'], ['reach', '個人情報の到達試験'],
  ['detection', '検知の試験'], ['openapi', 'OpenAPI との照合'], ['paths', 'データの経路'], ['impact', '影響シミュレーション']].map(([k, t]) =>
  h('a', { href: '#tests/' + k, class: k === tab ? 'on' : null, 'aria-current': k === tab ? 'page' : null }, t)));

pages.dashboard = async () => {
  const [targets, runs, parts, packages] = await Promise.all([api('/targets'), api('/runs'), api('/components'), api('/libraries')]);
  const latest = targets.filter(t => t.counts);
  const total = level => latest.reduce((n, t) => n + t.counts[level], 0);
  const tile = (label, value, cls) => h('span', { class: cls }, label, h('b', {}, value));
  // 対象ごとに、直近15回の「高」「中」「低」を古い順に棒で示す
  const trend = name => {
    const list = runs.filter(r => r.target === name).slice(0, 15).reverse();
    const max = Math.max(1, ...list.map(r => r.counts.HIGH + r.counts.MEDIUM + r.counts.LOW));
    const svg = (tag, attrs, ...inner) => {
      const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
      for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
      e.append(...inner);
      return e;
    };
    return svg('svg', { class: 'trend', width: 210, height: 40, role: 'img', 'aria-label': 'セキュリティリスクの推移' }, ...list.flatMap((r, i) => {
      const tip = () => svg('title', {}, `${time(r.evaluated_at)} 高 ${r.counts.HIGH} / 中 ${r.counts.MEDIUM} / 低 ${r.counts.LOW}`);
      // 下から高、中、低の順に積む
      let y = 40;
      return [['h', r.counts.HIGH], ['m', r.counts.MEDIUM], ['l', r.counts.LOW]].map(([cls, n]) => {
        const height = n / max * 38;
        y -= height;
        return svg('rect', { class: cls, x: i * 14, y, width: 11, height }, tip());
      });
    }));
  };
  // 円グラフ。名前と件数は凡例に書くので、色が見分けられなくても分かる
  const donut = (label, parts) => {
    const svg = (tag, attrs, ...inner) => {
      const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
      for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
      e.append(...inner);
      return e;
    };
    const sum = parts.reduce((n, p) => n + p[1], 0) || 1;
    const shown = parts.filter(p => p[1]).length;
    // 半円のゲージ。pathLength を 100 にして、長さを割合で指定する
    const half = (tone, extra) => svg('path', { class: tone, d: 'M10 60A50 50 0 0 1 110 60', pathLength: 100, ...extra });
    let used = 0;
    const arcs = parts.filter(p => p[1]).map(([name, n, tone]) => {
      const length = n / sum * 100, drawn = shown > 1 ? Math.max(length - 0.8, 0.6) : length;
      const arc = half('arc ' + tone, { 'stroke-dasharray': `${drawn} 100`, 'stroke-dashoffset': -used });
      arc.append(svg('title', {}, `${translated(name)} ${n} (${Math.round(length)}%)`));
      used += length;
      return arc;
    });
    // 中央には、最初の区分 (いちばん注意する状態) の割合を出す
    const [first, count, tone] = parts[0];
    return card(label, h('div', { class: 'gauge' }, svg('svg', { viewBox: '0 0 120 68', role: 'img', 'aria-label': label },
      half('track', {}), ...arcs,
      svg('text', { class: 'share ' + tone, x: 60, y: 52 }, `${Math.round(count / sum * 100)}%`),
      svg('text', { class: 'caption', x: 60, y: 64 }, translated(first))),
      h('ul', {}, parts.map(([name, n, tone]) => h('li', { class: tone + (n ? '' : ' zero') }, h('span', {}, name), h('b', {}, n))))));
  };
  const outcomes = (name, test, tone) => [name, targets.filter(test).length, tone];
  const judged = tone => t => t.outcome && toneOf(t.outcome) === tone;
  const worst = t => !t.counts ? null : t.counts.HIGH ? 'HIGH' : t.counts.MEDIUM ? 'MEDIUM' : t.counts.LOW ? 'LOW' : 'NONE';
  // 診断していないか、7日以上たった対象を、古い順に並べる
  const STALE_DAYS = 7;
  const days = t => Math.floor((Date.now() - new Date(t.evaluated_at)) / 86400000);
  const stale = targets.filter(t => t.status === 'ACTIVE' && (!t.run_id || days(t) >= STALE_DAYS))
    .sort((a, b) => (a.run_id ? new Date(a.evaluated_at) : 0) - (b.run_id ? new Date(b.evaluated_at) : 0));
  const overview = h('div', { class: 'overview' },
    donut('合否の割合', [outcomes('問題あり', judged('bad'), 't-bad'), outcomes('判定できない', judged('unknown'), 't-warn'),
      outcomes('問題なし', judged('good'), 't-good'), outcomes('未診断', t => !t.run_id, 't-none')]),
    donut('最も重い指摘', [outcomes('高', t => worst(t) === 'HIGH', 't-bad'), outcomes('中', t => worst(t) === 'MEDIUM', 't-warn'),
      outcomes('低', t => worst(t) === 'LOW', 't-low'), outcomes('指摘なし', t => worst(t) === 'NONE', 't-good'),
      outcomes('未診断', t => !t.run_id, 't-none')]),
    card('診断が必要な対象', stale.length === 0 ? h('p', { class: 'muted' }, '未診断と、7日以上診断していない対象はありません')
      : h('ul', { class: 'stale' }, stale.slice(0, 6).map(t => h('li', {}, link('#target/' + t.name, t.name),
        t.run_id ? h('span', {}, `${days(t)}日前`) : h('span', {}, '未診断')))),
    stale.length > 6 && h('p', { class: 'muted' }, `ほかに ${stale.length - 6} 件`)));
  // 最新の回を、その前の最大5回の平均と比べる。調べられなかった回 (判定できない) は、減ったように見えるので使わない
  const direction = name => {
    const scores = runs.filter(r => r.target === name && toneOf(r.outcome) !== 'unknown').slice(0, 6)
      .map(r => r.counts.HIGH * 10 + r.counts.MEDIUM * 3 + r.counts.LOW);
    if (scores.length < 2) return h('span', { class: 'muted' }, '-');
    const [now, ...before] = scores;
    const base = before.reduce((a, b) => a + b, 0) / before.length;
    const [cls, arrow, word] = now > base * 1.1 ? ['up', '↗', '増加'] : now < base * 0.9 ? ['down', '↘', '減少'] : ['flat', '→', '維持'];
    return h('span', { class: 'direction ' + cls }, h('b', { 'aria-hidden': 'true' }, arrow), h('span', {}, word));
  };
  // CVE があるコンポーネントだけを、高の多い順に出す
  const libraries = Logic.libraries(packages, parts).filter(l => l.cves.length)
    .sort((a, b) => b.high - a.high || b.cves.length - a.cves.length || a.name.localeCompare(b.name));
  const cves = list => list.length === 0 ? '-' : h('details', {}, h('summary', {}, `${list.length} 件`),
    h('div', { class: 'cves' }, list.map(id => id.startsWith('CVE-')
      ? h('a', { href: 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(id), target: '_blank', rel: 'noopener noreferrer' }, id) : h('span', {}, id))));
  return [title('ダッシュボード'),
    card('最新の診断の合計', h('div', { class: 'counts' }, tile('対象', targets.length), tile('高', total('HIGH'), total('HIGH') ? 'nHIGH' : null),
      tile('中', total('MEDIUM'), total('MEDIUM') ? 'nMEDIUM' : null), tile('低', total('LOW')),
      tile('問題のあるコンポーネント', new Set(parts.map(p => p.target + '/' + p.component)).size))),
    overview,
    h('div', { class: 'side-by-side' },
  card('診断対象一覧', table(['対象', '最後の判定', '指摘', 'セキュリティリスクの推移 (直近15回)', '最近の傾向'], [...latest].sort((a, b) =>
      new Date(b.evaluated_at) - new Date(a.evaluated_at)).map(t => [link('#target/' + t.name, t.name),
      link('#runs/' + t.run_id, verdictBadge(t.outcome)), counts(t.counts), trend(t.name), direction(t.name)]), '診断の結果がまだありません')),
      card('共通コンポーネント', table(['コンポーネント', 'CVE'],
        libraries.slice(0, 20).map(l => [h('span', {}, l.name, h('small', { class: 'muted' }, l.versions.join(', '))), cves(l.cves)]),
        'CVE のあるコンポーネントはありません'),
      libraries.length > 20 && h('p', { class: 'muted' }, `ほかに ${libraries.length - 20} 件`)))];
};

// 期待どおりは ○、違えば ×。何が起きたかは、重ねると出る
const resultMark = (cls, ok, text) => h('span', { class: 's mark ' + cls, role: 'img', title: translated(text),
  'aria-label': translated(text) }, ok ? '○' : '×');

// 応答の弱点は API ごとにまとめ、重いものから並べる
function weaknessList(issues, kinds) {
  if (!issues.length) return h('p', { class: 'muted' }, '弱点は見つかっていません');
  const order = ['HIGH', 'MEDIUM', 'LOW'];
  const rank = list => order.findIndex(level => list.some(i => kinds[i.kind][0] === level));
  const paths = [...new Set(issues.map(i => i.path))].map(path => [path, issues.filter(i => i.path === path)])
    .sort((a, b) => rank(a[1]) - rank(b[1]));
  return h('div', { class: 'weak' }, paths.map(([path, list]) => h('div', { class: 'weak-api' },
    h('h3', {}, h('code', {}, path), h('span', { class: 'muted' }, `${list.length}件`)),
    h('ul', {}, list.sort((a, b) => order.indexOf(kinds[a.kind][0]) - order.indexOf(kinds[b.kind][0])).map(i => {
      const [level, text] = kinds[i.kind];
      return h('li', {}, h('span', { class: 's ' + level }, SEVERITY[level]), h('span', {}, text),
        h('span', { class: 'roles' }, i.roles.map(r => h('span', {}, translated(r)))));
    })))));
}

const testPages = {
  async authz() {
    const targets = (await api('/targets')).filter(t => t.status === 'ACTIVE');
    const name = sessionStorage.getItem('authz.target') || (targets[0] && targets[0].name);
    const picker = h('select', { 'aria-label': '対象', onchange: e => { sessionStorage.setItem('authz.target', e.target.value); render(); } },
      targets.map(t => h('option', { value: t.name, selected: t.name === name ? true : null }, t.name)));
    if (!name) return [card(null, h('p', { class: 'muted' }, '対象がありません'))];
    const saved = await api('/authz/' + encodeURIComponent(name));
    const plan = saved.plan || { loginPath: '/login', roles: [], pages: [] };
    const result = saved.result;
    const names = ['未ログイン', ...plan.roles.map(r => r.name)];
    const cell = (p, role) => {
      const r = result && result.cells.find(c => c.path === p.path && c.role === role);
      const should = role !== '未ログイン' && p.allow.includes(role);
      if (!r) return h('span', { class: 'muted' }, should ? '見えてよい' : '見えない');
      if (r.status === 'error') return h('span', { class: 's NONE' }, '試せません');
      const seen = r.status === 'seen';
      const cls = seen === should ? 'OK' : seen ? 'HIGH' : 'MEDIUM';
      return resultMark(cls, seen === should, seen === should ? (seen ? '見える (期待どおり)' : '見えない (期待どおり)')
        : seen ? '見えてはいけないのに見えた' : '見えるはずが見えない');
    };
    const edit = h('textarea', { rows: '12', 'aria-label': '期待する権限 (JSON)' }, JSON.stringify(plan, null, 2));
    return [card('対象', picker, result && h('p', { class: 'muted' }, `最後に試した時刻 ${time(result.at)} (${result.by})`),
        me.admin && h('div', { class: 'actions' }, button('試す (参照だけ)', async () => { await api(`/authz/${name}/run`, 'POST'); }, 'primary'))),
      card('画面と役割', h('p', { class: 'muted' }, '○ は期待どおり、× は期待と違います。赤い × は見えてはいけないのに見えた、オレンジの × は見えるはずが見えない。記録するのは見えたかどうかだけです。合否と指摘の件数にはまだ入りません。'),
        h('div', { class: 'matrix left' }, table(['画面', ...names], plan.pages.map(p => [p.path, ...names.map(n => cell(p, n))]), '期待する権限がまだありません'))),
      me.admin ? card('期待する権限', h('p', { class: 'muted' }, 'roles の利用者名とパスワードは、YATA_SECRET_ で始まる環境変数の名前で指定します。値は保存しません。検証環境の対象だけで試せます。'),
        edit, h('div', { class: 'actions' }, button('保存する', async () => { await api('/admin/authz/' + name, 'PUT', JSON.parse(edit.value)); }, 'primary'))) : null];
  },

  async api() {
    const targets = (await api('/targets')).filter(t => t.status === 'ACTIVE');
    const name = sessionStorage.getItem('authz.target') || (targets[0] && targets[0].name);
    if (!name) return [card(null, h('p', { class: 'muted' }, '対象がありません'))];
    const picker = h('select', { 'aria-label': '対象', onchange: e => { sessionStorage.setItem('authz.target', e.target.value); render(); } },
      targets.map(t => h('option', { value: t.name, selected: t.name === name ? true : null }, t.name)));
    const saved = await api('/apitest/' + encodeURIComponent(name));
    const plan = saved.plan || { loginPath: '/login', roles: [], apis: [] };
    const result = saved.result;
    const names = ['未ログイン', ...plan.roles.map(r => r.name)];
    // 管理者は、ますのチェックで「呼べてよい」を変えられる。下の欄に反映し、「保存する」で使う
    const allow = (a, role) => me.admin && h('label', { class: 'pick' }, h('input', { type: 'checkbox', checked: a.allow.includes(role),
      onchange: e => {
        const now = JSON.parse(edit.value);
        const api = now.apis.find(x => x.path === a.path);
        if (!api) return;
        api.allow = e.target.checked ? [...new Set([...api.allow, role])] : api.allow.filter(x => x !== role);
        edit.value = JSON.stringify(now, null, 2);
        say(translated('下の「保存する」で保存します'));
      } }), translated('呼べてよい'));
    const cell = (a, role) => h('div', {}, allow(a, role), verdict(a, role));
    const verdict = (a, role) => {
      const r = result && result.cells.find(c => c.path === a.path && c.role === role);
      const should = a.allow.includes(role);
      if (!r) return h('span', { class: 'muted' }, should ? '呼べてよい' : '呼べない');
      if (!['seen', 'hidden'].includes(r.status)) return h('span', { class: 's NONE' }, '試せません');
      const ok = (r.status === 'seen') === should;
      return resultMark(ok ? 'OK' : should ? 'MEDIUM' : 'HIGH', ok,
        ok ? (should ? '呼べる (期待どおり)' : '呼べない (期待どおり)') : should ? '呼べるはずが呼べない' : '呼べてはいけないのに呼べた');
    };
    const KINDS = { cors: ['HIGH', '他のサイトからの読み取りを許可している'], pii: ['MEDIUM', '個人情報らしい値を返す (必要か確かめる)'],
      error: ['MEDIUM', 'エラーに内部の情報が出る'], cache: ['LOW', 'ログイン後の応答が保存される'], nosniff: ['LOW', '種類の推測を止める指定がない'] };
    const edit = h('textarea', { rows: '14', 'aria-label': '確認する API (JSON)' }, JSON.stringify(plan, null, 2));
    // OpenAPI の参照 (GET) の API を、入力欄に足す。{id} などがあるものは、実際の値が要るので足さない
    const spec = h('input', { type: 'file', accept: '.json,application/json', 'aria-label': 'OpenAPI (JSON)', onchange: act(async () => {
      if (!spec.files.length) return;
      const now = JSON.parse(edit.value);
      const paths = Logic.definedApis(JSON.parse(await spec.files[0].text())).filter(d => d.method === 'GET' && !d.path.includes('{'))
        .map(d => d.path).filter(p => !now.apis.some(a => a.path === p));
      now.apis.push(...paths.map(path => ({ path, allow: [] })));
      edit.value = JSON.stringify(now, null, 2);
    }, false) });
    return [card('対象', picker, result && h('p', { class: 'muted' }, `最後に試した時刻 ${time(result.at)} (${result.by})`),
        me.admin && h('div', { class: 'actions' }, button('試す (参照だけ)', async () => { await api(`/apitest/${name}/run`, 'POST'); }, 'primary'))),
      card('API と役割', h('p', { class: 'muted' }, '参照 (GET) だけで呼び、呼べたかどうかを期待と比べます。この対象を「診断」すると同じ試験も行い、指摘と判定に入ります。「試す」の結果は、このタブに出るだけです。'),
        h('div', { class: 'matrix left' }, table(['API', ...names], plan.apis.map(a => [a.path, ...names.map(n => cell(a, n))]), '確認する API がまだありません'))),
      result && card('応答の弱点', weaknessList(result.issues, KINDS)),
      me.admin ? card('確認する API', h('p', { class: 'muted' }, 'allow には呼べてよい役割の名前を書きます (未ログインも書けます)。利用者名、パスワード、トークンは、YATA_SECRET_ で始まる環境変数の名前で指定します。参照で値が変わる API は入れないでください。「診断」の時の追加の確認は、loginLimit (ログインの失敗の制限)、rateLimit (呼び出しの制限)、logout (ログアウト後のセッション) に書きます。loginLimit には、ロックされてもよい試験用の利用者名を使います。'),
        h('label', {}, 'OpenAPI から足す (JSON)', spec), h('div', { class: 'gap' }, edit),
        h('div', { class: 'actions' }, button('保存する', async () => { await api('/admin/apitest/' + name, 'PUT', JSON.parse(edit.value)); }, 'primary'))) : null];
  },

  async reach() {
    const runs = await api('/runs');
    // 置き場所ごとの確認の名前。結果は、対象ごとに最新の診断のもの
    const places = [['Kafka', 'KAFKA-PII-REACH', 'おとりデータで試します (Kafka の診断)'],
      ['Postgres', 'PG-PII-REACH', '許可外の利用者が読めるかを試します (Postgres の診断。中身は読みません)'],
      ['Iceberg', 'ICEBERG-PII-REACH', '許可外の利用者が読めるかを試します (Iceberg の診断。データは読みません)']];
    const seen = new Set();
    const cards = [];
    for (const r of runs) {
      if (seen.has(r.target)) continue;
      seen.add(r.target);
      const run = await api('/runs/' + r.id);
      for (const [place, id] of places) {
        const check = run.verdict.checks.find(c => c.id === id);
        if (!check) continue;
        const found = run.findings.filter(f => f.diff !== 'resolved' && f.finding.checkId === id);
        cards.push(card(`${r.target} (${place})`, h('p', {}, link('#runs/' + r.id, time(r.evaluated_at)), '　',
          h('span', { class: 's ' + (check.status === 'PASSED' ? 'OK' : check.status === 'FAILED' ? 'HIGH' : 'NONE') },
            check.status === 'PASSED' ? '許可外からは見えない' : check.status === 'FAILED' ? '許可外から見えた' : '試せていない')),
        table(['場所', '立場'], found.map(f => [f.finding.location, f.finding.evidence.principal || '-']), '漏れる経路は見つかっていません')));
      }
    }
    return [card('配置先ごとの状態', table(['配置先', '配置先ごとの判断方法'], places.map(([place, , how]) => [place, how]))),
      cards.length ? cards : card(null, h('p', { class: 'muted' }, '到達試験の結果がありません。Kafka、Postgres、Iceberg の対象を診断すると出ます。'))];
  },

  async detection() {
    const saved = await api('/detection');
    const actions = ['短時間に多くの URL を開く', '権限のない画面を次々に試す', 'ログインの失敗を繰り返す', 'コンテナの中でネットワークを調べる',
      '普段読まないトピックを読む', '普段読まない表を読む', 'おとりデータを読む'];
    const state = saved.state || { alert: 10, respond: 30, rows: actions.map(() => ({ start: '', alerted: '', responded: '' })) };
    const judge = row => Logic.detection(row, state.alert, state.respond);
    const input = (row, key, label) => h('input', { type: 'datetime-local', value: row[key], 'aria-label': label,
      onchange: e => { row[key] = e.target.value; draw(); } });
    const out = h('div', {});
    // 画面とログインで済む3つは、ボタンで起こせる
    const probes = ['urls', 'forbidden', 'login'];
    const targets = me.admin ? (await api('/targets')).filter(t => t.status === 'ACTIVE' && t.environment === '検証') : [];
    const picker = h('select', { 'aria-label': '試す対象', onchange: e => sessionStorage.setItem('detection.target', e.target.value) },
      targets.map(t => h('option', { value: t.name, selected: t.name === sessionStorage.getItem('detection.target') ? true : null }, t.name)));
    const local = iso => { const d = new Date(iso); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); };
    const probe = i => h('button', { type: 'button', onclick: async e => {
      if (!confirm(translated(`${picker.value} で「${actions[i]}」を実際に起こします。監視の担当者に伝えましたか。`))) return;
      e.target.disabled = true;
      say(translated('試しています'));
      try {
        const done = await api('/detection/probe', 'POST', { target: picker.value, action: probes[i] });
        state.rows[i] = { start: local(done.started), alerted: '', responded: '' };
        await api('/detection', 'PUT', { state });
        await render();
        say(translated(done.summary));
      } catch (error) { e.target.disabled = false; say(error.message); }
    } }, '試す');
    const draw = () => out.replaceChildren(table(['探る動き', '試した時刻', '警告の時刻', '対応を始めた時刻', '判定'],
      actions.map((a, i) => { const row = state.rows[i]; const [cls, text] = judge(row);
        return [targets.length && probes[i] ? h('div', { class: 'probe' }, h('span', {}, a), probe(i)) : a, input(row, 'start', a + ' 試した時刻'), input(row, 'alerted', a + ' 警告の時刻'),
          input(row, 'responded', a + ' 対応の時刻'), h('span', { class: 's ' + cls }, text)]; })));
    draw();
    const target = (key, label) => h('label', {}, label, h('input', { type: 'number', min: '1', value: state[key],
      onchange: e => { state[key] = Number(e.target.value) || state[key]; draw(); } }));
    const save = me.admin || me.operator;
    return [card('目標の時間 (分)', h('div', { class: 'grid' }, target('alert', '警告まで'), target('respond', '対応まで')),
        h('p', { class: 'muted' }, '試すのは検証環境で、時間と範囲を関係者に伝えてから行います。「試す」は試した時刻を自動で入れて保存します。ほかの時刻は手で記録します。警告の自動の取り込みはありません。'),
        saved.saved_by && h('p', { class: 'muted' }, `保存: ${saved.saved_by}`)),
      card('探る動きごとの結果', targets.length ? h('label', { class: 'under' }, '試す対象', picker) : null, out, save && h('div', { class: 'actions' }, button('保存する', async () => { await api('/detection', 'PUT', { state }); }, 'primary')))];
  },

  async openapi() {
    const runs = await api('/runs');
    const picker = h('select', { 'aria-label': '診断' }, runs.map(r => h('option', { value: r.id }, `${r.target} ${time(r.evaluated_at)}`)));
    const spec = h('input', { type: 'file', accept: '.json,application/json', 'aria-label': 'OpenAPI (JSON)' });
    const har = h('input', { type: 'file', accept: '.har,.json', 'aria-label': '操作の記録 (HAR)' });
    const out = h('div', {});
    const compare = async () => {
      if (!runs.length || !spec.files.length) throw new Error('診断と OpenAPI のファイルを選びます');
      const read = async file => JSON.parse(await file.text());
      const defined = Logic.definedApis(await read(spec.files[0]));
      if (!defined.length) throw new Error('paths のある OpenAPI (JSON) ではありません');
      const scanned = (await api(`/runs/${picker.value}/requests`)).map(r => ({ ...r, from: '診断' }));
      const recorded = har.files.length ? Logic.recorded(await read(har.files[0])) : [];
      const { rows, extra } = Logic.compare(defined, [...scanned, ...recorded]);
      const covered = rows.filter(r => r.by.includes('診断')).length;
      out.replaceChildren(card('定義にある API', h('p', {}, `${defined.length}件のうち、診断で呼んだのは ${covered}件`),
          table(['方法', 'パス', '呼んだもの'], rows.map(r => [r.d.method, r.d.path, r.by.length ? r.by.join('、')
            : h('span', { class: 's MEDIUM' }, '呼んでいない')]))),
        card('定義にない呼び出し', table(['呼び出し'], extra.map(x => [x]), 'ありません')));
      translate(out);
    };
    return [card('比べるもの', h('p', { class: 'muted' }, 'ファイルは送らず、このブラウザの中で読みます。HAR には値が入るので、扱いに気をつけてください。'),
      h('div', { class: 'grid' }, h('label', {}, '診断', picker), h('label', {}, 'OpenAPI (JSON)', spec), h('label', {}, '操作の記録 (HAR、なくてもよい)', har)),
      h('div', { class: 'actions' }, h('button', { type: 'button', class: 'primary', onclick: act(compare, false) }, '比べる'))), out];
  }
};

testPages.impact = async () => {
  const [head, ...rest] = await pages.loss('test');
  const h1 = head.querySelector('h1');
  h1.replaceWith(h('h2', {}, ...h1.childNodes));
  return [head, ...rest];
};

pages.tests = async (tab = 'authz') => [title('追加診断'), testTabs(tab), ...await (testPages[tab] || testPages.authz)()];
