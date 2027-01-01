'use strict';
// 権限の設定: 役割ごとの基本を選び、違う表だけを直して確定する。今の実際の権限は、初期値に写さない
const LEVELS = [['ADMIN', '管理'], ['READ_WRITE', '読み書き'], ['READ', '読むだけ'], ['NONE', 'なし']];

// 指定がなければ役割の基本。個人情報の表は、基本が「管理」の役割だけを初期値にする (サーバーの Matrix と同じ)
const baseLevel = (row, role) => row.pii && role.base !== 'ADMIN' ? 'NONE' : role.base;

pages.permissions = async name => {
  const saved = await api('/permissions/' + encodeURIComponent(name));
  // 下書きがあれば、それを続きから編集する
  const latest = saved.draft || (saved.latest && saved.latest.matrix);
  const roles = saved.roles.map(n => ({ name: n,
    base: latest && (latest.roles.find(r => r.name === n) || {}).base || '' }));
  const rows = latest ? latest.rows.map(r => ({ ...r, perms: { ...r.perms } }))
    : saved.configured.map(t => ({ name: t.name, pii: t.pii, undecided: false, perms: {} }));
  const root = h('div', { class: 'stack' });
  const unmapped = sessionStorage.getItem('definition.unmapped');
  let all = false;

  const select = (label, value, options, onchange) => h('select', { 'aria-label': label,
    onchange: e => { onchange(e.target.value); draw(); } },
    options.map(([v, t]) => h('option', { value: v, selected: v === value }, t)));
  // 基本と違う指定、個人情報、未定の行は、いつも表示する
  const differs = r => r.pii || r.candidate || r.undecided || r.isNew || Object.keys(r.perms).length > 0;

  function draw() {
    const chosen = roles.every(r => r.base);
    const shown = rows.filter(r => all || differs(r));
    const open = rows.filter(r => r.undecided).length;
    const cell = (row, role) => row.undecided ? h('span', { class: 'muted' }, '未定')
      : select(`${row.name} ${role.name}`, row.perms[role.name] || baseLevel(row, role), LEVELS, v => {
        if (v === baseLevel(row, role)) delete row.perms[role.name];
        else row.perms[role.name] = v;
      });
    root.replaceChildren(
      card('1. 役割ごとの基本を選ぶ', h('div', { class: 'actions' },
        [['READ', 'ひな形: 全員が読むだけ'], ['NONE', 'ひな形: 全員なし']].map(([v, t]) => h('button', { type: 'button',
          onclick: () => { roles.forEach(r => { r.base = v; }); draw(); } }, t))), h('div', { class: 'grid' }, roles.map(role => h('label', {}, role.name,
        select(role.name, role.base, [['', '選ぶ'], ...LEVELS], v => { role.base = v; }))))),
      card('2. 違う行だけ直す',
        h('div', { class: 'actions' },
          me.admin && h('button', { type: 'button', onclick: act(load, false) }, '対象から表を読み込む'),
          h('button', { type: 'button', onclick: addPattern }, '名前の型を足す'),
          h('button', { type: 'button', 'aria-pressed': String(all), onclick: () => { all = !all; draw(); } }, '全体を表示')),
        !chosen ? h('p', { class: 'muted' }, '先に、すべての役割の基本を選んでください。')
          : table(['表', '個人情報', '未定', ...roles.map(r => r.name)], shown.map(row => [
            h('span', {}, row.name, row.candidate && !row.pii && h('span', { class: 'warn' }, ` 個人情報の候補: ${row.candidate}`), row.name.includes('*') ? h('span', { class: 'muted' }, ' 名前の型') : row.isNew && h('span', { class: 'muted' }, ' 新しい表')),
            h('input', { type: 'checkbox', checked: row.pii, 'aria-label': `${row.name} 個人情報`,
              onchange: e => { row.pii = e.target.checked; row.perms = {}; draw(); } }),
            h('input', { type: 'checkbox', checked: row.undecided, 'aria-label': `${row.name} 未定`,
              onchange: e => { row.undecided = e.target.checked; draw(); } }),
            ...roles.map(role => cell(row, role))]), rows.length ? '違う行はありません' : '表がありません。対象から読み込んでください。'),
        chosen && h('p', { class: 'muted' }, `全部で ${rows.length} 表、表示していない ${rows.length - shown.length} 表は基本のとおりです。`)),
      me.admin && card('定義 (YAML) の取り込み',
        h('p', { class: 'muted' }, 'Git で管理している「読んでよい人」の定義を選びます。下書きになるだけで、確定するまで診断は変わりません。'),
        h('input', { type: 'file', accept: '.yaml,.yml', 'aria-label': '定義のファイル', onchange: act(async e => {
          const file = e.target.files[0];
          if (!file) return;
          const result = await api(`/permissions/${encodeURIComponent(name)}/definition`, 'POST', { content: await file.text() });
          sessionStorage.setItem('definition.unmapped', result.unmapped.join('、'));
        }) })),
      me.admin && card('OpenMetadata の取り込み',
        h('p', { class: 'muted' }, 'GET /api/v1/tables?fields=columns,tags,extension の応答 (JSON) を選びます。個人情報のタグと、カスタムプロパティ yataReaders、yataWriters を下書きに反映します。'),
        h('input', { type: 'file', accept: '.json', 'aria-label': 'OpenMetadata の JSON', onchange: act(async e => {
          const file = e.target.files[0];
          if (!file) return;
          const result = await api(`/permissions/${encodeURIComponent(name)}/catalog`, 'POST', { content: await file.text() });
          sessionStorage.setItem('definition.unmapped', result.unmapped.join('、'));
        }) })),
      me.admin && chosen && card('文章から下書き (手元の AI)',
        h('p', { class: 'muted' }, '役割の名前、表の名前、文章だけを手元のモデルに渡します。結果は確定するまで使いません。内容を確かめてください。'),
        h('textarea', { rows: 3, 'aria-label': '文章', placeholder: '注文の表は一般も読める。顧客の表は管理者だけ。',
          oninput: e => { sentence = e.target.value; } }, sentence),
        h('div', { class: 'actions' }, h('button', { type: 'button', onclick: act(suggest, false) }, '下書きを作る'))),
      h('p', { class: open ? 'warn' : 'muted' }, open ? `未定の ${open} 表は、診断で「調べていない」になります。` : '未定の表はありません。'),
      me.admin && h('div', { class: 'actions' },
        h('button', { type: 'button', class: 'primary', onclick: act(() =>
          api('/permissions/' + encodeURIComponent(name), 'POST', matrix())) }, 'この内容で確定'),
        h('button', { type: 'button', onclick: act(() =>
          api(`/permissions/${encodeURIComponent(name)}/draft`, 'POST', matrix())) }, '下書きを保存')));
    translate(root);
  }

  const matrix = () => ({ roles: roles.map(r => ({ name: r.name, base: r.base || null })),
    rows: rows.map(r => ({ name: r.name, pii: r.pii, undecided: r.undecided, perms: r.perms })) });

  let sentence = '';
  async function suggest() {
    say(translated('下書きを作っています'));
    const found = await api(`/permissions/${encodeURIComponent(name)}/suggest`, 'POST',
      { text: sentence, tables: rows.map(r => r.name) });
    for (const f of found) Object.assign(rows.find(r => r.name === f.name), { perms: f.perms, undecided: false });
    all = true;
    say(translated(`${found.length} 表の下書きを入れました`));
    draw();
  }

  // * を含む名前は、後から増える表にも当てはまる
  function addPattern() {
    const n = (prompt(translated('名前の型 (例: public.sales_*)')) || '').trim();
    if (n.includes('*') && !rows.some(r => r.name === n)) rows.push({ name: n, pii: false, undecided: false, perms: {}, isNew: true });
    draw();
  }

  // 新しい表は未定で足す。名前だけを読み、権限は読まない
  async function load() {
    const names = await api(`/permissions/${encodeURIComponent(name)}/tables`);
    for (const n of names) if (!rows.some(r => r.name === n)) rows.push({ name: n, pii: false, undecided: true, perms: {}, isNew: true });
    // 列の名前から個人情報の候補を出す。印は人が付ける
    for (const line of await api(`/permissions/${encodeURIComponent(name)}/pii`)) {
      const [table, columns] = line.split(': ');
      const row = rows.find(r => r.name === table);
      if (row && !row.pii) row.candidate = columns;
    }
    draw();
  }

  draw();
  return [title('権限の設定', h('a', { class: 'button', href: '#target/' + name }, '対象へ戻る')),
    h('p', { class: 'muted' }, saved.version
      ? `対象: ${name}　確定したバージョン ${saved.version} (${saved.latest.by}、${time(saved.latest.at)})`
      : `対象: ${name}　まだ確定していません。診断は、登録した設定を使います。`),
    saved.draft && h('p', { class: 'warn' }, '下書きを表示しています。確定するまで、診断には使いません。'),
    saved.draft && unmapped && h('p', { class: 'warn' }, `役割に対応が付かない名前: ${unmapped}。その表は未定にしました。`),
    saved.draft && card('今の期待値との違い', table(['表', '違い'], saved.changes.map(c => [c.table, c.text]), '違いはありません'),
      me.admin && h('div', { class: 'actions' }, h('button', { type: 'button', class: 'danger', onclick: act(() => {
        sessionStorage.removeItem('definition.unmapped');
        return api(`/permissions/${encodeURIComponent(name)}/draft`, 'DELETE');
      }) }, '下書きを捨てる'))),
    root];
};
