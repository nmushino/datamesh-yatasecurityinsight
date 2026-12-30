'use strict';
// 権限の設定: 役割ごとの基本を選び、違う表だけを直して確定する。今の実際の権限は、初期値に写さない
const LEVELS = [['ADMIN', '管理'], ['READ_WRITE', '読み書き'], ['READ', '読むだけ'], ['NONE', 'なし']];

// 指定がなければ役割の基本。個人情報の表は、基本が「管理」の役割だけを初期値にする (サーバーの Matrix と同じ)
const baseLevel = (row, role) => row.pii && role.base !== 'ADMIN' ? 'NONE' : role.base;

pages.permissions = async name => {
  const saved = await api('/permissions/' + encodeURIComponent(name));
  const latest = saved.latest && saved.latest.matrix;
  const roles = saved.roles.map(n => ({ name: n,
    base: latest && (latest.roles.find(r => r.name === n) || {}).base || '' }));
  const rows = latest ? latest.rows.map(r => ({ ...r, perms: { ...r.perms } }))
    : saved.configured.map(t => ({ name: t.name, pii: t.pii, undecided: false, perms: {} }));
  const root = h('div', { class: 'stack' });
  let all = false;

  const select = (label, value, options, onchange) => h('select', { 'aria-label': label,
    onchange: e => { onchange(e.target.value); draw(); } },
    options.map(([v, t]) => h('option', { value: v, selected: v === value }, t)));
  // 基本と違う指定、個人情報、未定の行は、いつも表示する
  const differs = r => r.pii || r.undecided || r.isNew || Object.keys(r.perms).length > 0;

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
      card('1. 役割ごとの基本を選ぶ', h('div', { class: 'grid' }, roles.map(role => h('label', {}, role.name,
        select(role.name, role.base, [['', '選ぶ'], ...LEVELS], v => { role.base = v; }))))),
      card('2. 違う行だけ直す',
        h('div', { class: 'actions' },
          me.admin && h('button', { type: 'button', onclick: act(load, false) }, '対象から表を読み込む'),
          h('button', { type: 'button', 'aria-pressed': String(all), onclick: () => { all = !all; draw(); } }, '全体を表示')),
        !chosen ? h('p', { class: 'muted' }, '先に、すべての役割の基本を選んでください。')
          : table(['表', '個人情報', '未定', ...roles.map(r => r.name)], shown.map(row => [
            h('span', {}, row.name, row.isNew && h('span', { class: 'muted' }, ' 新しい表')),
            h('input', { type: 'checkbox', checked: row.pii, 'aria-label': `${row.name} 個人情報`,
              onchange: e => { row.pii = e.target.checked; row.perms = {}; draw(); } }),
            h('input', { type: 'checkbox', checked: row.undecided, 'aria-label': `${row.name} 未定`,
              onchange: e => { row.undecided = e.target.checked; draw(); } }),
            ...roles.map(role => cell(row, role))]), rows.length ? '違う行はありません' : '表がありません。対象から読み込んでください。'),
        chosen && h('p', { class: 'muted' }, `全部で ${rows.length} 表、表示していない ${rows.length - shown.length} 表は基本のとおりです。`)),
      h('p', { class: open ? 'warn' : 'muted' }, open ? `未定の ${open} 表は、診断で「調べていない」になります。` : '未定の表はありません。'),
      me.admin && h('div', { class: 'actions' }, h('button', { type: 'button', class: 'primary', onclick: act(async () => {
        await api('/permissions/' + encodeURIComponent(name), 'POST', { roles: roles.map(r => ({ name: r.name, base: r.base })),
          rows: rows.map(r => ({ name: r.name, pii: r.pii, undecided: r.undecided, perms: r.perms })) });
      }) }, 'この内容で確定')));
    translate(root);
  }

  // 新しい表は未定で足す。名前だけを読み、権限は読まない
  async function load() {
    const names = await api(`/permissions/${encodeURIComponent(name)}/tables`);
    for (const n of names) if (!rows.some(r => r.name === n)) rows.push({ name: n, pii: false, undecided: true, perms: {}, isNew: true });
    draw();
  }

  draw();
  return [title('権限の設定', h('a', { class: 'button', href: '#target/' + name }, '対象へ戻る')),
    h('p', { class: 'muted' }, saved.version
      ? `対象: ${name}　確定した版 ${saved.version} (${saved.latest.by}、${time(saved.latest.at)})`
      : `対象: ${name}　まだ確定していません。診断は、登録した設定を使います。`),
    root];
};
