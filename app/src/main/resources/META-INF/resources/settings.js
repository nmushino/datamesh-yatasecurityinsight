// Postgres、Iceberg、MCP の試験の設定と、BOLA の設定の入力欄。
// 渡した設定をそのまま書き換えるので、入力欄がない項目 (sslmode 以外の追加の項目など) は残る。
const Editor = (() => {
  const blank = {
    postgres: () => ({ host: '', port: 5432, database: '', roles: [], tables: [] }),
    iceberg: () => ({ baseUrl: '', namespace: '', roles: [], tables: [] }),
    mcp: () => ({ baseUrl: '', path: '/mcp', roles: [], tools: [] })
  };
  const names = { postgres: 'Postgres の試験', iceberg: 'Iceberg の試験', mcp: 'MCP サーバの試験' };

  // 1つの入力欄。空の任意の項目は、設定から外す
  const input = (object, key, label, attrs = {}) => {
    const box = h('input', { value: object[key] ?? '', 'aria-label': label, ...attrs, oninput: e => {
      const v = e.target.value.trim();
      if (key === 'port') object[key] = Number(v);
      else if (v === '' && attrs.optional) delete object[key];
      else object[key] = v;
    } });
    return box;
  };
  const labeled = (object, key, label, attrs) => h('label', {}, label, input(object, key, label, attrs));
  const check = (label, on, set) => h('label', { class: 'pick' },
    h('input', { type: 'checkbox', checked: on, onchange: e => set(e.target.checked) }), label);
  // 役割を選ぶ欄
  const picks = (roles, object, key, optional) => h('div', { class: 'picks' }, roles.map(r => check(r.name || '?',
    (object[key] || []).includes(r.name), on => {
      const rest = (object[key] || []).filter(n => n !== r.name);
      if (on) rest.push(r.name);
      if (!rest.length && optional) delete object[key];
      else object[key] = rest;
    })));
  // 列の制限は「列=役割,役割」を ; で区切る
  const columnsText = map => Object.entries(map || {}).map(([c, r]) => `${c}=${r.join(',')}`).join('; ');
  const columns = table => h('input', { value: columnsText(table.columns), placeholder: 'email=管理者',
    'aria-label': '列の制限', oninput: e => {
      const map = {};
      e.target.value.split(';').map(s => s.split('=')).filter(p => p.length === 2 && p[0].trim())
        .forEach(([c, r]) => { map[c.trim()] = r.split(',').map(x => x.trim()).filter(Boolean); });
      if (Object.keys(map).length) table.columns = map;
      else delete table.columns;
    } });

  // 行を足したり消したりできる表
  const rows = (title, list, heads, cells, make, draw) => h('div', {},
    h('h3', {}, title),
    table([...heads, ''], list.map((item, i) => [...cells(item),
      h('button', { type: 'button', class: 'danger', onclick: () => { list.splice(i, 1); draw(); } }, '行を消す')])),
    h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => { list.push(make()); draw(); } }, '行を足す')));

  function body(kind, c, draw) {
    const roles = c.roles || (c.roles = []);
    const roleRows = secrets => rows('役割', roles, ['名前', ...secrets.map(s => s[1])],
      r => [input(r, 'name', '名前', { onchange: draw }), ...secrets.map(([k, l]) => input(r, k, l, { placeholder: 'YATA_SECRET_…' }))],
      () => ({ name: '' }), draw);
    if (kind === 'postgres') return [
      h('div', { class: 'grid' }, labeled(c, 'host', 'ホスト'), labeled(c, 'port', 'ポート', { type: 'number' }),
        labeled(c, 'database', 'データベース'), labeled(c, 'sslmode', 'sslmode (空は require)', { optional: true })),
      roleRows([['userEnv', '利用者名の環境変数'], ['passwordEnv', 'パスワードの環境変数']]),
      rows('表', c.tables || (c.tables = []), ['表の名前 (スキーマ.表)', '個人情報', '読んでよい', '書いてよい', '行の制限が効くはず', '列の制限'],
        t => [input(t, 'name', '表の名前'), check('', t.pii, v => { t.pii = v; }), picks(roles, t, 'read'),
          picks(roles, t, 'write'), picks(roles, t, 'rowLimited', true), columns(t)],
        () => ({ name: '', pii: false, read: [], write: [] }), draw)];
    if (kind === 'iceberg') return [
      h('div', { class: 'grid' }, labeled(c, 'baseUrl', 'カタログの URL'), labeled(c, 'prefix', '接頭辞 (なくてもよい)', { optional: true }),
        labeled(c, 'namespace', '所有確認の値を置く名前空間')),
      roleRows([['tokenEnv', 'トークンの環境変数']]),
      rows('表', c.tables || (c.tables = []), ['表の名前 (名前空間.表)', '個人情報', '読んでよい'],
        t => [input(t, 'name', '表の名前'), check('', t.pii, v => { t.pii = v; }), picks(roles, t, 'read')],
        () => ({ name: '', pii: false, read: [] }), draw)];
    return [
      h('div', { class: 'grid' }, labeled(c, 'baseUrl', 'MCP サーバの URL (パスなし)'), labeled(c, 'path', 'パス')),
      roleRows([['tokenEnv', 'トークンの環境変数']]),
      rows('ツール', c.tools || (c.tools = []), ['ツールの名前', '見えてよい'],
        t => [input(t, 'name', 'ツールの名前'), picks(roles, t, 'allow')], () => ({ name: '', allow: [] }), draw)];
  }

  // 「使う」を外すと、その試験の設定はなしになる。value() が今の内容を返す
  function section(kind, current) {
    const config = current ? structuredClone(current) : blank[kind]();
    let used = !!current;
    const root = h('div', { class: 'editor' });
    const draw = () => root.replaceChildren(check(names[kind] + 'を使う (検証環境だけ)', used, v => { used = v; draw(); }),
      ...(used ? body(kind, config, draw) : []));
    draw();
    return { node: root, value: () => used ? config : null };
  }

  // BOLA は、API の試験の設定の一部
  function bola(plan) {
    const value = plan.bola ? structuredClone(plan.bola) : { path: '', ids: {} };
    const node = h('div', { class: 'grid' }, labeled(value, 'path', 'パス (例: /api/orders/{id})'),
      (plan.roles || []).map(r => h('label', {}, `${r.name} 自身のデータの ID`, h('input', { value: value.ids[r.name] || '',
        oninput: e => { if (e.target.value.trim()) value.ids[r.name] = e.target.value.trim(); else delete value.ids[r.name]; } }))));
    return { node, value: () => value.path ? value : null };
  }

  return { section, bola, kinds: ['postgres', 'iceberg', 'mcp'] };
})();

pages.settings = async function (name) {
  const t = await api('/targets/' + encodeURIComponent(name));
  const me = await api('/me');
  const back = h('a', { class: 'button', href: '#target/' + t.name }, '対象へ戻る');
  if (!me.admin || !t.config) return [title('権限がありません', back)];
  const out = [title('試験の設定: ' + t.name, back)];
  if (t.environment === '検証') {
    const parts = Editor.kinds.map(kind => [kind, Editor.section(kind, t.config[kind])]);
    out.push(...parts.map(([kind, part]) => card(null, part.node)),
      card(null, h('p', { class: 'muted' }, '権限の表を確定してある対象は、表の読み書きはその版を使います。列と行の制限は、ここの指定を使います。'),
        h('div', { class: 'actions' }, button('設定を保存', async () => {
          await api(`/admin/targets/${t.name}/config`, 'PUT',
            Object.fromEntries(parts.map(([kind, part]) => [kind, part.value()])));
          location.hash = '#target/' + t.name;
        }, 'primary'))));
  } else {
    out.push(card(null, h('p', {}, 'Postgres、Iceberg、MCP、BOLA の試験は、検証環境の対象だけで設定できます。')));
  }
  if (t.environment === '検証' && t.config.web) {
    const saved = await api('/apitest/' + encodeURIComponent(t.name));
    const plan = saved.plan;
    if (plan && (plan.roles || []).length) {
      const editor = Editor.bola(plan);
      out.push(card('利用者ごとのデータ (BOLA)', editor.node, h('div', { class: 'actions' }, button('BOLA の設定を保存', async () => {
        const next = { ...plan, bola: editor.value() };
        if (!next.bola) delete next.bola;
        await api('/admin/apitest/' + t.name, 'PUT', next);
      }, 'primary'))));
    } else {
      out.push(card('利用者ごとのデータ (BOLA)', h('p', {}, '先に ', link('#api', 'API の試験'), ' で、役割と API を保存します。')));
    }
  }
  return out;
};
