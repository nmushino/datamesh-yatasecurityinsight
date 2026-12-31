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
    const draw = () => {
      root.hidden = !used;
      root.replaceChildren(...(used ? [h('h2', {}, names[kind]), ...body(kind, config, draw)] : []));
    };
    const toggle = check(names[kind] + 'を使う (検証環境だけ)', used, v => { used = v; draw(); });
    draw();
    // 一覧の取り込み。足した表は「誰も読んではいけない」になるので、読んでよい役割を選び直す
    const add = found => {
      const tables = config.tables || (config.tables = []);
      found.filter(n => !tables.some(t => t.name === n)).forEach(name => tables.push({ name, pii: false, read: [] }));
      used = true;
      draw();
    };
    const addTools = found => {
      const tools = config.tools || (config.tools = []);
      found.filter(n => !tools.some(t => t.name === n)).forEach(name => tools.push({ name, allow: [] }));
      used = true;
      draw();
    };
    return { toggle, add, addTools, node: root, value: () => used ? config : null };
  }

  // 画面、イメージ、Kafka の設定。入力欄にない項目 (画面キャプチャ、調べる時間など) は残す
  function basic(config, target) {
    const web = config.web || {}, login = web.login || {}, image = config.image || {}, kafka = config.kafka || {}, repo = config.repo || {};
    const boxes = {};
    const text = (key, label, value, attrs = {}) => h('label', {}, label,
      boxes[key] = h('input', { value: value ?? '', ...attrs }));
    const area = (key, label, value) => h('label', {}, label, boxes[key] = h('textarea', { rows: 3 }, value));
    const grid = (...fields) => h('div', { class: 'grid' }, fields);
    // 見出しごとに2列。説明はラベルに入れず、欄の下に置いて、欄の高さをそろえる
    const part = (heading, ...fields) => h('fieldset', { class: 'part' }, h('legend', {}, heading), fields);
    const hint = (field, note) => { field.append(h('small', {}, note)); return field; };
    const secret = { placeholder: 'YATA_SECRET_…' };
    const groups = { web: h('div', {},
      part('対象', hint(text('baseUrl', '画面の URL', web.baseUrl, { placeholder: 'https://app.example.com' }), 'パスは付けません')),
      part('ログイン (ログインがある場合)',
        text('pageUrl', 'ログインの画面の URL', login.pageUrl),
        hint(text('loggedInText', 'ログイン後にだけ出る文字', login.loggedInText), 'ログインできたことの確認に使います'),
        text('usernameEnv', '利用者名の環境変数', login.usernameEnv, secret),
        text('passwordEnv', 'パスワードの環境変数', login.passwordEnv, secret),
        hint(text('totpEnv', 'ワンタイムパスワードの環境変数', login.totpEnv, secret), '使う場合だけ')),
      part('調べる範囲',
        target && h('div', { class: 'wide' }, recordBox(target, boxes)),
        h('div', { class: 'wide' }, harInput(boxes)),
        hint(area('screens', '登録する画面', (web.screens || []).join('\n')), '1行に1つ'),
        hint(area('excludes', '調べないパス', (web.excludes || []).map(e => `${e.pattern} ${e.reason}`).join('\n')),
          '1行に「正規表現 理由」'))),
      image: grid(text('image', 'イメージ', image.ref),
      text('publicKey', '署名の公開鍵のファイル名', image.publicKey)),
      repo: h('div', {}, part('Git リポジトリ (渡すと、依存する部品と秘密情報を調べます)',
        hint(text('repoUrl', 'リポジトリの URL', repo.url, { placeholder: 'https://github.com/組織/名前' }), 'https だけです'),
        hint(text('repoTokenEnv', '読み取りトークンの環境変数', repo.tokenEnv, secret), '非公開のリポジトリだけ'))),
      kafka: h('div', {}, grid(text('kafka', 'Kafka の試験の設定ファイル名', kafka.configFile)),
        h('p', {}, link('#kafka-config', 'Kafka の設定ファイルを画面で作る'))) };
    const value = () => {
      const v = Object.fromEntries(Object.entries(boxes).map(([k, b]) => [k, b.value.trim()]));
      const lines = s => s.split('\n').map(l => l.trim()).filter(Boolean);
      const out = { web: null, image: null, kafka: null, repo: null };
      if (v.baseUrl) {
        out.web = { startPath: '/', maxMinutes: 5, ...web, baseUrl: v.baseUrl, screens: lines(v.screens),
          excludes: lines(v.excludes).map(l => ({ pattern: l.split(/\s+/)[0], reason: l.split(/\s+/).slice(1).join(' ') })) };
        if (v.pageUrl) out.web.login = { checkPath: '/', ...login, pageUrl: v.pageUrl, usernameEnv: v.usernameEnv,
          passwordEnv: v.passwordEnv, loggedInText: v.loggedInText, totpEnv: v.totpEnv || undefined };
        else delete out.web.login;
      }
      if (v.image) {
        out.image = { ...image, ref: v.image };
        if (v.publicKey) out.image.publicKey = v.publicKey;
        else delete out.image.publicKey;
      }
      if (v.kafka) out.kafka = { ...kafka, configFile: v.kafka };
      if (v.repoUrl) out.repo = { url: v.repoUrl, ...(v.repoTokenEnv ? { tokenEnv: v.repoTokenEnv } : {}) };
      return out;
    };
    // 書き方の例を、空の欄にだけ入れる。保存はしない
    const examples = { baseUrl: 'https://app.example.com', pageUrl: 'https://app.example.com/login', loggedInText: 'ログアウト',
      usernameEnv: 'YATA_SECRET_APP_USER', passwordEnv: 'YATA_SECRET_APP_PASSWORD',
      screens: '/\n/orders\n/orders/1', excludes: '/logout ログアウトするため\n/admin/delete.* データを消すため' };
    const sample = () => Object.entries(examples).forEach(([k, v]) => { if (!boxes[k].value.trim()) boxes[k].value = v; });
    groups.web.prepend(h('div', { class: 'sample' },
      h('button', { type: 'button', onclick: sample }, 'サンプルを入力'),
      h('span', { class: 'muted' }, '空の欄だけに例を入れます。自分の対象の値に直してから保存してください。')));
    return { groups, value };
  }

  // 3つの「使う」を横に並べ、その下に選んだ試験の入力欄を出す
  const layout = parts => [h('div', { class: 'toggles' }, parts.map(([, p]) => p.toggle)), ...parts.map(([, p]) => p.node)];

  // BOLA は、API の試験の設定の一部
  function bola(plan) {
    const value = plan.bola ? structuredClone(plan.bola) : { path: '', ids: {} };
    const node = h('div', { class: 'grid' }, labeled(value, 'path', 'パス (例: /api/orders/{id})'),
      (plan.roles || []).map(r => h('label', {}, `${r.name} 自身のデータの ID`, h('input', { value: value.ids[r.name] || '',
        oninput: e => { if (e.target.value.trim()) value.ids[r.name] = e.target.value.trim(); else delete value.ids[r.name]; } }))));
    return { node, value: () => value.path ? value : null };
  }

  // ボタンで入力欄を切り替える。隠した欄の内容も残るので、切り替えても消えない
  function tabs(panels) {
    let chosen = sessionStorage.getItem('settings.tab');
    if (!panels[chosen]) chosen = Object.keys(panels)[0];
    const bodies = Object.entries(panels).map(([name, content]) => [name, h('div', { class: 'tab-body' }, content)]);
    const buttons = bodies.map(([name]) => [name, h('button', { type: 'button', onclick: () => show(name) }, translated(name))]);
    const show = name => {
      sessionStorage.setItem('settings.tab', name);
      bodies.forEach(([n, b]) => { b.hidden = n !== name; });
      buttons.forEach(([n, b]) => { b.classList.toggle('selected', n === name); b.setAttribute('aria-pressed', String(n === name)); });
    };
    show(chosen);
    return h('section', {}, h('div', { class: 'tabs', role: 'group' }, buttons.map(b => b[1])), bodies.map(b => b[1]));
  }

  return { section, layout, tabs, basic, bola, kinds: ['postgres', 'iceberg', 'mcp'] };
})();

pages.settings = async function (name) {
  const t = await api('/targets/' + encodeURIComponent(name));
  const me = await api('/me');
  const back = h('a', { class: 'button', href: '#target/' + t.name }, '対象へ戻る');
  if (!me.admin || !t.config) return [title('権限がありません', back)];
  const approval = await ConfigApproval(t.name);
  const out = [title('設定の編集: ' + t.name, approval.toggle, back), approval.card];
  const basic = Editor.basic(t.config, t.environment === '検証' && t.name);
  const saveBasic = () => h('div', { class: 'actions' }, button('保存', async () => {
    const saved = await api(`/admin/targets/${t.name}/config`, 'PUT', basic.value());
    if (saved && saved.pending) say(translated('変更を申請しました。承認するまで使いません'));
    else location.hash = '#target/' + t.name;
  }, 'primary'));
  const panels = { 画面: [basic.groups.web, saveBasic()], イメージ: [basic.groups.image, saveBasic()],
    Git: [basic.groups.repo, saveBasic()], Kafka: [basic.groups.kafka, saveBasic()] };
  if (t.environment === '検証') {
    const parts = Editor.kinds.map(kind => [kind, Editor.section(kind, t.config[kind])]);
    const saveTests = () => h('div', { class: 'actions' }, button('保存', async () => {
      await api(`/admin/targets/${t.name}/config`, 'PUT',
        Object.fromEntries(parts.map(([kind, part]) => [kind, part.value()])));
      location.hash = '#target/' + t.name;
    }, 'primary'));
    panels['環境設定'] = [...Editor.layout(parts),
      t.config.mcp && h('div', { class: 'actions' }, h('button', { type: 'button', onclick: act(async () => {
        const runs = (await api('/targets/' + encodeURIComponent(t.name))).runs;
        const run = runs.length && await api('/runs/' + runs[0].id);
        const found = ((run && run.results.find(x => x.engine === 'mcp-probe')) || { subjects: [] }).subjects.map(s => s.split(' ')[0]);
        if (!found.length) throw new Error('直近の診断に、MCP のツールの一覧がありません。先に診断してください');
        parts.find(p => p[0] === 'mcp')[1].addTools(found);
      }, false) }, 'MCP のツールを直近の診断から読み込む')),
      t.config.iceberg && h('div', { class: 'actions' }, h('button', { type: 'button', onclick: act(async () => {
        const found = await api(`/targets/${t.name}/iceberg-tables`);
        parts.find(p => p[0] === 'iceberg')[1].add(found);
        say(translated('表を足しました。読んでよい役割を選んでから保存してください'));
      }, false) }, 'Iceberg のカタログから表を読み込む')),
      h('p', { class: 'muted' }, '権限の表を確定してある対象は、表の読み書きはその版を使います。列と行の制限は、ここの指定を使います。'),
      saveTests()];
  } else {
    panels['環境設定'] = [h('p', {}, 'Postgres、Iceberg、MCP、BOLA の試験は、検証環境の対象だけで設定できます。')];
  }
  // BOLA は API の試験の一部なので、画面の下に置く
  if (t.environment === '検証' && t.config.web) {
    const saved = await api('/apitest/' + encodeURIComponent(t.name));
    const plan = saved.plan;
    const heading = h('h3', {}, '利用者ごとのデータ (BOLA)');
    if (plan && (plan.roles || []).length) {
      const editor = Editor.bola(plan);
      panels['画面'].push(heading, editor.node, h('div', { class: 'actions' }, button('BOLA の設定を保存', async () => {
        const next = { ...plan, bola: editor.value() };
        if (!next.bola) delete next.bola;
        await api('/admin/apitest/' + t.name, 'PUT', next);
      }, 'primary')));
    } else {
      panels['画面'].push(heading, h('p', {}, '先に ', link('#api', 'API の試験'), ' で、役割と API を保存します。'));
    }
  }
  out.push(Editor.tabs(panels));
  return out;
};

// 外部の検査の結果の取り込み (OpenSCAP、RHACS)
const Imports = async name => {
  const saved = await api(`/admin/targets/${name}/imports`);
  const file = accept => h('input', { type: 'file', accept, 'aria-label': '結果のファイル' });
  const date = label => h('input', { type: 'date', 'aria-label': label });
  const block = (kind, heading, help, picker, fields, body) => h('div', {}, h('h3', {}, heading), h('p', { class: 'muted' }, help),
    saved[kind] && h('p', {}, `取り込み済み: 検査した時刻 ${time(saved[kind].startedAt)}、指摘 ${saved[kind].findings} 件`),
    h('div', { class: 'grid' }, h('label', {}, '結果のファイル', picker), fields),
    h('div', { class: 'actions' }, button('取り込む', async () => {
      if (!picker.files.length) throw new Error('取り込むファイルを指定してください');
      await api(`/admin/targets/${name}/imports/${kind}`, 'PUT', { content: await picker.files[0].text(), ...body() });
    }, 'primary'), saved[kind] && button('取り消す', async () => {
      if (!confirm(translated('取り込んだ結果と、その指摘を消します。過去のレポートは残ります。よろしいですか？'))) return;
      await api(`/admin/targets/${name}/imports/${kind}`, 'DELETE');
    }, 'danger')));
  const scap = file('.xml'), rox = file('.json'), sarif = file('.sarif,.json'), sarifDay = date('検査した日'),
    counted = h('input', { type: 'checkbox', checked: !!saved.sarif }), digest = h('input', { placeholder: 'sha256:…' });
  const scanned = date('検査した日'), feed = date('脆弱性情報の日付');
  return card('外部の検査の結果', h('p', {}, '取り込んだ結果は、次の診断から判定とレポートに入ります。'),
    block('openscap', 'OpenSCAP', 'oscap や Compliance Operator の結果 (XCCDF の results か ARF)', scap, [], () => ({})),
    block('rhacs', 'Red Hat Advanced Cluster Security', 'roxctl image scan --output json の出力', rox,
      [h('label', {}, 'イメージの sha256', digest), h('label', {}, '検査した日', scanned), h('label', {}, '脆弱性情報の日付', feed)],
      () => ({ digest: digest.value, scannedOn: scanned.value, feedDate: feed.value })),
    block('sarif', '他の道具 (SARIF)', 'SARIF 2.1.0 のファイル。指摘の本文とコードの抜き出しは読みません。', sarif,
      [h('label', {}, '検査した日', sarifDay), h('label', { class: 'pick' }, counted, '合否に入れる (入れない場合は参考の表示だけ)')],
      () => ({ scannedOn: sarifDay.value, count: counted.checked })),
    saved.sarifref && h('div', {}, h('h3', {}, '参考の指摘 (合否に入れていません)'),
      table(['重要度', '指摘', '場所'], saved.sarifref.list.map(f => [badge(f.severity), f.summary, f.location])),
      h('div', { class: 'actions' }, button('参考の指摘を消す', async () => { await api(`/admin/targets/${name}/imports/sarif`, 'DELETE'); }, 'danger'))));
};

// Kafka の読んでよい人の定義。ACL と突き合わせる
const KafkaExpectation = async name => {
  const saved = await api(`/targets/${name}/kafka-expectation`);
  const file = h('input', { type: 'file', accept: '.yaml,.yml', 'aria-label': '定義のファイル' });
  const list = h('p', { class: 'muted' });
  return card('Kafka の ACL の突き合わせ',
    h('p', { class: 'muted' }, '読んでよい人の定義 (YAML) を取り込むと、次の診断から ACL と突き合わせます。接続して読み書きは試しません。'),
    saved.defined.length > 0 && h('p', {}, `定義したトピック: ${saved.defined.join('、')}`),
    h('label', {}, '定義のファイル', file), list,
    h('div', { class: 'actions' }, button('定義を取り込む', async () => {
      if (!file.files.length) throw new Error('取り込むファイルを指定してください');
      await api(`/targets/${name}/kafka-expectation`, 'PUT', { content: await file.files[0].text() });
    }, 'primary'),
      h('button', { type: 'button', onclick: act(async () => {
        const topics = await api(`/targets/${name}/kafka-topics`);
        list.textContent = translated('クラスタのトピック: ') + topics.join('、');
      }, false) }, 'クラスタのトピックを読み込む'),
      saved.defined.length > 0 && button('定義を取り消す', async () => { await api(`/targets/${name}/kafka-expectation`, 'DELETE'); }, 'danger')),
    kafkaSheet(name, saved.definition));
};

// 設定の変更の承認。必須にした対象は、保存が申請になる
const ConfigApproval = async name => {
  const c = await api(`/admin/targets/${name}/changes`);
  const pending = c.pending;
  const toggle = h('button', { type: 'button', role: 'switch', class: 'switch', 'aria-checked': String(c.required),
    title: translated(c.required ? '設定の保存は申請になります。承認するまで使いません。' : '設定は、保存するとすぐに使います。'),
    onclick: act(() => api(`/admin/targets/${name}/approval`, 'PUT', { required: !c.required })) },
    h('span', { class: 'knob', 'aria-hidden': 'true' }), translated('承認してから使う'));
  // 申請も履歴もなければ、カードは出さない
  return { toggle, card: (pending || c.history.length > 0) && card('設定の変更の承認',
    pending && h('p', { class: 'warn' }, `申請中: ${pending.by} ${time(pending.at)}`),
    pending && table(['項目', '今', '申請'], Object.entries(pending.items).map(([k, v]) => [k, v.before, v.after]), '違いはありません'),
    c.history.length > 0 && table(['版', '日時', '申請', '承認', '項目'],
      c.history.slice().reverse().map(v => [v.version, time(v.at), v.requestedBy, v.approvedBy, v.changed])),
    pending && h('div', { class: 'actions' },
      button('承認して使う', () => api(`/admin/targets/${name}/changes`, 'POST'), 'primary'),
      button('申請を取り下げる', () => api(`/admin/targets/${name}/changes`, 'DELETE'), 'danger'))) };
};

// トピックと利用者の表。チェックした内容を、YAML の取り込みと同じ定義にして保存する
function kafkaSheet(name, definition) {
  const principals = (definition && definition.principals) || {};
  const resolve = list => (list || []).map(p => principals[p] || p);
  const assets = ((definition && definition.assets) || []).map(a => ({ name: a.name, undecided: a.readers == null,
    read: new Set(resolve(a.readers)), write: new Set(resolve(a.writers)) }));
  const users = new Set(assets.flatMap(a => [...a.read, ...a.write]));
  const root = h('div');
  const draw = () => {
    const names = [...users];
    const tick = (asset, set, user, label) => h('label', { class: 'pick' }, h('input', { type: 'checkbox', checked: set.has(user),
      onchange: e => { if (e.target.checked) set.add(user); else set.delete(user); asset.undecided = false; draw(); } }), translated(label));
    const add = h('input', { placeholder: 'User:CN=app', 'aria-label': translated('利用者') });
    root.replaceChildren(h('h3', {}, translated('表で指定する')),
      h('div', { class: 'actions' },
        h('button', { type: 'button', onclick: act(async () => {
          (await api(`/targets/${name}/kafka-topics`)).filter(t => !assets.some(a => a.name === t))
            .forEach(t => assets.push({ name: t, undecided: true, read: new Set(), write: new Set() }));
          draw();
        }, false) }, translated('クラスタのトピックを行に足す')),
        add, h('button', { type: 'button', onclick: () => { if (add.value.trim().startsWith('User:')) { users.add(add.value.trim()); draw(); } else say(translated('利用者は User: で始めます')); } }, translated('利用者を列に足す'))),
      h('div', { class: 'matrix' }, table(['トピック', ...names, '未定'], assets.map(a => [a.name,
        ...names.map(u => h('span', {}, tick(a, a.read, u, '読む'), tick(a, a.write, u, '書く'))),
        h('input', { type: 'checkbox', checked: a.undecided, 'aria-label': `${a.name} ${translated('未定')}`,
          onchange: e => { a.undecided = e.target.checked; draw(); } })]), 'トピックがありません')),
      h('div', { class: 'actions' }, button('表の内容を保存', async () => {
        const content = JSON.stringify({ principals: {}, assets: assets.map(a => a.undecided ? { name: a.name }
          : { name: a.name, readers: [...a.read], writers: [...a.write] }) });
        await api(`/targets/${name}/kafka-expectation`, 'PUT', { content });
      }, 'primary')));
    translate(root);
  };
  draw();
  return root;
}

// ブラウザを開いて操作し、通った画面を「登録する画面」に足す。残るのはメソッドとパスだけ
// name は対象の名前。登録の前は、選んでいる環境を返す関数
function recordBox(name, boxes) {
  const root = h('div', { class: 'record' });
  const registered = typeof name === 'string';
  const path = registered ? `/admin/targets/${encodeURIComponent(name)}/record` : '/admin/record';
  const idle = () => show(h('button', { type: 'button', onclick: act(async () => {
    // 押した直後に開かないと、ブラウザに止められる
    const popup = window.open('', 'yata-record', 'popup,width=1320,height=940');
    if (!popup) throw new Error('ポップアップが止められました。このサイトのポップアップを許可してください');
    try {
      const started = await api(path, 'PUT', { url: boxes.baseUrl.value.trim(), loginUrl: boxes.pageUrl.value.trim(),
        environment: registered ? undefined : name() });
      const finish = async () => choose(await api(path, 'POST'));
      const cancel = async () => { await api(path, 'DELETE'); idle(); };
      window.yataRecording = { finish, cancel, translated };
      // 前のウィンドウを使い回しても読み直されるように、毎回違う URL にする
      popup.location = `record.html?at=${Date.now()}#${encodeURIComponent(started.url)}`;
      recording(finish, cancel);
    } catch (e) {
      popup.close();
      throw e;
    }
  }, false) }, translated('ブラウザで記録する')),
    h('span', { class: 'muted' }, translated('「画面の URL」を入れてから押します。入力した値は保存しません。')));
  const recording = (finish, cancel) => show(
    h('button', { type: 'button', onclick: act(finish, false) }, translated('記録を終える')),
    h('button', { type: 'button', class: 'danger', onclick: act(cancel, false) }, translated('取り消す')),
    h('span', { class: 'muted' }, translated('開いたウィンドウで画面を順に操作してから、「終了して取り込む」を押します (15分まで)。')));
  const choose = result => {
    // ログインした場合は、空のログインの欄を埋める
    const login = Object.entries(result.login || {});
    login.forEach(([key, value]) => { if (boxes[key] && !boxes[key].value.trim()) boxes[key].value = value; });
    if (login.length) {
      say(translated(result.login.usernameEnv ? 'ログインの欄に入れました。確かめてください'
        : 'ログインの欄に入れました。利用者名とパスワードの環境変数の名前は、自分で指定してください'));
    }
    const found = result.paths;
    // 画面は、GET で開いて表示できたもの。ログアウトと削除らしいパスは、初めから除外にする
    const paths = [...new Set(found.filter(r => r.document && r.method === 'GET' && r.status < 400).map(r => r.path))].sort();
    const picks = paths.map(p => ({ path: p, use: /log-?out|sign-?out|delete|remove/i.test(p) ? 'exclude' : 'screen' }));
    if (!picks.length) {
      say(translated('画面が記録されていません'));
      idle();
      return;
    }
    show(table(['パス', '扱い'], picks.map(p => [p.path, h('select', { 'aria-label': p.path, onchange: e => { p.use = e.target.value; } },
      [['screen', '登録する'], ['exclude', '調べない'], ['', '使わない']]
        .map(([value, label]) => h('option', { value, selected: value === p.use }, translated(label))))])),
      h('button', { type: 'button', class: 'primary', onclick: () => {
        const add = (field, list) => { field.value = [...new Set([...field.value.split('\n').filter(Boolean), ...list])].join('\n'); };
        add(boxes.screens, picks.filter(p => p.use === 'screen').map(p => p.path));
        add(boxes.excludes, picks.filter(p => p.use === 'exclude')
          .map(p => `^${p.path.replace(/[.*+?^$()|[\]\\{}]/g, '\\$&')}$ 操作の記録から除外`));
        say(translated(registered ? '欄に入れました。確かめてから「保存」を押します' : '欄に入れました。確かめてから「登録する」を押します'));
        idle();
      } }, translated('欄に入れる')));
  };
  const show = (...children) => { root.replaceChildren(...children); translate(root); };
  idle();
  return root;
}
