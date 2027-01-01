'use strict';
// 画面の中で行う判定。画面のコンポーネントを使わないので、node でテストできる (app/src/test/js)。
const Logic = (() => {
  // 検知の試験の1行。時間は分。警告がなければ高、目標より遅ければ中。
  function detection(row, alert, respond) {
    const minutes = (a, b) => a && b ? Math.round((new Date(b) - new Date(a)) / 60000) : null;
    if (!row.start) return ['NONE', '未実施'];
    const alerted = minutes(row.start, row.alerted), responded = minutes(row.start, row.responded);
    if (alerted === null) return ['HIGH', '検知なし'];
    if (alerted > alert) return ['MEDIUM', '警告が遅い'];
    if (responded === null || responded > respond) return ['MEDIUM', '対応が遅い'];
    return ['OK', '合格'];
  }

  // 直ったバージョンの欄 (CVE ごとに「2.9.10.8, 2.12.7」のような形) から、今のバージョンより上で、全部が直る最も低いバージョンを選ぶ。
  // CVE ごとには今のバージョンに最も近いバージョンを選び、その中の最も高いバージョンにする
  function upgradeTo(installed, fixes) {
    const compare = (a, b) => a.localeCompare(b, 'en', { numeric: true });
    const needed = fixes.map(text => String(text || '').split(',').map(v => v.trim()).filter(Boolean).sort(compare)
      .find(v => !installed || compare(v, installed) > 0)).filter(Boolean);
    return needed.sort(compare).pop() || null;
  }

  // 画面が読み込んだ JavaScript の場所 (.../jquery-1.8.0.min.js) から、コンポーネントの名前とバージョンを読む
  function jsLibrary(location) {
    const file = String(location).split('?')[0].split('/').pop();
    const m = /^(.+?)[-_.@]v?(\d+(?:\.\d+)+)(?:[.-](?:min|slim))*\.js$/i.exec(file);
    return m ? { name: m[1], version: m[2] } : { name: file, version: '' };
  }

  // 外から送った入力がコンポーネントに届くと突かれる CVE。届くかどうかは確かめていないので、可能性として出す
  const FROM_INPUT = {
    'CVE-2021-44228': '送った文字列がログに出ると突かれる',
    'CVE-2021-45046': '送った文字列がログに出ると突かれる',
    'CVE-2022-42889': '送った文字列が置き換え処理に渡ると突かれる',
    'CVE-2022-22965': '画面の入力の受け取り方によって突かれる',
    'CVE-2017-5638': 'ファイルの送信の処理で突かれる'
  };
  const fromInput = cves => cves.filter(c => FROM_INPUT[c]).map(c => ({ cve: c, how: FROM_INPUT[c] }));

  // OpenAPI の paths を、呼び出しと比べられる形にする
  function definedApis(spec) {
    const methods = ['get', 'put', 'post', 'delete', 'patch'];
    return Object.entries(spec.paths || {}).flatMap(([path, ops]) => Object.keys(ops).filter(m => methods.includes(m))
      .map(m => ({ method: m.toUpperCase(), path,
        re: new RegExp('^' + path.split(/\{[^}]*\}/).map(p => p.replace(/[.*+?^$()|[\]\\]/g, '\\$&')).join('[^/]+') + '/?$') })));
  }

  // 操作の記録 (HAR) から API らしい呼び出しだけを取る。値は持ち出さない
  function recorded(har) {
    return har.log.entries.map(e => ({ method: e.request.method, path: new URL(e.request.url).pathname, from: '操作の記録',
      type: e.response.content && e.response.content.mimeType }))
      .filter(r => /json|xml/.test(r.type || '') || r.method !== 'GET');
  }

  // 定義ごとの呼んだものと、定義にない呼び出し
  function compare(defined, seen) {
    const match = (d, r) => d.method === r.method && d.re.test(r.path.replace(/\{id\}/g, '1'));
    const rows = defined.map(d => ({ d, by: [...new Set(seen.filter(r => match(d, r)).map(r => r.from))] }));
    const extra = [...new Set(seen.filter(r => !/\.(js|css|png|jpe?g|gif|svg|ico|woff2?|map)$/i.test(r.path)
      && (r.from === '操作の記録' || /^\/api\//.test(r.path)) && !defined.some(d => match(d, r))).map(r => `${r.method} ${r.path}`))];
    return { rows, extra };
  }

  // AI の回答を、見出し (全体の評価など4つ) と段落、箇条書きに分ける。形が違う回答は、見出しなしでそのまま出す
  function advice(text) {
    const heading = /^(?:[1-4]\s*[).．）、]\s*)?(全体の評価|先に直すもの|直し方|人が確かめること)\s*(?:[:：]\s*(.*))?$/;
    const sections = [];
    const add = (line, item) => {
      if (!sections.length) sections.push({ title: '', blocks: [] });
      const blocks = sections[sections.length - 1].blocks;
      const last = blocks[blocks.length - 1];
      if (item && last && last.list) last.items.push(line);
      else blocks.push({ list: item, items: [line] });
    };
    for (const raw of String(text).split('\n')) {
      const line = raw.replace(/\*\*|`/g, '').replace(/^\s*#+\s*/, '').trim();
      if (!line) continue;
      const head = line.match(heading);
      if (head) {
        sections.push({ title: head[1], blocks: [] });
        if (head[2]) add(head[2], false);
        continue;
      }
      const item = line.match(/^(?:[-・•*]|\d+[.)．）])\s*(.+)$/);
      add(item ? item[1] : line, !!item);
    }
    return sections;
  }

  // 到達の一覧の1ます。期待と実際を比べる
  function reach(c) {
    const text = (r, w) => r && w ? '読み書き' : r ? '読むだけ' : w ? '書くだけ' : 'なし';
    if (c.read == null) return { state: 'skipped', label: '試せていない' };
    const actual = c.write == null ? (c.read ? '読める' : '読めない') : text(c.read, c.write);
    if (c.mayRead == null) return { state: 'open', label: actual };
    // 書き込みを試していない組 (write が null) は、読み取りだけを比べる
    if (c.read && !c.mayRead || c.write === true && !c.mayWrite) return { state: 'over', label: actual };
    if (!c.read && c.mayRead || c.write === false && c.mayWrite) return { state: 'short', label: actual };
    return { state: 'same', label: actual };
  }

  // HAR から、登録する画面と API の一覧を作る。同じオリジンだけを使い、クエリと本文は捨てる
  function fromHar(har, baseUrl) {
    const origin = new URL(baseUrl || har.log.entries[0].request.url).origin;
    const screens = new Set(), apis = new Set(), excludes = new Set();
    for (const e of har.log.entries) {
      const url = new URL(e.request.url);
      if (url.origin !== origin) continue;
      const type = (e.response.content && e.response.content.mimeType) || '';
      // 長い部分はトークンかもしれないので、置き換える
      const path = url.pathname.split('/').map(p => p.length >= 24 ? '{id}' : p).join('/');
      if (/logout|signout|delete|remove/i.test(path)) excludes.add(path);
      else if (/html/.test(type) && e.request.method === 'GET') { if (!path.includes('{id}')) screens.add(path); }
      else if (/json|xml/.test(type)) apis.add(`${e.request.method} ${path.replace(/\/\d+(?=\/|$)/g, '/{id}')}`);
    }
    return { origin, screens: [...screens], apis: [...apis], excludes: [...excludes] };
  }

  // 画面の入力から、Kafka の試験の設定を作る。秘密の値は ${env:名前} だけ
  function kafkaConfig(v) {
    const envName = n => {
      if (!/^YATA_SECRET_[A-Z0-9_]+$/.test(n)) throw new Error(`環境変数の名前は YATA_SECRET_ で始めます: ${n}`);
      return '${env:' + n + '}';
    };
    const file = f => {
      if (!/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/.test(f) || f.includes('..')) throw new Error(`ファイル名が不正です: ${f}`);
      return '${dir}/' + f;
    };
    const client = (name, key) => {
      if (/["\\\n]/.test(name)) throw new Error(`利用者名が不正です: ${name}`);
      return { principal: name, bootstrap: v.bootstrap, properties: v.type === 'scram' ? {
        'security.protocol': 'SASL_SSL', 'sasl.mechanism': 'SCRAM-SHA-512',
        'sasl.jaas.config': 'org.apache.kafka.common.security.scram.ScramLoginModule required username="' + name
          + '" password="' + envName(key) + '";' } : {
        'security.protocol': 'SSL', 'ssl.keystore.location': file(key), 'ssl.keystore.password': envName(v.passwordEnv) } };
    };
    const method = { name: v.type, type: v.type, allowed: client(v.allowed, v.allowedKey),
      denied: client(v.denied, v.deniedKey), invalid: client(v.invalid, v.invalidKey) };
    if (v.revoked) method.revoked = client(v.revoked, v.revokedKey);
    if (v.expired) method.expired = client(v.expired, v.expiredKey);
    return { mode: 'local', truststore: { 'ssl.truststore.location': file(v.truststore),
      'ssl.truststore.password': envName(v.passwordEnv) }, listeners: [v.bootstrap], admin: client(v.admin, v.adminKey),
    topics: v.topics.split(',').map(t => t.trim()).filter(Boolean), methods: [method],
    stances: v.stance ? [{ name: v.stance, client: client(v.stance, v.stanceKey) }] : [],
    schema: v.schemaUrl ? { registryUrl: v.schemaUrl, subject: v.schemaSubject, incompatibleSchemaFile: file(v.schemaFile),
      schemaType: null } : null };
  }
  // 役割ごとに、各場所で読めるかを並べる。読める場所と読めない場所がある役割は、食い違い
  function dataPath(places, reach) {
    const cell = (place, role) => (reach[place.target] || [])
      .find(c => c.resource === place.resource && c.role === role);
    const roles = [...new Set(places.flatMap(p => (reach[p.target] || [])
      .filter(c => c.resource === p.resource).map(c => c.role)))];
    const rows = roles.map(role => ({ role, read: places.map(p => { const c = cell(p, role); return c ? c.read : null; }) }));
    return { rows, mismatch: rows.filter(r => r.read.includes(true) && r.read.includes(false)).map(r => r.role) };
  }
  function parsePaths(text) {
    return text.split('\n').map(l => l.trim()).filter(Boolean).map(line => {
      const i = line.indexOf(':');
      const places = line.slice(i + 1).split(',').map(x => x.trim()).filter(Boolean).map(x => {
        const slash = x.indexOf('/');
        return { target: x.slice(0, slash), resource: x.slice(slash + 1) };
      });
      if (i < 1 || !places.length || places.some(p => !p.target || !p.resource)) throw new Error(`行が読めません: ${line}`);
      return { name: line.slice(0, i).trim(), places };
    });
  }

  // 共通コンポーネントの集計。コンポーネントの一覧 (SBOM) と脆弱性の指摘を名前で合わせ、使っている対象が多い順に並べる
  function libraries(parts, findings) {
    const map = new Map();
    const at = name => map.get(name) || map.set(name, { name, targets: new Set(), versions: new Set(), cves: new Set(), high: 0 }).get(name);
    for (const p of parts) {
      // Maven は「グループ:名前」、そのほかは「グループ/名前」が、指摘の側の名前と同じになる
      const name = p.grp ? p.grp + ((p.purl || '').startsWith('pkg:maven/') ? ':' : '/') + p.name : p.name;
      const e = at(name);
      e.targets.add(p.target);
      if (p.version) e.versions.add(p.version);
    }
    for (const f of findings) {
      if (!f.component) continue;
      const e = at(f.component);
      e.targets.add(f.target);
      if (f.installed) e.versions.add(f.installed);
      if (f.cve && !e.cves.has(f.cve)) {
        e.cves.add(f.cve);
        if (f.severity === 'HIGH') e.high++;
      }
    }
    return [...map.values()].map(e => ({ name: e.name, targets: [...e.targets].sort(), versions: [...e.versions].sort(),
      cves: [...e.cves].sort(), high: e.high }))
      .sort((a, b) => b.targets.length - a.targets.length || b.high - a.high || b.cves.length - a.cves.length || a.name.localeCompare(b.name));
  }

  return { libraries, detection, upgradeTo, jsLibrary, fromInput, definedApis, recorded, compare, advice, reach, fromHar, kafkaConfig, dataPath, parsePaths };
})();
if (typeof module !== 'undefined') module.exports = Logic;
