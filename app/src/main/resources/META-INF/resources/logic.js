'use strict';
// 画面の中で行う判定。画面の部品を使わないので、node でテストできる (app/src/test/js)。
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

  return { detection, definedApis, recorded, compare, advice, reach, fromHar };
})();
if (typeof module !== 'undefined') module.exports = Logic;
