'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const Logic = require('../../main/resources/META-INF/resources/logic.js');

const at = m => `2026-12-30T10:${String(m).padStart(2, '0')}`;
const judge = (alerted, responded) => Logic.detection({ start: at(0), alerted, responded }, 10, 30)[1];

test('AI の回答を項目に分ける', () => {
  const s = Logic.advice('1) 全体の評価\n対策が不足しています。\n\n2) **先に直すもの**\n- トークンを入れる。理由：重要だからです。\n- 次\n\n3) 直し方：有効にする。');
  assert.deepEqual(s.map(x => x.title), ['全体の評価', '先に直すもの', '直し方']);
  assert.deepEqual(s[1].blocks, [{ list: true, items: ['トークンを入れる。理由：重要だからです。', '次'] }]);
  assert.deepEqual(s[2].blocks, [{ list: false, items: ['有効にする。'] }]);
  assert.deepEqual(Logic.advice('形の違う回答').map(x => x.title), ['']);
});

test('検知の試験の判定', () => {
  assert.equal(Logic.detection({ start: '', alerted: '', responded: '' }, 10, 30)[1], '未実施');
  assert.equal(judge('', ''), '検知なし');
  assert.equal(judge(at(11), at(20)), '警告が遅い');
  assert.equal(judge(at(10), ''), '対応が遅い');
  assert.equal(judge(at(10), at(31)), '対応が遅い');
  assert.equal(judge(at(10), at(30)), '合格');
});

test('OpenAPI との照合', () => {
  const defined = Logic.definedApis({ paths: { '/api/orders/{orderId}': { get: {}, delete: {}, parameters: [] },
    '/api/v1.0/menu': { get: {} } } });
  assert.deepEqual(defined.map(d => `${d.method} ${d.path}`),
    ['GET /api/orders/{orderId}', 'DELETE /api/orders/{orderId}', 'GET /api/v1.0/menu']);
  const { rows, extra } = Logic.compare(defined, [
    { method: 'GET', path: '/api/orders/{id}', from: '診断' },
    { method: 'GET', path: '/api/v1x0/menu', from: '診断' },
    { method: 'GET', path: '/about', from: '診断' },
    { method: 'GET', path: '/app.js', from: '操作の記録' },
    { method: 'POST', path: '/orders', from: '操作の記録' }]);
  assert.deepEqual(rows.map(r => r.by), [['診断'], [], []]);
  assert.deepEqual(extra, ['GET /api/v1x0/menu', 'POST /orders']);
});

test('操作の記録は、API らしい呼び出しだけを使い、値と問い合わせ文字列を持ち出さない', () => {
  const entry = (method, url, mimeType) => ({ request: { method, url }, response: { content: { mimeType, text: 'secret' } } });
  const seen = Logic.recorded({ log: { entries: [entry('GET', 'http://a.test/api/x?token=secret', 'application/json'),
    entry('GET', 'http://a.test/', 'text/html'), entry('POST', 'http://a.test/login', 'text/html')] } });
  assert.deepEqual(seen.map(r => `${r.method} ${r.path}`), ['GET /api/x', 'POST /login']);
  assert.ok(!JSON.stringify(seen).includes('secret'));
});

test('到達の一覧: 許可外、不足、未定、試せていないを分ける', () => {
  const cell = (mayRead, mayWrite, read, write) => Logic.reach({ mayRead, mayWrite, read, write }).state;
  assert.strictEqual(cell(false, false, true, false), 'over');
  assert.strictEqual(cell(true, true, true, false), 'short');
  assert.strictEqual(cell(null, null, true, true), 'open');
  assert.strictEqual(cell(true, false, null, null), 'skipped');
  assert.strictEqual(cell(true, false, true, false), 'same');
});

test('到達の一覧: 書き込みを試していない組は、読み取りだけを比べる', () => {
  const x = Logic.reach({ mayRead: false, mayWrite: false, read: false, write: null });
  assert.deepStrictEqual([x.state, x.label], ['same', '読めない']);
});

test('HAR から画面と API: ほかのオリジン、クエリ、ログアウトは画面にしない', () => {
  const e = (url, mimeType, method = 'GET') => ({ request: { url, method }, response: { content: { mimeType } } });
  const r = Logic.fromHar({ log: { entries: [e('https://a.test/orders?q=secret', 'text/html'),
    e('https://a.test/api/orders/12', 'application/json'), e('https://a.test/logout', 'text/html'),
    e('https://other.test/x', 'text/html')] } });
  assert.deepStrictEqual([r.screens, r.apis, r.excludes], [['/orders'], ['GET /api/orders/{id}'], ['/logout']]);
});

test('Kafka の設定: 秘密の値は入れず、名前の形を確かめる', () => {
  const v = { type: 'mtls', bootstrap: 'k:1', topics: 'a, b', truststore: 'certs/t.p12', passwordEnv: 'YATA_SECRET_P',
    admin: 'admin', adminKey: 'certs/a.p12', allowed: 'x', allowedKey: 'certs/x.p12', denied: 'y', deniedKey: 'certs/y.p12',
    invalid: 'x', invalidKey: 'certs/i.p12' };
  const c = Logic.kafkaConfig(v);
  assert.deepStrictEqual([c.topics, c.admin.properties['ssl.keystore.password']], [['a', 'b'], '${env:YATA_SECRET_P}']);
  assert.throws(() => Logic.kafkaConfig({ ...v, passwordEnv: 'password123' }));
  assert.throws(() => Logic.kafkaConfig({ ...v, adminKey: '../x' }));
});
test('データの経路: 場所で読める、読めないが分かれる役割を出す', () => {
  const places = Logic.parsePaths('顧客: a/t1, b/t2')[0].places;
  const r = Logic.dataPath(places, { a: [{ resource: 't1', role: '一般', read: false }],
    b: [{ resource: 't2', role: '一般', read: true }] });
  assert.deepStrictEqual(r.mismatch, ['一般']);
});

test('影響シミュレーション: 規模を切り替えて戻しても、入れた値が残る', () => {
  const Loss = require('../../main/resources/META-INF/resources/loss.js');
  const state = Loss.initial();
  state.values.resp.v = [1, 2, 3];
  state.values.resp.who = '担当A';
  Loss.pick(state, 0);
  assert.deepStrictEqual(state.values.days.v, [0, 0, 0]);
  Loss.pick(state, 1);
  assert.deepStrictEqual(state.values.resp.v, [1, 2, 3]);
  assert.strictEqual(state.values.resp.who, '担当A');
});

test('共通コンポーネントは、使っている対象が多い順に並び、CVE を重ねて数えない', () => {
  const list = Logic.libraries([{ target: 'a', name: 'core', grp: 'org.x', version: '1', purl: 'pkg:maven/org.x/core@1' },
    { target: 'b', name: 'zlib', version: '2' }], [
    { target: 'b', component: 'org.x:core', cve: 'CVE-1', severity: 'HIGH', installed: '1' },
    { target: 'a', component: 'org.x:core', cve: 'CVE-1', severity: 'HIGH' }]);
  assert.deepEqual(list.map(e => [e.name, e.targets, e.cves, e.high]),
    [['org.x:core', ['a', 'b'], ['CVE-1'], 1], ['zlib', ['b'], [], 0]]);
});
