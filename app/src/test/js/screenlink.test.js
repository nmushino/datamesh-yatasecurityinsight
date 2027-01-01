const test = require('node:test');
const assert = require('node:assert/strict');
const Logic = require('../../main/resources/META-INF/resources/logic.js');

test('画面の JavaScript の場所から名前とバージョンを読む', () => {
  assert.deepEqual(Logic.jsLibrary('/static/jquery-1.8.0.min.js'), { name: 'jquery', version: '1.8.0' });
  assert.deepEqual(Logic.jsLibrary('/js/app.js?v=2'), { name: 'app.js', version: '' });
});

test('入力で突かれる CVE だけを、可能性として返す', () => {
  assert.deepEqual(Logic.fromInput(['CVE-2021-44228', 'CVE-2019-14379']).map(x => x.cve), ['CVE-2021-44228']);
});
