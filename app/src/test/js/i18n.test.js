'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync(__dirname + '/../../main/resources/META-INF/resources/i18n.js', 'utf8');
const context = { localStorage: { getItem: () => 'en' }, location: {}, NodeFilter: {},
  document: { documentElement: {}, querySelectorAll: () => [], querySelector: () => null, getElementById: () => null } };
vm.createContext(context);
vm.runInContext(source + ';globalThis.english = english;', context);

test('「件」で終わる言葉を、件数の訳し方で削らない', () => {
  assert.equal(context.english('影響する条件'), 'Affected when');
  assert.equal(context.english('悪用されやすい脆弱性の条件'), 'Conditions that make exploitation likely');
});

test('今日足した画面の文が訳される', () => {
  for (const ja of ['最新の診断の合計', '置き場所ごとの状態', '探る動き', '比べるもの', 'CVE-1、CVE-2 ほか 3件',
    '直さない 594万円、直す 1,290万円', 'おとりデータを読む 試した時刻']) {
    assert.doesNotMatch(context.english(ja).replace(/CVE-1、CVE-2/, ''), /[ぁ-んァ-ン一-龠]/, ja);
  }
});
