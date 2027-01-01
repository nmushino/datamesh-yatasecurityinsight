const test = require('node:test');
const assert = require('node:assert');
const Logic = require('../../main/resources/META-INF/resources/logic.js');

test('直ったバージョンは、全部が直る最も低いバージョンを1つにする', () => {
  assert.strictEqual(Logic.upgradeTo('2.9.8', ['2.9.9', '2.9.10.8, 2.12.7', '2.12.6.1']), '2.12.6.1');
  assert.strictEqual(Logic.upgradeTo('2.13.3', ['2.15.0, 2.3.1, 2.12.2', '']), '2.15.0');
  assert.strictEqual(Logic.upgradeTo('1.0', []), null);
});
