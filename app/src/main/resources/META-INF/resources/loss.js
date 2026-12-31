'use strict';
// 影響シミュレーション (損失試算)。脆弱性を直さない場合と直す場合の費用を、同じ期間の期待値で比べる。
const Loss = (() => {
  // 項目: 名前、単位
  const ITEMS = [['resp', '調査と復旧などの対応費', '万円'], ['days', 'サービスの停止', '日'], ['profit', '停止1日で失う利益', '万円'],
    ['labor', '社内の人件費', '万円'], ['people', '漏えいする人数', '人'], ['gift', '1人あたりのお詫び費用', '円'],
    ['pu', '年間の事故確率 (直さない)', '%'], ['pf', '年間の事故確率 (直す)', '%'], ['fix', '最初に直す費用', '万円'],
    ['run', '毎年の診断と更新の費用', '万円']];
  const BASE = { profit: [50, 100, 200], gift: [500, 500, 1000], pu: [3, 10, 25], pf: [1, 2, 5], fix: [200, 300, 600], run: [60, 100, 200] };
  const J = 'JNSA調査 (カード情報なし)';
  const SIZES = [
    { label: '小: 対応費だけ', why: J, v: { resp: [600, 1165, 2407], days: [0, 0, 0], labor: [0, 0, 0], people: [0, 0, 0] } },
    { label: '中: 停止と補償も発生', why: J, v: { resp: [600, 1165, 2407], days: [1, 5, 14], labor: [200, 500, 1000], people: [1000, 10000, 50000] } },
    { label: '大: 国内平均の侵害', why: 'IBM調査 (2025年、2026年の国内、世界平均)',
      v: { resp: [57700, 63400, 78800], days: [0, 0, 0], labor: [0, 0, 0], people: [0, 0, 0] } }];
  // 条件: 名前と、年間確率に足すポイント (仮の値)
  const CONDITIONS = [['kev', '悪用が確認済み (KEV)', 20], ['epss', '悪用の予測が高い (EPSS)', 10],
    ['net', 'インターネットから届く', 10], ['noauth', '認証なしで攻撃できる', 10]];
  // 公開情報の参考値 (画面の案の値。2026-12-30 時点)
  const LIBRARIES = [
    ['log4j-core', 'CVE-2021-44228', '10.0', '悪用確認済み (KEV)', '2.17.1', '外部の文字をログに書く', ['kev', 'noauth'], true],
    ['struts2-core', 'CVE-2017-5638', '9.8', '悪用確認済み (KEV)', '2.3.32、2.5.10.1', 'ファイル送信の処理を使う', ['kev', 'noauth'], true],
    ['spring-beans', 'CVE-2022-22965', '9.8', '悪用確認済み (KEV)', '5.2.20、5.3.18', 'JDK 9以降などの条件', ['kev', 'noauth'], true],
    ['commons-text', 'CVE-2022-42889', '9.8', '予測が高い (EPSS 約94%)', '1.10.0', '外部の文字を置換処理に渡す', ['epss', 'noauth'], true],
    ['snakeyaml', 'CVE-2022-1471', '8.3', '予測が高い (EPSS 約99%)', '2.0', '外部のYAMLを読み込む', ['epss'], true],
    ['postgresql (JDBC)', 'CVE-2024-1597', '10.0', '予測は低い (EPSS 約0.5%)', '42.5.5、42.7.2など', '標準の設定なら影響なし', [], false]];

  function initial() {
    const values = {};
    for (const [key] of ITEMS) {
      values[key] = { v: (SIZES[1].v[key] || BASE[key]).slice(), st: key === 'resp' ? '調査' : '仮', why: key === 'resp' ? J : '', who: '', at: '' };
    }
    return { size: 1, years: 3, systems: 1, values,
      conditions: Object.fromEntries(CONDITIONS.map(([k, , p]) => [k, { on: false, points: p }])) };
  }

  // 事故の規模を選ぶと、対応費、停止、人件費、人数を入れ替える。
  // 入れた値は規模ごとに残し、その規模に戻すと呼び出す
  function pick(state, size) {
    if (size === state.size) return;
    const kept = state.kept || (state.kept = {});
    kept[state.size] = Object.fromEntries(Object.keys(SIZES[state.size].v).map(k => [k, structuredClone(state.values[k])]));
    state.size = size;
    for (const [key, v] of Object.entries(SIZES[size].v)) {
      state.values[key] = kept[size] ? structuredClone(kept[size][key])
        : { v: v.slice(), st: key === 'resp' ? '調査' : '仮', why: key === 'resp' ? SIZES[size].why : '', who: '', at: today() };
    }
  }

  const number = x => Math.max(0, Number(x) || 0);
  const extra = state => Object.values(state.conditions).reduce((a, c) => a + (c.on ? number(c.points) : 0), 0);
  const today = () => new Date().toISOString().slice(0, 10);

  /** q は 0 (小さく見る)、1 (普通)、2 (大きく見る)。直す側の確率と費用は、逆の端を使う。金額は万円。 */
  function calc(state, q, points = extra(state)) {
    const n = (key, i) => number(state.values[key].v[i]);
    const years = number(state.years), systems = Math.max(1, number(state.systems)), opposite = 2 - q;
    const loss = n('resp', q) + n('days', q) * n('profit', q) * systems + n('labor', q) + n('people', q) * systems * n('gift', q) / 10000;
    const pu = Math.min(1, (n('pu', q) + points) / 100), pf = Math.min(pu, n('pf', opposite) / 100);
    const cost = n('fix', opposite) * systems + n('run', opposite) * years;
    const unfixed = loss * pu * years, fixed = loss * pf * years + cost;
    return { loss, pu, pf, unfixed, fixed, net: unfixed - fixed, breakEven: loss && years ? pf + cost / years / loss : Infinity,
      hitUnfixed: 1 - (1 - pu) ** years, hitFixed: 1 - (1 - pf) ** years };
  }

  const yen = v => {
    const a = Math.round(Math.abs(v));
    return a >= 10000 ? (a / 10000).toLocaleString('ja-JP', { maximumFractionDigits: 2 }) + '億円' : a.toLocaleString('ja-JP') + '万円';
  };
  const signed = v => (v >= 0 ? '+' : '−') + yen(v);
  const percent = v => (v * 100).toFixed(1) + '%';

  return { ITEMS, SIZES, CONDITIONS, LIBRARIES, initial, pick, calc, extra, yen, signed, percent, today };
})();
if (typeof module !== 'undefined') module.exports = Loss;
