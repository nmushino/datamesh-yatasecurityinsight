'use strict';
// Kafka の設定の作成、ACL の影響の事前確認、データの経路、権限を止めた後の確認

// 書き方の例を、空の欄にだけ入れる。なくてもよい欄は、入れると試験に使われるので入れない
function kafkaSample(form) {
  const scram = form.elements.type.value === 'scram';
  const key = user => scram ? `YATA_SECRET_KAFKA_${user.toUpperCase()}` : `certs/${user}.p12`;
  const examples = { bootstrap: 'localhost:9093', topics: 'yata-test', admin: 'yata-admin', adminKey: key('admin'),
    allowed: 'yata-allowed', allowedKey: key('allowed'), denied: 'yata-denied', deniedKey: key('denied'),
    invalid: 'yata-invalid', invalidKey: key('invalid') };
  Object.entries(examples).forEach(([name, value]) => {
    if (!form.elements[name].value.trim()) form.elements[name].value = value;
  });
}

// Kafka の試験の設定ファイルを作る。秘密の値は入れず、環境変数の名前だけを書く
pages['kafka-config'] = async () => {
  const out = h('div');
  const text = (label, name, value = '') => field(label, name, { value, required: true });
  const scram = v => v.type === 'scram';
  const optional = k => k === 'revoked' || k === 'expired';
  const names = [['allowed', '読み書きを許可した利用者'], ['denied', '許可していない利用者'], ['invalid', '誤った認証情報'],
    ['revoked', '止めた利用者 (なくてもよい)'],
    ['expired', '期限切れの認証情報 (mTLS。なくてもよい)']];
  const part = (heading, ...fields) => h('fieldset', { class: 'part' }, h('legend', {}, heading), fields);
  const pair = ([k, label]) => [field(`${label}: 利用者名`, k, { required: !optional(k) }),
    field(`${label}: 鍵ファイルか、パスワードの環境変数`, k + 'Key', { required: !optional(k) })];
  return [title('Kafka の試験の設定'),
    h('p', { class: 'muted' }, '秘密の値は入力しません。環境変数の名前と、鍵のファイル名を入れます。作ったファイルは画面からサーバーに保存できます。鍵のファイルは、管理者がサーバーのフォルダーに置きます。'),
    card(null, form([
      h('div', { class: 'sample' }, h('button', { type: 'button', onclick: e => kafkaSample(e.target.form) }, 'サンプルを入力'),
        h('span', { class: 'muted' }, '空の必須の欄だけに例を入れます。自分の環境の値に直してください。')),
      part('接続',
        choose('認証方式', 'type', [['mtls', 'mTLS'], ['scram', 'SCRAM-SHA-512']]),
        text('接続先 (host:port)', 'bootstrap'),
        text('サーバー証明書の確認に使うファイル', 'truststore', 'certs/truststore.p12'),
        text('鍵とファイルのパスワードの環境変数', 'passwordEnv', 'YATA_SECRET_KAFKA_STORE'),
        text('試験用の空のトピック (カンマ区切り)', 'topics')),
      part('利用者 (右の欄は、鍵ファイル (mTLS) か、パスワードの環境変数 (SCRAM))',
        text('管理用の利用者名', 'admin'),
        field('管理用の鍵ファイルか、パスワードの環境変数', 'adminKey', { required: true }),
        ...names.filter(([k]) => !optional(k)).flatMap(pair)),
      part('追加の確認 (なくてもよい)',
        ...names.filter(([k]) => optional(k)).flatMap(pair),
        field('個人情報を見てはいけない立場: 利用者名', 'stance'),
        field('立場の鍵ファイルか、パスワードの環境変数', 'stanceKey'),
        field('スキーマレジストリの URL', 'schemaUrl'), field('スキーマの subject', 'schemaSubject'),
        field('互換性のないスキーマのファイル', 'schemaFile'))],
    'ファイルを作る', v => {
      const json = JSON.stringify(Logic.kafkaConfig(v), null, 2);
      out.replaceChildren(h('a', { class: 'button primary', download: 'kafka.json',
        href: 'data:application/json;charset=utf-8,' + encodeURIComponent(json) }, 'ダウンロード'),
        me.admin && h('div', { class: 'actions' },
          h('label', {}, 'ファイル名', h('input', { id: 'kafka-file', value: 'kafka.json' })),
          h('button', { type: 'button', class: 'primary', onclick: act(async () => {
            const name = document.getElementById('kafka-file').value.trim();
            await api('/admin/kafka-config/' + encodeURIComponent(name), 'PUT', JSON.parse(json));
            say(translated('サーバーに保存しました。対象の設定の「Kafka」に、このファイル名を指定します: ') + name);
          }, false) }, 'サーバーに保存')),
        h('pre', {}, json));
      translate(out);
    }, false)), out];
};

function aclCard(t) {
  const out = h('div');
  return card('ACL を変えた場合の影響', h('p', { class: 'muted' },
    '今の ACL を読み、下の変更を加えた場合に、増える権限と減る権限を出します。クラスタは変えません。グループの ACL と super.users は考えません。'),
    form([h('label', {}, '変更 (1行に「+ allow User:app read orders*」。- は削除)',
      h('textarea', { name: 'changes', rows: 4, required: true }))], '影響を調べる', async v => {
      const effects = await api(`/targets/${encodeURIComponent(t.name)}/acl-impact`, 'POST', { changes: v.changes });
      out.replaceChildren(table(['変化', '利用者', 'トピック', '操作'], effects.map(e => [
        h('span', { class: 's ' + (e.gained ? 'HIGH' : 'MEDIUM') }, e.gained ? '増える' : '減る'), e.principal, e.topic,
        e.operation === 'READ' ? '読み取り' : '書き込み']), '変わる権限はありません'));
      translate(out);
    }, false), out);
}

// 利用者を止めるのは人。止めた直後に始めて、読めなくなるまで5秒ごとに確かめる (最大10分)
function revocationCard(t) {
  const kind = t.config.postgres ? 'postgres' : 'iceberg';
  const roles = t.config[kind].roles.map(r => r.name);
  const out = h('p', {});
  const select = h('select', { 'aria-label': '役割' }, roles.map(r => h('option', { value: r }, r)));
  const start = h('button', { type: 'button', onclick: act(async () => {
    const from = Date.now();
    start.disabled = true;
    try {
      while (out.isConnected && Date.now() - from < 600000) {
        const { state } = await api(`/targets/${encodeURIComponent(t.name)}/revocation`, 'POST', { role: select.value });
        const seconds = Math.round((Date.now() - from) / 1000);
        out.textContent = state === 'DENIED' ? `${seconds} 秒で読めなくなりました`
          : state === 'READABLE' ? `${seconds} 秒の時点では、まだ読めます` : `判定できません (${seconds} 秒)`;
        translate(out);
        if (state === 'DENIED') return;
        await new Promise(done => setTimeout(done, 5000));
      }
    } finally {
      start.disabled = false;
    }
  }, false) }, '止めたので測り始める');
  return card('権限を止めた後の確認', h('p', { class: 'muted' }, '先に、利用者かトークンを手で止めます。新しい接続で読めるかを確かめます。'),
    h('div', { class: 'actions' }, select, start), out);
}

testPages.paths = async () => {
  const data = await api('/datapaths');
  const lines = data.paths.map(p => `${p.name}: ${p.places.map(x => `${x.target}/${x.resource}`).join(', ')}`).join('\n');
  return [h('p', { class: 'muted' }, '同じデータが置かれる場所をまとめ、場所ごとに読める役割が食い違わないかを見ます。直近の診断の到達の結果を使います。役割は名前で突き合わせます。'),
    ...data.paths.map(p => {
      const result = Logic.dataPath(p.places, data.reach);
      return card(p.name, result.mismatch.length > 0
        ? h('p', { class: 'warn' }, `場所で食い違う役割: ${result.mismatch.join(', ')}`)
        : h('p', { class: 'muted' }, '食い違いは見つかりませんでした。試せていない場所は「-」です。'),
        table(['役割', ...p.places.map(x => `${x.target} ${x.resource}`)], result.rows.map(r => [r.role,
          ...r.read.map(v => v == null ? '-' : v ? '読める' : '読めない')])));
    }),
    data.admin && card('データの定義', form([h('label', {}, '1行に「データの名前: 対象/資源, 対象/資源」',
      h('textarea', { name: 'lines', rows: 5 }, lines))], '保存', v => api('/datapaths', 'PUT', Logic.parsePaths(v.lines))))];
};
