# データ基盤の試験

**日本語** | [English](data-platform.en.md)

Kafka、Postgres、Iceberg の試験と、権限の設定の説明です。

[README に戻る](../README.md)

## 手元の Kafka で通し確認

Podman、`keytool`、`python3` を使います。設定ミスのない構成と、ミスを1つ入れた構成を順に動かします。期待した確認だけが不合格で、判定できない項目がなければ OK です。

```bash
deploy/local/e2e.sh
```

| 構成 | 入れるミス | 不合格になる確認 |
|---|---|---|
| `clean` | なし | (すべて合格) |
| `no-auth` | 認証なしの接続口が開いている | KAFKA-AUTH-NONE、KAFKA-TLS |
| `read-all` | 全トピックを読める許可がある | KAFKA-AUTHZ-WIDE、KAFKA-PII-REACH |
| `dlq` | エラー用トピックの個人情報が読める | KAFKA-PII-REACH |
| `old-token` (OAuth のみ) | 利用者を止めたが、Kafka の権限を消し忘れた (発行済みのトークンが使える) | KAFKA-AUTH-REVOKED |

既定のイメージ (`kafka-native`) は SCRAM の認証を処理できないため、mTLS だけを試します。
SCRAM と OAuth (Keycloak) も試すには JVM 版を指定します (初回はイメージを取得します)。

```bash
KAFKA_IMAGE=docker.io/apache/kafka:4.2.0 SCRAM=1 OAUTH=1 deploy/local/e2e.sh
```

## 検証環境で実行する

```bash
java -cp 'kafka-probe/target/yata-kafka-probe-0.1.0-SNAPSHOT.jar:kafka-probe/target/dependency/*' \
  io.quarkusdroneshop.yata.probe.Main probe.json result.json
```

終了コードは、0 がすべて合格、1 が不合格あり、2 が判定できない項目ありです。

### 実行の前に

- **本番のクラスタには使いません。** 試験プログラムは、試験用のトピックに書き込み、最後に中身を全部消します。
- クラスタに印のトピック `yata.scan-allowed` を作ります。ないと何もしません。
- 試験専用の空のトピックを用意します (DLQ などの派生も含む)。空でなければ中止します。
- 利用者を用意します: 管理用、方式ごとの「許可あり」「許可なし」「止めた利用者」、個人情報を見てはいけない立場。

### 設定ファイル

秘密の値は書かず、`${env:名前}` で環境変数から読みます。`${dir}` は設定ファイルのあるフォルダーです。
項目の説明は [Config.java](../kafka-probe/src/main/java/io/quarkusdroneshop/yata/probe/Config.java) にあります。
### OAuth の設定

利用者の `properties` に `security.protocol` と `sasl.mechanism` (`OAUTHBEARER`) を書き、`oauth` を足します。

- 通常の利用者: `{"tokenUrl": "…", "clientId": "…", "clientSecret": "${env:…}"}`
- 改ざん、期限切れ、止める前に発行したトークン: `{"token": "${env:…}"}`。手元で検証せず、そのまま Kafka に送ります。

止めた利用者は、2つのことを別々に確かめられます。

- `clientId` を指定: 認可サーバーが新しいトークンを出さないか。
- `token` を指定: 止める前のトークンが Kafka で使えないか。Kafka は認可サーバーに問い合わせないので、権限を消さないと有効期限まで使えます。

`clientId` の指定では、秘密の値を書き間違えても「拒否された」になります。止める前に接続できることを確かめてください。

実際の形は、`deploy/local/e2e.sh` を動かすと `deploy/local/work/probe.json` に出ます。

## Kafka の設定の追加の確認

ACL のないトピックを参照できないか、アプリの利用者がクラスタの管理の情報を読めないか、古い版の TLS、証明書のホスト名の確認、トピックの自動作成、流量の上限を確かめます。すべて読み取りだけです。Connect、Bridge、MirrorMaker の認証、NetworkPolicy、保存データの暗号化、監査ログは調べません。

## Postgres と Iceberg の試験

対象の登録で試験の設定を書くと、診断の時に役割ごとに接続して、認証、暗号化、表の権限を確かめます。検証環境の対象だけで登録できます。データは読まず、書き込みもしません (Postgres は読み取り専用で接続して `LIMIT 0` で権限を見ます。Iceberg は参照だけです)。

- 所有の確認: Postgres は `COMMENT ON DATABASE`、Iceberg は設定した名前空間のプロパティ `yata-scan-allowed` に、対象の画面に出る値を置きます。
- 練習用: `deploy/dummy.sh up data` で、Postgres と Iceberg の「弱点あり」と「直した形」を起動して登録します。Kafka は `deploy/dummy.sh up kafka` です。

## 防御が効くかの追加の確認

- Kafka: 許可のない利用者が、グループへの参加、トピックの作成、設定の変更を拒否されるかを、診断の中で確かめます (作成と変更は確認だけで、何も変えません)。
- API と Web: 「API の試験」の設定に次を足すと、診断の時に確かめます。証明書と HTTPS の確認は、設定がなくても行います (手元の HTTP は除く)。古い版の TLS を受け付けるかは調べません。

```json
"loginLimit":{"usernameEnv":"YATA_SECRET_DUMMY_LIMIT_USER","attempts":10},
"rateLimit":{"path":"/api/shop/search","requests":30},
"logout":{"role":"一般","path":"/logout","check":"/api/shop/me"}
```

## 権限の設定 (Postgres)

対象の画面の「権限の表を開く」で、役割ごとの基本 (管理、読み書き、読むだけ、なし) を選び、違う表だけを直して確定します。確定は管理者だけで、版が増えます。確定した版があると、診断は登録の JSON の `tables` の代わりに、その版を使います。

- 個人情報の表は、基本が「管理」の役割だけが読める、が初期値です。
- 「未定」の表と、版にない表があると、表の権限の確認は合格になりません。
- 今の実際の権限は、初期値に写しません。

## 到達の一覧 (Postgres)

診断の結果の画面とレポートに、表 × 役割で、実際に読めたか、書けたかを期待と並べて出します。「許可外で届く」は指摘にもなります。「届かない」(読めるはずが読めない) は一覧に出すだけで、合否には入れません。権限の表の版を使った診断は、版の番号をレポートに残します。

## 到達の一覧 (Kafka、Iceberg)、名前の型、下書き、接続の確認

- Kafka は試験用トピックを、利用者と立場ごとに一覧にします。立場の書き込みは試しません。Iceberg は読み取りだけです。
- 権限の表に `public.sales_*` のような名前の型を足せます。表ごとの指定と未定が優先で、型が重なる場合は固定の文字が多い方を使います。当てはめた表はレポートに出ます。
- ひな形、下書きの保存 (診断には使わない)、対象の画面の「接続を確かめる」(管理者だけ) を使えます。

## Kafka の設定の画面、ACL の影響、データの経路、停止後の確認、文章からの下書き、CI

- 診断対象登録の「Kafka の設定ファイルを画面で作る」で、mTLS か SCRAM の設定ファイルをダウンロードします。OAuth の設定は、手で足します。
- Kafka の対象の画面で、ACL の変更案を入れると、増える権限と減る権限を出します。クラスタは変えません。
- 「追加診断」の「データの経路」で、同じデータの置き場所をまとめ、役割ごとの食い違いを見ます。
- Postgres と Iceberg の対象の画面で、利用者を止めた後、読めなくなるまでの時間を測れます。画面を開いている間だけ測ります。
- 権限の表で、文章から下書きを作れます (手元のモデル)。確定は人が行います。
- `deploy/ci/gate.sh` は CI の合否に使います。**ログインを有効にした環境では、まだ使えません。** Tekton のタスクは、クラスタでは未確認です。

## 試験の設定の登録と修正

Postgres、Iceberg、MCP の設定は、対象の登録の画面の入力欄で指定します。登録の後は、診断対象の一覧の「編集」で直します (管理者、検証環境の対象だけ。診断の実行中は不可)。
役割、表、ツールは行を足して入力し、読んでよい役割などはチェックで選びます。列の制限は `email=管理者; phone=管理者` の形です。変更は操作の記録に残ります。

## 読んでよい人の定義 (YAML) の取り込み

Git で管理する定義を、対象の「権限の設定」の画面で選ぶと、権限の表の下書きになります (管理者、Postgres の対象)。今の期待値との違いが表示され、「この内容で確定」するまで診断は変わりません。

```yaml
principals:        # 定義の中の名前: 対象の役割
  sales: 一般
assets:
  - name: public.orders
    readers: [sales, 管理者]
    writers: [管理者]
  - name: public.customers
    pii: true
    readers: [管理者]
```

- `readers` がない表と、役割に対応が付かない名前がある表は「未定」にします。`readers: []` は、誰も読んではいけないという指定です。
- `writers` を省くと、誰も書けない指定です。書いてよい相手は `readers` にも入れます。
- 定義にない表は、今の指定のまま残します。知らない項目があるファイルは受け付けません。
- ファイルは画面で選びます。Git のリポジトリから Yata が自分で読む機能はありません。

## 一覧の読み込みと、Kafka の ACL の突き合わせ

- **Iceberg**: 対象の「編集」の画面で「Iceberg のカタログから表を読み込む」を押すと、表の名前を足します (所有を確認した検証環境の対象だけ)。権限は読みません。足した表は読んでよい役割が空なので、選んでから保存します。
- **Kafka**: 対象の画面の「Kafka の ACL の突き合わせ」で、読んでよい人の定義を取り込むと、次の診断から `KAFKA-AUTHZ-MATRIX` として ACL と突き合わせます。接続して読み書きは試しません。

```yaml
principals:          # 定義の中の名前: Kafka の利用者
  shop: User:shop-app
assets:
  - name: orders
    readers: [shop]
    writers: [shop]
```

定義にないのに許可がある場合は「高」、定義にあるのに許可がない場合は「低」です。定義のないトピックがある間は「合格」にしません。グループの ACL、`super.users`、ACL がない場合の設定は考えません。
