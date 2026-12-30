# Yata Security Insight

<p align="center">
  <img src="docs/banner.png" alt="Yata Security Insight。DataMesh基盤で利用できるセキュリティ診断ツール" width="100%">
</p>

Web アプリとデータ基盤の弱点を、公開前と運用中に確かめるツールです。設計は [docs/design.md](docs/design.md) にあります。

いま動くのは、**Kafka の試験プログラム** (`kafka-probe/`) と、**画面の安全モード診断、結果の取り込み、合否の判定、レポート** (`app/`) です。
画面と定期実行は `serve` で起動します。

## ビルドと単体テスト

```bash
mvn package
```

## 画面と定期実行

Keycloak のログインがないと起動しません。利用者は `yata-admin`、`yata-operator`、`yata-viewer` のグループに入れます。

```bash
YATA_OIDC_ISSUER=https://keycloak.example/realms/yata YATA_OIDC_CLIENT_SECRET=... \
YATA_DB_URL=jdbc:postgresql://localhost:5432/yata YATA_DB_USER=yata YATA_DB_PASSWORD=... \
java -jar app/target/quarkus-app/quarkus-run.jar serve
```

| 環境変数 | 内容 |
|---|---|
| `YATA_HTTP_HOST`、`YATA_HTTP_PORT` | 待ち受け (既定は `127.0.0.1:8400`) |
| `YATA_BEHIND_PROXY` | TLS を前段で終える場合は `true` |
| `YATA_SECRET_…` | 対象のログインに使う値。画面の登録では、この名前だけを指定できる |
| `YATA_FILES_DIR` | Kafka の試験の設定と署名の公開鍵を置くフォルダー (管理者が置く) |
| `YATA_WEBHOOK_URL`、`YATA_PUBLIC_URL` | 外部の通知先と、通知に書くリンクの元 |

- 担当サイトは管理の「担当サイト」で割り当てます。管理者以外は、担当サイトの対象だけを扱えます。
- 対象の登録と指摘の除外は、管理者の承認の後で有効になります。管理者が自分の申請を承認すると「自己承認」と記録します。
- 実行は1件ずつです。定期実行は、この起動の中で時刻を見て始めます。1時間以内に始められなければ見送ります。
- 緊急停止は、待っている実行を取り消し、Yata が起動した診断のコンテナを止めます。
- Keycloak 側で、管理者の多要素認証を必須にしてください。Yata は確かめません。

手元で使うには、次を実行します。DB と Keycloak は Podman のコンテナ、Yata 本体はこの Mac で動きます。
画面は <http://localhost:8400> です。止めるには `deploy/podman.sh down` を実行します。データは残ります。起動中に `up` を実行すると、起動し直します。
毎回指定する値は `deploy/local.env` に書けます (例: `deploy/local.env.example`)。

```bash
deploy/podman.sh up
```

### 診断を試すダミー

`deploy/podman.sh up` の後に、次を実行します。5つのダミーが起動し、サイト `dummy` の対象として登録されます。

```bash
deploy/dummy.sh up
```

| 対象 | URL | 内容 |
|---|---|---|
| `dummy-bad` | http://localhost:18501 | 弱点あり |
| `dummy-fixed` | http://localhost:18502 | 直した形。指摘は 0 件 |
| `dummy-spa` | http://localhost:18503 | 弱点あり。`#` の画面があり、`#ghost` は出せない |
| `dummy-keycloak` | http://localhost:18504 | Keycloak でログイン。指摘は 0 件 |
| `dummy-public` | http://localhost:18505 | ログインなし。弱点あり |

利用者は `yata-scan`、パスワードは `yata-local-only` です (ダミーだけの値)。
画面の「今すぐ診断する」で1件ずつ診断できます。`deploy/dummy.sh scan` は5つを順に診断します (10分以上かかります)。
止めるには `deploy/dummy.sh down` を実行します。対象と結果は Yata に残ります。

### 影響シミュレーション

歯車の「設定」にある「影響シミュレーション」で、脆弱性を直さない場合と直す場合の費用を比べます。
初期値の多くは仮の値です。社内の数字に置き換えて「保存する」を押します。

### ログインを外す (手元の開発用)

歯車の「設定」→「ログイン」で切り替えます。外している間は、この Mac でアクセスできる人やプログラムは、だれでも管理者です。
手元モードで 127.0.0.1 だけで待ち受けているときにだけ効きます。切り替えは操作の記録に残ります。

### 診断レポート (印刷用)

表紙、まとめ、指摘の詳細 (同じ種類は1つにまとめ、直し方と分類を付ける)、調べた範囲と調べていない範囲の順です。
新しい形になるのは、この版より後の診断です。

### AI の評価

診断レポートと指摘の詳細の「AI で評価する」は、この Mac の中のモデルを使います。指摘の種類と場所だけを渡し、値は渡しません。
接続先は OpenAI 互換の API (`YATA_AI_URL`、既定は Ollama の `http://127.0.0.1:11434/v1`)、モデルは `YATA_AI_MODEL` です。
この Mac の外の接続先は指定できません。答えは参考で、合否には使いません。

Ollama の用意と起動は次のとおりです (`brew install ollama` と `ollama pull gemma4:12b-it-q4_K_M` は最初の1回だけ)。

```bash
OLLAMA_CONTEXT_LENGTH=8192 ollama serve
```

手元で画面を試すには、次を実行します。Keycloak、DB、練習用アプリを起動して確かめた後、そのまま残します。
画面は <http://localhost:18388>、利用者は `yata-admin1`、`yata-op1`、`yata-view1` です (パスワードは `deploy/local/ui-realm.py`)。

```bash
KEEP=1 deploy/local/e2e-stage4.sh
```

イメージと Kafka の対象を画面の仕組みで実行する確認は、`e2e-stage2.sh` の後に `deploy/local/e2e-stage4-engines.sh` を実行します。

Yata の画面を Yata で診断するには `deploy/local/self-check.sh` を実行します。

## 合否の判定とレポート

`app/` はコマンドとして動きます。指摘の履歴は PostgreSQL に残します。

```bash
java -jar app/target/quarkus-app/quarkus-run.jar <コマンド> ...
```

| コマンド | 内容 |
|---|---|
| `scan-web --target 名前 --config 設定.json --out 結果.json` | ZAP で画面を安全モードで診断し、調べた画面の割合を出す |
| `scan-image --target 名前 (--image イメージ \| --input tar) --out 結果.json` | Trivy で脆弱性、サポート切れの OS、秘密情報を調べる |
| `verify-signature --target 名前 --image 名前@sha256:… --key cosign.pub --out 結果.json` | cosign で署名を確かめる |
| `import-rhacs --target 名前 --scan roxctl.json [--digest …] [--feed-date …] --out 結果.json` | `roxctl image scan --output json` を取り込む (脆弱性だけ) |
| `evaluate --target 名前 --kind image,kafka --result 結果.json … --report フォルダー` | 合否を出し、`report.html` と `report.json` を作る |

`evaluate` の終了コードは、0 が合格、1 が不合格、2 が判定できない、です。
レポートは A4 で印刷できる HTML です。PDF はブラウザの印刷で作ります。

環境変数: `YATA_MODE` (`local` が既定。結果は「参考」)、`YATA_DB_URL`、`YATA_DB_USER`、`YATA_DB_PASSWORD`、
`YATA_TRIVY_OFFLINE` (`true` なら脆弱性情報を更新しない)、
`YATA_COSIGN_TLOG` (`false` なら公開の記録 Rekor を確かめない。`local` モードだけ)。

署名の対象と部品の検査の対象は、同じ sha256 のイメージにします。部品の検査を tar (`--input`) で行うと
sha256 がわからないため、署名の確認は失敗になります。

手元の通し確認は、下の Kafka の通し確認を実行した後で、次を実行します。

```bash
deploy/local/e2e-stage2.sh
```

Trivy、cosign、Podman を使います。署名の確認は、手元だけで待ち受ける試験用のレジストリ
(`deploy/local/registry.py`) と使い捨ての鍵で行い、署名の情報を外部に送りません。

## 画面の診断

**許可を得た対象にだけ使います。** 対象の `/.well-known/yata-scan-allowed` に、設定の `ownershipToken` と同じ値を置きます。
値が合わないと診断しません。攻撃の要求は送らず、リンクだけをたどります。ただし、リンクを開くだけでデータが変わる作りのアプリには影響があります。
そのパスは `excludes` に書きます。

```json
{"baseUrl": "https://app.example", "ownershipToken": "…", "startPath": "/", "maxMinutes": 5,
 "login": {"pageUrl": "https://app.example/login", "usernameEnv": "WEB_USER", "passwordEnv": "WEB_PASSWORD",
           "loggedInText": "ログアウト", "checkPath": "/", "sessionCookie": "SID"},
 "screens": ["/orders", "/settings"],
 "excludes": [{"pattern": "/logout", "reason": "ログアウトする", "approvedBy": "担当者"}]}
```

- 利用者は、診断専用で権限の小さいものを使います。パスワードは環境変数で渡し、ファイルに書きません。
- `screens` は登録する画面の一覧です。リンクがない画面は、ここに書かないと割合の分母に入りません。
- 環境変数: `YATA_CONTAINER_RUNNER` (既定は `podman`)、`YATA_ZAP_IMAGE`、`YATA_ZAP_NETWORK`。
- `#` で切り替わる画面 (`#domains` など) は、ブラウザで1つずつ開きます。行き先のない `#` と同じ表示や、
  `#` のない元の画面と同じ表示なら「調べられなかった画面」に数えます。数字の違いは、同じ表示とみなします。
  開くのは合わせて 60 画面までです。ログインの画面は、ユーザー名とパスワードを一度に入力する形だけに対応します。
- 別のサイトのログイン画面 (Keycloak など) の応答は、対象の指摘にしません。
  パスワードの入力欄がない形 (ユーザー名だけを先に入力する画面など) は、除けません。
- 判定は `evaluate --kind web` で行います。割合が 90% 未満なら不合格です。

通し確認は、次を実行します。

```bash
deploy/local/e2e-stage3.sh
```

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
項目の説明は [Config.java](kafka-probe/src/main/java/io/quarkusdroneshop/yata/probe/Config.java) にあります。
### OAuth の設定

利用者の `properties` に `security.protocol` と `sasl.mechanism` (`OAUTHBEARER`) を書き、`oauth` を足します。

- 通常の利用者: `{"tokenUrl": "…", "clientId": "…", "clientSecret": "${env:…}"}`
- 改ざん、期限切れ、止める前に発行したトークン: `{"token": "${env:…}"}`。手元で検証せず、そのまま Kafka に送ります。

止めた利用者は、2つのことを別々に確かめられます。

- `clientId` を指定: 認可サーバーが新しいトークンを出さないか。
- `token` を指定: 止める前のトークンが Kafka で使えないか。Kafka は認可サーバーに問い合わせないので、権限を消さないと有効期限まで使えます。

`clientId` の指定では、秘密の値を書き間違えても「拒否された」になります。止める前に接続できることを確かめてください。

実際の形は、`deploy/local/e2e.sh` を動かすと `deploy/local/work/probe.json` に出ます。

## ZAP の検査ルールの更新

`deploy/local/work/zap-addons/` に置いたアドオン (`.zap`) は、診断のコンテナに読み取り専用で足します。Yata は取得しません。
取得元は公式の一覧 `zaproxy/zap-admin` の `ZapVersions-2.17.xml` で、ハッシュ値を照合してから置きます。

`deploy/podman.sh` で起動すると、診断のたびにこの一覧を読み、`pscanrules` と `retire` が最新かを確かめます。
判定に使うルールの日付は「最新だと最後に確かめた日時」です。新しい版がある場合は日付が進まず、14日を過ぎると古い扱いになります。
`YATA_ZAP_VERSIONS_URL` を空にすると確かめません (日付はイメージの作成日)。

ZAP 本体も、診断のたびに Docker Hub の `zaproxy/zap-stable:latest` のダイジェストを手元と比べます。
違う場合と、ルールに新しい版がある場合は、通知 (ベル) に一度だけ出します。取得はしません。
`YATA_ZAP_IMAGE` を変えた場合は `YATA_ZAP_RELEASE_URL` も合わせるか、空にします。

## テスト

Java のテストは Maven で、画面の中の判定と英語への置き換えは Node.js 18 以降で流します。追加のライブラリは使いません。

```bash
mvn -o package
```

```bash
node --test app/src/test/js/
```

## API の試験

「試験」の「API の試験」で、検証環境の対象の API を役割ごとに参照 (GET) だけで呼びます。未ログインや一般の利用者が呼べてはいけない API を呼べないか、応答に弱点 (他のサイトからの読み取りの許可、個人情報らしい値、内部の情報が出るエラー、保存できる応答、種類の推測) がないかを見ます。記録するのは呼べたかどうかと弱点の種類だけで、本文と値は残しません。呼ぶ API を保存してある対象を「診断」すると、この試験も一緒に行い、指摘、合否、診断レポートに入ります (呼べてはいけない API と他のサイトからの読み取りの許可は高、個人情報らしい値とエラーは中、ほかは低)。実行できなければ「判定できない」になります。タブの「試す」の結果は、レポートに入りません。更新や削除の API、攻撃の文字列を送る試験はしません。

## MCP サーバの試験

対象の登録で「MCP サーバの試験の設定」を書くと、診断の時に MCP サーバ (Streamable HTTP) へ役割ごとに接続します。検証環境の対象だけで登録でき、対象の `/.well-known/yata-scan-allowed` に所有確認の値を置きます。

```json
{"baseUrl":"http://localhost:18506","path":"/mcp",
 "roles":[{"name":"一般","tokenEnv":"YATA_SECRET_DUMMY_MCP_USER"},{"name":"管理者","tokenEnv":"YATA_SECRET_DUMMY_MCP_ADMIN"}],
 "tools":[{"name":"search_orders","allow":["一般","管理者"]},{"name":"delete_order","allow":["管理者"]}]}
```

確かめるのは、認証なしの接続、役割ごとに見えるツール、説明文の不審な指示と見えない文字と個人情報らしい値、接続元 (Origin) の確認です。ツールは実行しません。練習用のサーバは `python3 -I dummy/mcp.py 18506 bad 所有確認の値のファイル` で起動します (`fixed` は直した形)。

## Postgres と Iceberg の試験

対象の登録で試験の設定を書くと、診断の時に役割ごとに接続して、認証、暗号化、表の権限を確かめます。検証環境の対象だけで登録できます。データは読まず、書き込みもしません (Postgres は読み取り専用で接続して `LIMIT 0` で権限を見ます。Iceberg は参照だけです)。

- 所有の確認: Postgres は `COMMENT ON DATABASE`、Iceberg は設定した名前空間のプロパティ `yata-scan-allowed` に、対象の画面に出る値を置きます。
- 練習用: `deploy/dummy-db.sh up 値 値` (ポート 18508 と 18509)、`python3 -I dummy/iceberg.py 18510 bad 値のファイル`。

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

## Kafka の設定の追加の確認

ACL のないトピックを参照できないか、アプリの利用者がクラスタの管理の情報を読めないか、古い版の TLS、証明書のホスト名の確認、トピックの自動作成、流量の上限を確かめます。すべて読み取りだけです。Connect、Bridge、MirrorMaker の認証、NetworkPolicy、保存データの暗号化、監査ログは調べません。

## 到達の一覧 (Postgres)

診断の結果の画面とレポートに、表 × 役割で、実際に読めたか、書けたかを期待と並べて出します。「許可外で届く」は指摘にもなります。「届かない」(読めるはずが読めない) は一覧に出すだけで、合否には入れません。権限の表の版を使った診断は、版の番号をレポートに残します。

## 権限の変化の通知、MCP のツールの固定、SARIF

- 到達の一覧がある対象は、前回より届く範囲が増えると、件数を通知します。
- MCP の結果の画面で定義を承認すると、次の診断から、変わったツールと増えたツールを指摘します (管理者だけ)。残すのはハッシュ値で、説明文は残しません。
- 結果の画面から SARIF 2.1.0 を出力できます。

## 到達の一覧 (Kafka、Iceberg)、名前の型、下書き、接続の確認

- Kafka は試験用トピックを、利用者と立場ごとに一覧にします。立場の書き込みは試しません。Iceberg は読み取りだけです。
- 権限の表に `public.sales_*` のような名前の型を足せます。表ごとの指定と未定が優先で、型が重なる場合は固定の文字が多い方を使います。当てはめた表はレポートに出ます。
- ひな形、下書きの保存 (診断には使わない)、対象の画面の「接続を確かめる」(管理者だけ) を使えます。

## 利用者ごとのデータ、列と行の権限、個人情報の候補、HAR

- API の試験の設定に `"bola":{"path":"/api/orders/{id}","ids":{"役割A":"1001","役割B":"2002"}}` を足すと、相手の ID を指定して読めないかを確かめます (GET だけ)。
- Postgres の表の設定に `"columns":{"email":["管理者"]}` (読んでよい役割) と `"rowLimited":["一般"]` (行の制限が効くはずの役割) を足せます。指定した場合だけ確かめます。行の制限は設定を確かめるだけで、行は読みません。
- 権限の表で「対象から表を読み込む」と、列の名前から個人情報の候補を出します。印は人が付けます。
- サイト登録で HAR を選ぶと、画面と除外の欄を埋めます。ファイルは送りません。
