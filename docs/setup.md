# 構築と運用

**日本語** | [English](setup.en.md)

ビルド、起動、ログイン、環境変数、ダミー、テストの手順です。

[README に戻る](../README.md)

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
- 実行は1件ずつです。定期実行は、この起動の中で時刻を見て始めます。1時間以内に始められなければ見送ります。内容は「すべて」「部品の検査だけ」(イメージのある対象)、「巡回だけ」(画面のある対象。画面の増減を通知し、合否は変えません) から選びます。対象の「編集」の画面で承認を必須にすると、設定の変更は承認するまで使いません。対象の設定に指定する秘密の値の名前 (`YATA_SECRET_…`) は、先に管理の「担当サイト」でサイトに割り当てます。割り当てのない名前は、登録も承認もできません。担当サイトは「tokyo/payments」のように書くと、サイトの中のプロジェクトに分けられます。保持期間を過ぎた記録は、管理の「状態」で有効にすると、件数を確かめて手動で削除できます (元に戻せません)。部品の検査だけの回は、ほかの結果を直前の回から持ち越して判定し、元の結果が7日以上前になると「判定できない」になります。
- 緊急停止は、待っている実行を取り消し、Yata が起動した診断のコンテナを止めます。
- Keycloak 側で、管理者の多要素認証を必須にしてください。Yata は確かめません。

手元で使うには、次を実行します。DB と Keycloak は Podman のコンテナ、Yata 本体はこの Mac で動きます。
画面は <http://localhost:8400> です。止めるには `deploy/podman.sh down` を実行します。データは残ります。起動中に `up` を実行すると、起動し直します。
毎回指定する値は `deploy/local.env` に書けます (例: `deploy/local.env.example`)。

```bash
deploy/podman.sh up
```

### 診断を試すダミー

起動と対象の一覧は [README のダミーアプリ](../README.md#ダミーアプリ) を見てください。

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

## ZAP の検査ルールの更新

`deploy/local/work/zap-addons/` に置いたアドオン (`.zap`) は、診断のコンテナに読み取り専用で足します。Yata が自動で取得することはありません。

歯車の「設定」→「ZAP の検査ルール」の「最新のルールを取り込む」(管理者だけ) を押すと、`pscanrules` と `retire` の
古いものを公式のリリース (`github.com/zaproxy/zap-extensions`) から取得し、大きさとハッシュ値が一覧と一致した場合だけ置きます。
操作の記録に残ります。ハッシュ値は取得先と同じ一覧から読むため、一覧そのものの改ざんは防げません。
インターネットに出られない環境では、手で置いてください。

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
