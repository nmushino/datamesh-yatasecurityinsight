# 診断の実行とレポート

**日本語** | [English](testing.en.md)

合否の判定、画面の診断、API と MCP の試験、レポートの説明です。

[README に戻る](../README.md)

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
手元モードの結果は「参考 (問題なし)」「参考 (問題あり)」「参考 (判定できない)」のどれかになります。「判定できない」は、指摘はなくても、ルールが古いなどで確かめきれない場合です。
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

## API の試験

「試験」の「API の試験」で、検証環境の対象の API を役割ごとに参照 (GET) だけで呼びます。未ログインや一般の利用者が呼べてはいけない API を呼べないか、応答に弱点 (他のサイトからの読み取りの許可、個人情報らしい値、内部の情報が出るエラー、保存できる応答、種類の推測) がないかを見ます。記録するのは呼べたかどうかと弱点の種類だけで、本文と値は残しません。呼ぶ API を保存してある対象を「診断」すると、この試験も一緒に行い、指摘、合否、診断レポートに入ります (呼べてはいけない API と他のサイトからの読み取りの許可は高、個人情報らしい値とエラーは中、ほかは低)。実行できなければ「判定できない」になります。タブの「試す」の結果は、レポートに入りません。更新や削除の API、攻撃の文字列を送る試験はしません。

## MCP サーバの試験

対象の登録で「MCP サーバの試験の設定」を書くと、診断の時に MCP サーバ (Streamable HTTP) へ役割ごとに接続します。検証環境の対象だけで登録でき、対象の `/.well-known/yata-scan-allowed` に所有確認の値を置きます。

```json
{"baseUrl":"http://localhost:18506","path":"/mcp",
 "roles":[{"name":"一般","tokenEnv":"YATA_SECRET_DUMMY_MCP_USER"},{"name":"管理者","tokenEnv":"YATA_SECRET_DUMMY_MCP_ADMIN"}],
 "tools":[{"name":"search_orders","allow":["一般","管理者"]},{"name":"delete_order","allow":["管理者"]}]}
```

確かめるのは、認証なしの接続、役割ごとに見えるツール、説明文の不審な指示と見えない文字と個人情報らしい値、接続元 (Origin) の確認です。ツールは実行しません。練習用のサーバは `deploy/dummy.sh up data` で起動して登録します。

## 利用者ごとのデータ、列と行の権限、個人情報の候補、HAR

- API の試験の設定に `"bola":{"path":"/api/orders/{id}","ids":{"役割A":"1001","役割B":"2002"}}` を足すと、相手の ID を指定して読めないかを確かめます (GET だけ)。
- Postgres の表の設定に `"columns":{"email":["管理者"]}` (読んでよい役割) と `"rowLimited":["一般"]` (行の制限が効くはずの役割) を足せます。指定した場合だけ確かめます。行の制限は設定を確かめるだけで、行は読みません。
- 権限の表で「対象から表を読み込む」と、列の名前から個人情報の候補を出します。印は人が付けます。
- 診断対象登録で HAR を選ぶと、画面と除外の欄を埋めます。ファイルは送りません。

## 権限の変化の通知、MCP のツールの固定、SARIF

- 到達の一覧がある対象は、前回より届く範囲が増えると、件数を通知します。
- MCP の結果の画面で定義を承認すると、次の診断から、変わったツールと増えたツールを指摘します (管理者だけ)。残すのはハッシュ値で、説明文は残しません。
- 結果の画面から SARIF 2.1.0 を出力できます。

## 修正の連絡

指摘を直したと連絡を受けたら、指摘の画面の「修正の連絡あり」で、連絡してきた人、日付、対応の内容を記録します (担当サイトの診断担当と管理者)。
連絡だけでは直ったことにせず、次の診断で「修正を確認」「直っていない」「確認できない」に分けます。「直っていない」は通知します。
結果の一覧と印刷用レポートに、表示する時点の状態を出します。保存した診断結果と合否は変えません。

## 外部の検査の結果の取り込み (OpenSCAP、RHACS)

対象の画面の「外部の検査の結果」で、ファイルを選んで取り込みます (管理者)。次の診断から、判定とレポートに入ります。

| 取り込むもの | 作り方の例 |
|---|---|
| OpenSCAP の results か ARF | `oscap xccdf eval --profile <プロファイル> --results results.xml <SSG の ds ファイル>` |
| RHACS | `roxctl image scan --image <イメージ> --output json` |

- OpenSCAP は、不合格のルールを指摘にします (重要度は high が「高」、medium が「中」、ほかは「低」)。検査の出力は読みません。
- エラーや不明のルールがある場合と、検査から7日以上たった結果は、「判定できない」になります。
- Compliance Operator の ARF が圧縮されている場合は、展開してから取り込みます。
- 「取り消す」と、その指摘も消えます。過去のレポートは残ります。ファイルの大きさは 30MB までです。

## 他の道具の SARIF、合格の条件、証跡

- **SARIF**: 対象の画面の「外部の検査の結果」で取り込みます。初めは参考の表示だけで、「合否に入れる」を選ぶと次の診断から判定に入ります。指摘の本文とコードの抜き出しは読みません。重要度は `security-severity` (7以上が高、4以上が中)、なければ `level` (error が高、warning が中) で決めます。
- **合格の条件**: 「ルール設定」で、管理者が画面の割合の下限 (50〜100%) を変えられます。90% 以外で判定した結果は、ルールの版に下限が付きます。「高」0件の条件は変えられません。
- **証跡**: 対象の画面の「監査に出す証跡」で、権限の表の版と承認者、最新の診断で試した組、判定、除外、修正の連絡を JSON で出します。
