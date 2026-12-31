# Yata Security Insight

<p align="center">
  <img src="docs/banner.png" alt="Yata Security Insight。DataMesh基盤で利用できるセキュリティ診断ツール" width="100%">
</p>

<p align="right">

**日本語** | [English](README.en.md)

</p>

Web、API、データ基盤 (Kafka、Postgres、Iceberg) の弱点を、公開前と運用中に確かめる Quarkus 製の診断ツール。
自分が管理している、または許可を得た環境にだけ使ってください。

## なぜ作ったか

データメッシュでは、画面や API を守るだけでは足りません。**データが通るすべての場所で、読んではいけない人が
実際に読めないこと**まで確かめる必要があります。次の課題があったため、作りました。

- Kafka を中心とするデータメッシュ基盤が、安全であることを確かめるツールがない
- インテグレーションの間で、データが守られていることを確認できない
- Web、API、データ基盤を、まとめて検査できるものが見当たらなかった

詳しくは [なぜ作ったか](docs/why.md) を見てください。

## 機能一覧

| 分類 | 機能 | 詳細 |
|---|---|---|
| 画面の診断 | 安全モードの診断 (ZAP)、調べた画面の割合、ログイン、HAR からの画面の一覧 | [診断](docs/testing.md#画面の診断) |
| API と MCP | 役割ごとに呼べる API、応答の弱点、ほかの利用者のデータ (BOLA)、ログイン試行と呼び出しの制限、MCP のツールと説明文、定義の固定 | [診断](docs/testing.md#api-の試験) |
| イメージ | 脆弱性、サポート切れの OS、秘密情報、署名の確認、RHACS の結果の取り込み (コマンド) | [合否](docs/testing.md#合否の判定とレポート) |
| Kafka | 認証、認可、TLS、ブローカーの設定、個人情報の到達、スキーマの互換性 | [データ基盤](docs/data-platform.md) |
| Postgres と Iceberg | 認証、暗号化、表・列・行の権限 | [データ基盤](docs/data-platform.md#postgres-と-iceberg-の試験) |
| 権限の管理 | 権限の表と版、名前の型、文章からの下書き、到達の一覧、データの経路、ACL の影響、停止後の確認 | [データ基盤](docs/data-platform.md#権限の設定-postgres) |
| レポート | 合否、前回との差分、印刷用レポート、部品ごとのまとめ、影響シミュレーション、JSON / SARIF | [診断](docs/testing.md) |
| 運用 | ダッシュボード、定期実行、通知、除外の承認、担当サイト、操作の記録、緊急停止、日英切り替え、CI の合否 | [構築と運用](docs/setup.md) |

## MCP サーバのセキュリティ監査

AI エージェントにデータや操作を渡す MCP サーバ (Streamable HTTP) を、役割ごとに接続して調べます。

| 確かめること | 確認 ID |
|---|---|
| 認証なしで接続できないか | `MCP-AUTH` |
| 見えてはいけない役割にツールが見えないか、承認した後に定義が変わっていないか | `MCP-TOOLS` |
| ツールの説明に、不審な指示や見えない文字がないか (ツールポイズニング) | `MCP-DESCRIPTION` |
| ツールの説明に個人情報らしい値がないか | `MCP-PII` |
| 接続元 (Origin) を確かめているか | `MCP-ORIGIN` |

ツールは呼び出しません。使い方は [MCP サーバの試験](docs/testing.md#mcp-サーバの試験) を見てください。

## 前提となるツールと環境

| 使う機能 | 必要なもの |
|---|---|
| 手元で動かす | macOS、Podman (`podman machine`)、Java 21、Maven。DB と Keycloak は Podman、本体はこの Mac で動きます |
| 画面の診断 | ZAP のコンテナ (`zaproxy/zap-stable`) |
| イメージの診断 | Trivy、cosign (署名の確認) |
| Kafka の試験 | 検証用のクラスタ、試験用の利用者と空のトピック ([実行の前に](docs/data-platform.md#実行の前に)) |
| AI の評価と下書き (任意) | この Mac の中の Ollama など |
| 画面の中の判定のテスト | Node.js 18 以降 |

### Red Hat の製品・ツール

手元で動かすのに、Red Hat のサブスクリプションは必要ありません。次は、使える場面と、確かめた範囲です。

| 製品・ツール | 使う所 | 状況 |
|---|---|---|
| [Red Hat Universal Base Image (UBI) 9](https://catalog.redhat.com/software/base-images) | Web のダミー (`ubi9/python-312`)、Tekton のタスク | ダミーは確認済み。取得にログインは不要 |
| [Red Hat Advanced Cluster Security (RHACS)](https://docs.redhat.com/ja/documentation/red_hat_advanced_cluster_security_for_kubernetes) | **連携**: `roxctl image scan --output json` の結果を画面から取り込み、判定とレポートに入れる | 任意。サンプルで確認。実際の RHACS の出力では未確認。API での直接の接続はありません |
| [OpenSCAP](https://www.open-scap.org/) / SCAP Security Guide | **連携**: OS の設定の検査結果 (XCCDF の results、ARF) を画面から取り込む | 任意。サンプルで確認。実際の `oscap` の出力では未確認 |
| [OpenShift Pipelines](https://docs.redhat.com/ja/documentation/red_hat_openshift_pipelines) (Tekton) | CI の合否 (`deploy/ci/tekton-task.yaml`) | 任意。クラスタでは未確認 |
| [Streams for Apache Kafka](https://docs.redhat.com/ja/documentation/red_hat_streams_for_apache_kafka) | Kafka の試験の対象 | 手元の Apache Kafka で確認。製品では未確認 |
| [OpenShift](https://docs.redhat.com/ja/documentation/openshift_container_platform) | 診断の対象を動かす基盤 | Yata を配備する手順は、まだありません |

### RHTSSC、RHACS との関係

[Red Hat Trusted Software Supply Chain (RHTSSC)](https://www.redhat.com/ja/solutions/trusted-software-supply-chain) と RHACS は、部品とイメージを作る流れと、動いているコンテナを守ります。Yata はそれを置き換えず、**動いているアプリ、API、データの権限**を確かめます。結果を1つの判定とレポートにまとめる側です。

| 製品 | 受け持ち | Yata とのつながり |
|---|---|---|
| Trusted Artifact Signer (Sigstore) | 成果物への署名と検証の記録 | 公開鍵を指定して、`cosign` でイメージの署名を確かめる。透明性ログの確認は設定で有効にできます。鍵なし (keyless) の署名と、自前の透明性ログの指定には未対応。製品では未確認 |
| Trusted Profile Analyzer | SBOM と VEX による部品の分析 | **ファイルで連携**。SBOM (CycloneDX、SPDX) と VEX を出力し、登録した SBOM と VEX を診断に使います。API での連携はありません |
| Advanced Cluster Security (RHACS) | イメージの脆弱性、配備のポリシー、実行時の検知 | イメージの検査結果 (`roxctl`) を取り込む。ポリシーの違反と実行時の検知は取り込みません |

## データメッシュで調べる範囲

```mermaid
flowchart LR
  Y[Yata] -->|画面の診断| W[Web の画面]
  Y -->|役割ごとに参照| A[API / MCP]
  Y -->|部品と署名| C[コンテナイメージ]
  Y -->|認証・認可・到達| K[Kafka]
  Y -->|権限を確かめる| P[(Postgres)]
  Y -->|権限を確かめる| I[(Iceberg)]
  W --> A
  A --> K
  A --> P
  K --> I
```

| 方針 | 内容 |
|---|---|
| 期待と実際を分ける | 読んでよい人は人が決めます。今の実際の権限を、期待値に写しません |
| 読み取りを基本にする | 書き込むのは、Kafka の試験専用のトピックだけです (最後に消します) |
| 調べていないことを残す | 未定や判定できない項目は、合格にしません |

## はじめる

macOS では、先に `podman machine start` をします。

```bash
deploy/podman.sh up
```

画面は http://localhost:8400 です。止めるときは `deploy/podman.sh down` です (データは残ります)。
ログイン、環境変数、毎回指定する値は [構築と運用](docs/setup.md) を見てください。

### ダミーアプリ

`deploy/podman.sh up` の後で、次を実行すると、練習用の対象が起動して、サイト `dummy` に登録されます。
何を用意するかは、後ろに指定します (省略すると `web`)。

```bash
deploy/dummy.sh up
```

```bash
deploy/dummy.sh up data
```

```bash
deploy/dummy.sh up kafka
```

```bash
deploy/dummy.sh up image
```

`deploy/dummy.sh up all` は全部、`deploy/dummy.sh scan` は登録したダミーを順に診断します (時間がかかります)。
`deploy/dummy.sh down` で全部止めます。対象と結果は Yata に残ります。

画面の「設定」→「初期化とダミー」でも、ダミーの対象を登録できます (起動は `deploy/dummy.sh` で行います)。同じ画面の「すべてを初期化」(手元モードの管理者だけ) は、対象と結果を消します。操作の記録は残ります。

| 指定 | 対象 | ポート | 内容 |
|---|---|---|---|
| `web` | `dummy-bad` / `dummy-fixed` | 18501 / 18502 | 画面の弱点あり / 直した形 |
| | `dummy-spa` | 18503 | `#` で切り替わる画面。弱点あり |
| | `dummy-keycloak` | 18504 | Keycloak でログイン |
| | `dummy-public` | 18505 | ログインなし。弱点あり |
| `data` | `dummy-pg-bad` / `dummy-pg-fixed` | 18508 / 18509 | 表の権限の漏れ、暗号化なし / 直した形 |
| | `dummy-iceberg-bad` / `dummy-iceberg-fixed` | 18510 / 18511 | カタログの権限の漏れ / 直した形 (HTTP のため TLS の指摘は残ります) |
| | `dummy-mcp-bad` / `dummy-mcp-fixed` | 18506 / 18507 | MCP サーバの弱点あり / 直した形 |
| `kafka` | `dummy-kafka` | 19095 | 試験用の Kafka。全トピックを読める許可がある構成 |
| `image` | `dummy-image` | 15055 | 試験用のレジストリに置いたイメージ |

- Web のダミーのログイン情報は、下の表のとおりです。
- Kafka は同時に1つの構成です。`deploy/dummy.sh up kafka clean` で直した形にします。ほかに `no-auth`、`dlq`、`admin-open`、`weak-config`、`default-allow` があります。`keytool` を使います。
- `data` は `openssl`、`image` は Trivy (診断の時) を使います。初回は、コンテナのイメージを取得します。

#### ダミーのログイン情報

手でログインするときや、「ブラウザで記録する」で操作するときに使います。どの値もダミー専用です。

| 対象 | URL | 利用者名 | パスワード | 備考 |
|---|---|---|---|---|
| `dummy-bad` | http://localhost:18501 | `yata-scan` | `yata-local-only` | |
| `dummy-fixed` | http://localhost:18502 | `yata-scan` | `yata-local-only` | |
| `dummy-spa` | http://localhost:18503 | `yata-scan` | `yata-local-only` | |
| `dummy-keycloak` | http://localhost:18504 | `yata-scan` | `yata-local-only` | Keycloak (18580) の画面に移ってログインします |
| `dummy-public` | http://localhost:18505 | なし | なし | ログインはありません |
| `dummy-totp` | http://localhost:18520 | `yata-scan` | `yata-local-only` | ワンタイムパスワードの種 (Base32): `JBSWY3DPEHPK3PXP` |

- `dummy-bad` と `dummy-fixed` には、権限の比較で使う管理者 `yata-scan-admin` もいます (パスワードは同じ)。
- 診断の設定では、値でなく環境変数の名前 (`YATA_SECRET_DUMMY_USER`、`YATA_SECRET_DUMMY_PASSWORD`、`YATA_SECRET_DUMMY_TOTP`) を指定します。

## 使う順番

最初の画面はダッシュボードです。

1. 「診断対象」→「診断対象登録」で、対象を登録します。管理者以外の登録は、管理者の承認の後で使えます。
2. 対象の画面で、所有確認の値を対象に置き、「接続を確かめる」を押します。
3. Postgres の対象は、「権限の表を開く」で、読んでよい人を決めて確定します。
4. 「今すぐ診断する」を押します。「診断状況」で進みを、「診断レポート」で結果を見ます。
5. 指摘を直して、もう一度診断します。定期実行も設定できます。

## 制限

- 画面の診断は、初期設定ではリンクをたどるだけで、攻撃の要求を送りません。検証環境の対象だけ、管理者が「能動的な検査」を有効にできます。ZAP の標準の検査で SQL インジェクションや XSS などの要求を送るので、データが壊れることがあります。戻せるテスト用のデータを使ってください。独自の攻撃コードは持ちません。
- OpenMetadata は、表の一覧の JSON を取り出して「権限の表」の画面で読み込みます。直接の接続はしません。実物の OpenMetadata では未確認です。
- `deploy/helm/yata` と `deploy/container/Containerfile` は、本体だけを動かします (検証用の Postgres と Route は、チャートで作れます。Keycloak と Secret は先に用意します)。Trivy とコンテナの実行環境がないので、イメージの部品の検査と画面の診断は動きません。クラスタには配備して確かめていません。
- Kafka の試験は、本番のクラスタには使いません。
- Connect、Bridge、MirrorMaker の認証、NetworkPolicy、保存データの暗号化、監査ログは調べません。
- 画面の設定で作れる Kafka の認証方式は、mTLS と SCRAM です。OAuth は手で足します。
- 対象の設定は、一覧の「編集」で直せます (管理者。サイトと環境は変えられません)。Postgres、Iceberg、MCP、BOLA は検証環境の対象だけです (BOLA は「API の試験」の保存が先に必要です)。
- ログインが有効な環境で `deploy/ci/gate.sh` を使うには、CI 用の Keycloak クライアント (サービスアカウント、`yata-operator`、担当サイト) を作り、Yata の `YATA_OIDC_CI_CLIENTS` にクライアント ID を指定して、`YATA_TOKEN_URL`、`YATA_CLIENT_ID`、`YATA_CLIENT_SECRET` を渡します。Tekton のタスクは、クラスタでは未確認です。
- 依存関係のファイル (pom.xml、package-lock.json、requirements.txt など) は、対象の画面で登録すると次の診断で調べます。外部には通信しないので、pom.xml の間接の依存は手元の Maven のキャッシュにある分だけです。requirements.txt は書いてある部品だけです。
- API の仕様からの試験は、OpenAPI (JSON) の参照 (GET) だけです。GraphQL と書き込みの API は呼びません。
- ログインは、利用者名とパスワード、ワンタイムパスワード (TOTP) に対応します。SMS、プッシュ通知、パスキーは対応しません。TOTP は練習用のダミーで確かめました。実際の認証サーバーでは未確認です。
- 担当は「サイト」か「サイト/プロジェクト」の単位で割り当てます。合格の条件と通知先は全体で共通です。
- 確かめたのは、手元の練習用の環境です。OpenShift 上の実際の基盤では確かめていません。
- 使われている技術の解析: 画面の URL を登録した対象は、外から分かる部品と版を一覧にし、版の分かる JavaScript の部品を脆弱性と照合します。サーバー側の部品のほとんどは外から分かりません。
- Git リポジトリの解析: 対象の「Git」に https の URL を登録すると、依存する部品と秘密情報を調べます。
- まだないもの: データカタログ (OpenMetadata) への直接の接続。
- 「ブラウザで記録する」は手元の起動だけで使えます。先に `podman build -t localhost/yata-recorder recorder` でイメージを作ります (Playwright のイメージなどを取得します。数 GB)。`recorder/` を更新したときは、作り直してください。

## ドキュメント

| 章 | 内容 |
|---|---|
| [なぜ作ったか](docs/why.md) | 作成の理由と、大事にしていること |
| [構築と運用](docs/setup.md) | 起動、ログイン、環境変数、ZAP の更新、テスト |
| [診断の実行とレポート](docs/testing.md) | 画面、API、MCP、合否の判定 |
| [データ基盤の試験](docs/data-platform.md) | Kafka、Postgres、Iceberg、権限の管理 |
| [設計](docs/design.md) | 全体の設計 |

## 参考リンク

| 技術 | 使っている所 |
|---|---|
| [Quarkus](https://ja.quarkus.io/) | 本体 |
| [ZAP](https://www.zaproxy.org/docs/) | 画面の診断 |
| [Trivy](https://trivy.dev/)、[cosign](https://docs.sigstore.dev/) | イメージの診断と署名 |
| [Apache Kafka のセキュリティ](https://kafka.apache.org/documentation/#security) | Kafka の試験 |
| [PostgreSQL](https://www.postgresql.org/docs/)、[Apache Iceberg の REST カタログ](https://iceberg.apache.org/) | データの権限の試験 |
| [Keycloak](https://www.keycloak.org/documentation) | ログイン |
| [Podman](https://podman.io/docs) | 実行環境 |
| [SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) | 結果の出力 |

## ライセンス

[LICENSE](LICENSE) を見てください。
