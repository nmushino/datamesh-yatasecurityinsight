package io.quarkusdroneshop.yata.domain.report;

import java.util.Map;

/** 確認の種類ごとの説明。指摘のレポートに載せる。 */
record Guidance(String about, String impact, String fix, String cwe, String owasp) {

    private static final String MISCONFIG = "A05 セキュリティの設定の不備";
    private static final String COMPONENT = "A06 脆弱で古くなったコンポーネント";
    private static final String ACCESS = "A01 アクセス制御の不備";
    private static final String AUTHN = "A07 識別と認証の失敗";

    private static final Guidance OTHER = new Guidance("画面の受動検査が、注意が必要な点を見つけました。",
            "内容によって異なります。指摘の名前を確かめてください。",
            "指摘の名前に対応する対策を確かめて、直すか、理由を付けて除外を申請します。", null, null);

    private static final Map<String, Guidance> BY_CHECK = Map.ofEntries(
            Map.entry("WEB-HEADERS", new Guidance("ブラウザに守り方を伝える応答ヘッダーがありません。",
                    "別の不備があったときに、ブラウザで被害を抑えられません。",
                    "Content-Security-Policy、X-Content-Type-Options: nosniff、(HTTPS では) Strict-Transport-Security を付けます。",
                    "CWE-693", MISCONFIG)),
            Map.entry("WEB-CLICKJACKING", new Guidance("他のサイトの枠 (frame) の中に画面を表示できます。",
                    "利用者が気付かないまま、ボタンを押させられる恐れがあります。",
                    "Content-Security-Policy の frame-ancestors 'none'、または X-Frame-Options: DENY を付けます。",
                    "CWE-1021", MISCONFIG)),
            Map.entry("WEB-COOKIE", new Guidance("Cookie に守りの属性がありません。",
                    "Cookie が盗まれたり、他のサイトからの要求に使われたりする恐れがあります。",
                    "セッションの Cookie に HttpOnly、Secure、SameSite を付けます。", "CWE-1004 / CWE-614", MISCONFIG)),
            Map.entry("WEB-PII", new Guidance("応答に、個人情報らしい形の値があります。ログインがある対象では、ログインせずに読める場所だけを指摘します。",
                    "本物の値なら、情報の漏えいになります。",
                    "画面に必要な項目だけを返し、番号は一部を伏せて表示します。テスト用の値かどうかも確かめます。",
                    "CWE-359", ACCESS)),
            Map.entry("WEB-SERVER-VERSION", new Guidance("応答から、サーバーやソフトのバージョンが分かります。",
                    "バージョンに合った既知の弱点を探す手がかりになります。", "Server や X-Powered-By のヘッダーを消すか、バージョンを出さない設定にします。",
                    "CWE-200", MISCONFIG)),
            Map.entry("WEB-ERROR-DISPLAY", new Guidance("エラーの画面に、内部の情報が出ています。",
                    "内部の作りが分かり、次の攻撃の手がかりになります。",
                    "利用者には一般的な文だけを出し、詳しい内容はサーバーの記録に残します。", "CWE-209", MISCONFIG)),
            Map.entry("WEB-JS-LIB", new Guidance("既知の弱点がある JavaScript のコンポーネントを使っています。",
                    "コンポーネントの弱点を通して、画面で不正な処理が動く恐れがあります。", "弱点が直ったバージョンに更新します。使っていなければ外します。",
                    "CWE-1104", COMPONENT)),
            Map.entry("CONTAINER-VULN", new Guidance("イメージの中のコンポーネントに、既知の脆弱性があります。",
                    "脆弱性によって、情報の漏えいや不正な操作につながります。",
                    "直ったバージョンのあるコンポーネントは更新し、イメージを作り直します。", "CWE-1395", COMPONENT)),
            Map.entry("API-LOAD-FAILOPEN", new Guidance("負荷がかかると、拒否すべき呼び出しが通ります。",
                    "混雑した時に、他人の情報の参照や権限のない操作ができる恐れがあります。",
                    "認可の確認に失敗した場合は拒否にします。接続の枯渇や時間切れの時の分岐を確かめます。", "CWE-636", ACCESS)),
            Map.entry("API-LOAD-ERROR", new Guidance("負荷がかかると、エラーに内部の情報が出ます。",
                    "内部の作りが分かり、次の攻撃の手がかりになります。", "利用者には一般的な文だけを返します。", "CWE-209", MISCONFIG)),
            Map.entry("API-LOAD-AVAIL", new Guidance("負荷がかかると、正規の利用者が使えなくなります。",
                    "サービスが止まるか、制限の巻き添えになります。",
                    "制限は利用者ごとにかけ、時間切れと再試行の回数を決めます。", "CWE-770", MISCONFIG)),
            Map.entry("KAFKA-AUTHZ-MATRIX", new Guidance("トピックの ACL が、読んでよい人の定義と違います。",
                    "許可していない利用者が読み書きできるか、必要な利用者が使えません。", "ACL を定義に合わせるか、定義を見直します。",
                    "CWE-732", ACCESS)),
            Map.entry("OS-BASELINE", new Guidance("OS や基盤の設定が、選んだ基準に合っていません。",
                    "基準が防ごうとしている不正な操作や情報の漏えいが、起きやすくなります。",
                    "結果のルールの識別子で、SCAP Security Guide の説明と直し方を確かめます。", "CWE-16", MISCONFIG)),
            Map.entry("CONTAINER-EOL", new Guidance("サポートが終わった OS を使っています。", "新しい弱点が直されません。",
                    "サポート中のバージョンのベースイメージに替えます。", "CWE-1104", COMPONENT)),
            Map.entry("CONTAINER-SECRET", new Guidance("イメージの中に、秘密の値らしいものがあります。",
                    "イメージを取れる人が、その権限を使える恐れがあります。",
                    "値を無効にして作り直し、実行時に Secret から渡します。", "CWE-798", AUTHN)),
            Map.entry("IMAGE-SIGNATURE", new Guidance("イメージの署名がないか、確かめられません。",
                    "すり替えられたイメージを見分けられません。", "ビルドの工程で署名し、配備の前に検証します。",
                    "CWE-347", "A08 ソフトウェアとデータの整合性の不備")),
            Map.entry("API-ACCESS", new Guidance("呼べてはいけない役割が、API を呼べます。",
                    "他の利用者や管理者向けのデータを見られます。", "API ごとに、役割と持ち主をサーバー側で確かめます。",
                    "CWE-862", ACCESS)),
            Map.entry("API-CORS", new Guidance("どのサイトからでも、応答を読むことを許可しています。",
                    "利用者が悪意のあるサイトを開くと、データを読まれる恐れがあります。",
                    "Access-Control-Allow-Origin には、決めたサイトだけを返します。", "CWE-942", MISCONFIG)),
            Map.entry("API-PII", new Guidance("応答に、個人情報らしい形の値があります。", "本物の値なら、情報の漏えいになります。",
                    "必要な項目だけを返し、番号は一部を伏せます。テスト用の値かどうかも確かめます。", "CWE-359", ACCESS)),
            Map.entry("API-ERROR", new Guidance("エラーの応答に、内部の情報が出ています。", "内部の作りが分かり、次の攻撃の手がかりになります。",
                    "一般的な文だけを返し、詳しい内容はサーバーの記録に残します。", "CWE-209", MISCONFIG)),
            Map.entry("API-CACHE", new Guidance("ログイン後の応答を、保存しない指定がありません。",
                    "共有の端末や中継に、データが残る恐れがあります。", "Cache-Control: no-store を付けます。", "CWE-525", MISCONFIG)),
            Map.entry("API-NOSNIFF", new Guidance("応答の種類を推測しない指定がありません。", "応答が、別の種類として扱われる恐れがあります。",
                    "X-Content-Type-Options: nosniff を付けます。", "CWE-693", MISCONFIG)),
            Map.entry("MCP-AUTH", new Guidance("認証なしで、ツールの一覧を読めます。", "誰でもツールを知り、呼び出せる恐れがあります。",
                    "すべての要求で認証を必須にします。", "CWE-306", AUTHN)),
            Map.entry("MCP-TOOLS", new Guidance("役割に必要のないツールか、期待にないツールが見えます。",
                    "AI や利用者が、許していない操作を行える恐れがあります。", "役割ごとに見せるツールを絞り、呼び出しの時にも確かめます。",
                    "CWE-862", ACCESS)),
            Map.entry("MCP-DESCRIPTION", new Guidance("ツールの説明に、AI を利用者に隠れて動かそうとする文か、見えない文字があります。",
                    "つないだ AI が、利用者の意図しない操作をする恐れがあります。", "説明文を人が読んで、指示の文と見えない文字を取り除きます。",
                    "CWE-1427", "A03 インジェクション")),
            Map.entry("MCP-PII", new Guidance("ツールの説明に、個人情報らしい形の値があります。", "接続した全員と AI に値が渡ります。",
                    "実在しない例の値に置き換えます。", "CWE-359", ACCESS)),
            Map.entry("MCP-ORIGIN", new Guidance("知らない接続元 (Origin) からの要求を受け付けます。",
                    "ブラウザを通して、手元や社内のサーバを操作される恐れがあります。", "Origin を確かめて、決めたもの以外は拒否します。",
                    "CWE-346", MISCONFIG)),
            Map.entry("API-LOGIN-LIMIT", new Guidance("ログインの失敗を繰り返しても、制限されません。",
                    "パスワードを総当たりされる恐れがあります。", "回数の上限、待ち時間、通知を設けます。", "CWE-307", AUTHN)),
            Map.entry("API-RATE-LIMIT", new Guidance("短時間に繰り返し呼んでも、制限されません。",
                    "データの大量の取得や、負荷の集中を止められません。", "利用者や接続元ごとの呼び出し回数の上限を設けます。", "CWE-770",
                    MISCONFIG)),
            Map.entry("PG-AUTHZ-COLUMN", new Guidance("読んではいけない列を読めます。", "表の権限が正しくても、個人情報の列が漏れます。",
                    "表全体の SELECT を外し、必要な列だけに GRANT SELECT (列名) を付けます。", "CWE-863", "ACCESS")),
            Map.entry("PG-AUTHZ-ROW", new Guidance("行の制限が効きません。", "ほかの利用者や部署の行まで読めます。",
                    "row level security を有効にし、所有者や BYPASSRLS の利用者をアプリで使わないようにします。", "CWE-863", "ACCESS")),
            Map.entry("API-BOLA", new Guidance("ID を変えるだけで、ほかの利用者のデータを読めます。",
                    "他人の個人情報や取引の内容が漏れます。", "サーバー側で、ログインした利用者が持ち主かを毎回確かめます。", "CWE-639", "ACCESS")),
            Map.entry("API-LOGOUT", new Guidance("ログアウトしても、前のセッションが使えます。",
                    "盗まれた Cookie が、ログアウトの後も使われます。", "ログアウトの時に、サーバー側のセッションを無効にします。", "CWE-613",
                    AUTHN)),
            Map.entry("API-TLS", new Guidance("通信の暗号化か、証明書に問題があります。", "通信を盗み見られたり、なりすまされたりする恐れがあります。",
                    "HTTPS だけを受け付け、期限内の正しい証明書を使います。", "CWE-319", "A02 暗号化の失敗")),
            Map.entry("KAFKA-AUTHZ-DEFAULT", new Guidance("ACL を設定していない資源を、誰でも使えます。",
                    "設定を忘れたトピックが、そのまま公開されます。", "allow.everyone.if.no.acl.found を false にし、必要な利用者だけに ACL を付けます。", "CWE-1188", ACCESS)),
            Map.entry("KAFKA-AUTHZ-CLUSTER", new Guidance("アプリの利用者が、クラスタの管理の権限を持っています。",
                    "権限の構成を知られたり、変えられたりします。", "super.users とクラスタの ACL から、アプリの利用者を外します。", "CWE-269", ACCESS)),
            Map.entry("KAFKA-CFG-TLS-VERSION", new Guidance("古いバージョンの TLS を受け付けます。",
                    "通信を解読される恐れがあります。", "ssl.enabled.protocols を TLSv1.2 以上にします。", "CWE-327", "A02 暗号化の失敗")),
            Map.entry("KAFKA-CFG-HOSTNAME", new Guidance("証明書のホスト名を確かめません。",
                    "別のサーバーへのなりすましを見抜けません。", "ssl.endpoint.identification.algorithm を https にします。", "CWE-297", "A02 暗号化の失敗")),
            Map.entry("KAFKA-CFG-AUTO-CREATE", new Guidance("書き込みや参照で、トピックが自動で作られます。",
                    "管理されないトピックが増え、権限の設定が漏れます。", "auto.create.topics.enable を false にします。", "CWE-1188", MISCONFIG)),
            Map.entry("KAFKA-QUOTA", new Guidance("利用者やクライアントの流量に上限がありません。",
                    "1つの利用者の大量の送受信で、全体が止まります。", "利用者やクライアントごとに流量の上限を設定します。", "CWE-770", MISCONFIG)),
            Map.entry("KAFKA-TLS", new Guidance("暗号化していない接続を受け付けます。", "通信を盗み見られる恐れがあります。",
                    "平文の受け口を閉じ、TLS だけにします。", "CWE-319", "A02 暗号化の失敗")),
            Map.entry("KAFKA-SCHEMA", new Guidance("決めた形に合わないデータを登録できます。",
                    "壊れたデータが後ろの処理に流れます。", "Schema Registry の互換性の規則を有効にします。",
                    "CWE-20", "A08 ソフトウェアとデータの整合性の不備")),
            Map.entry("KAFKA-PII-REACH", new Guidance("必要のない利用者が、個人情報のあるトピックを読めます。",
                    "個人情報が、用途の外に広がります。", "読める利用者を必要な相手だけにします。", "CWE-359", ACCESS)));

    static Guidance of(String checkId) {
        if (checkId.startsWith("PG-") || checkId.startsWith("ICEBERG-")) {
            String kind = checkId.substring(checkId.indexOf('-') + 1);
            return switch (kind) {
                case "TLS" -> new Guidance("暗号化していない接続を使えます。", "通信を盗み見られる恐れがあります。",
                        "TLS の接続だけを受け付けます。", "CWE-319", "A02 暗号化の失敗");
                case "AUTH-NONE", "AUTH-BAD" -> new Guidance("認証できないはずの接続が通ります。", "権限のない者がデータを読めます。",
                        "すべての接続でパスワードかトークンを確かめます。", "CWE-287", AUTHN);
                case "PII-REACH" -> new Guidance("必要のない利用者が、個人情報のある表を読めます。", "個人情報が、用途の外に広がります。",
                        "読める利用者を必要な相手だけにします。", "CWE-359", ACCESS);
                case "CREDENTIALS" -> new Guidance("表を読み込むと、ストレージの資格情報が配られます。",
                        "資格情報の範囲が広いと、他の表のファイルも読まれます。", "配る資格情報を、その表の場所と短い期限に限ります。", "CWE-522", ACCESS);
                default -> new Guidance("利用者に、必要より広い権限があります。", "他の業務のデータの読み書きができてしまいます。",
                        "役割の権限を、必要な表と操作だけにします。", "CWE-732", ACCESS);
            };
        }
        if (checkId.startsWith("KAFKA-AUTHZ-")) {
            return new Guidance("利用者に、必要より広い Kafka の権限があります。", "他の業務のデータの読み書きができてしまいます。",
                    "KafkaUser の ACL を、必要なトピックと操作だけにします。", "CWE-732", ACCESS);
        }
        if (checkId.startsWith("KAFKA-AUTH-")) {
            return new Guidance("認証できないはずの接続が通ります。", "権限のない者が、データを読み書きできます。",
                    "すべての受け口で認証を必須にし、失効と期限切れの資格情報を拒否します。", "CWE-287", AUTHN);
        }
        return BY_CHECK.getOrDefault(checkId, OTHER);
    }
}
