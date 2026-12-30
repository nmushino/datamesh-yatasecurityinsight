// 進捗の画面に流すため、対象に送った要求を1行ずつ出す。ZAP の中で動く (Graal.js)。
// メソッド、パス、応答の番号だけ。クエリ、ヘッダー、本文は出さない。
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var System = Java.type('java.lang.System');
var base = JSON.parse(Files.readString(Paths.get('/zap/wrk/screens-config.json'))).baseUrl;

function sendingRequest(msg, initiator, helper) {
}

function responseReceived(msg, initiator, helper) {
    var url = '' + msg.getRequestHeader().getURI().toString();
    if (url.indexOf(base + '/') === 0) {
        System.out.println('YATA-HTTP ' + msg.getRequestHeader().getMethod() + ' '
            + msg.getRequestHeader().getURI().getEscapedPath() + ' ' + msg.getResponseHeader().getStatusCode());
    }
}
