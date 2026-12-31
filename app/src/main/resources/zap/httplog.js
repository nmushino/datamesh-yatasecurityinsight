// 進捗の画面に流すため、対象に送った要求を1行ずつ出す。ZAP の中で動く (Graal.js)。
// メソッド、パス、応答の番号と、参照元のパスだけ。クエリ、ほかのヘッダー、本文は出さない。
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var System = Java.type('java.lang.System');
var base = JSON.parse(Files.readString(Paths.get('/zap/wrk/screens-config.json'))).baseUrl;

function sendingRequest(msg, initiator, helper) {
}

function responseReceived(msg, initiator, helper) {
    var url = '' + msg.getRequestHeader().getURI().toString();
    if (url.indexOf(base + '/') === 0) {
        // 参照元は、実行中の画面の図で線を引くのに使う
        var referer = '' + msg.getRequestHeader().getHeader('Referer');
        var from = referer.indexOf(base + '/') === 0 ? ' ' + referer.substring(base.length).split(/[?#]/)[0] : '';
        System.out.println('YATA-HTTP ' + msg.getRequestHeader().getMethod() + ' '
            + msg.getRequestHeader().getURI().getEscapedPath() + ' ' + msg.getResponseHeader().getStatusCode() + from);
    }
}
