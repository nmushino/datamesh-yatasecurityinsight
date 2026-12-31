// 進捗の画面に流すため、対象に送った要求を1行ずつ出す。ZAP の中で動く (Graal.js)。
// メソッド、パス、応答の番号、参照元のパスと、画面の中のリンク先のパスだけ。クエリ、ほかのヘッダー、本文は出さない。
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var System = Java.type('java.lang.System');
var base = JSON.parse(Files.readString(Paths.get('/zap/wrk/screens-config.json'))).baseUrl;

var shown = {}; // 出したリンクは繰り返さない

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
        links(msg);
    }
}

// 開いた画面の中のリンクは、まだ開いていない画面との線にする
function links(msg) {
    if (msg.getResponseHeader().getStatusCode() !== 200
            || ('' + msg.getResponseHeader().getHeader('Content-Type')).indexOf('text/html') !== 0) {
        return;
    }
    var page = '' + msg.getRequestHeader().getURI().getEscapedPath() || '/';
    var body = '' + msg.getResponseBody().toString();
    var href = /<a\s[^>]*href=["']([^"'\s]+)["']/gi;
    var found;
    while ((found = href.exec(body)) !== null) {
        var to = found[1].indexOf(base + '/') === 0 ? found[1].substring(base.length) : found[1];
        to = to.split(/[?#]/)[0];
        var key = page + ' ' + to;
        if (to.charAt(0) === '/' && to.charAt(1) !== '/' && to !== page && !shown[key]) {
            shown[key] = true;
            System.out.println('YATA-LINK ' + key);
        }
    }
}
