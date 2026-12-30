// # で切り替わる画面は通信に残らないので、ブラウザで開いて表示を確かめる。ZAP の中で動く (Graal.js)。
// 通信は ZAP を通すので、受動の確認の対象になる。クリックも送信もしない (ログインの画面を除く)。
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var System = Java.type('java.lang.System');
var Thread = Java.type('java.lang.Thread');
var Pattern = Java.type('java.util.regex.Pattern');
var By = Java.type('org.openqa.selenium.By');
var Keys = Java.type('org.openqa.selenium.Keys');

var config = JSON.parse(Files.readString(Paths.get('/zap/wrk/screens-config.json')));
var LIMIT = 60;
var result = { screens: [], links: [], shots: [], error: null };
var driver = null;

function settle() {
    // 表示が落ち着くまで待つ。最長で約10秒
    var last = null;
    for (var i = 0; i < 20; i++) {
        Thread.sleep(500);
        var text = '' + driver.findElement(By.tagName('body')).getText();
        if (i > 1 && text === last) {
            return text;
        }
        last = text;
    }
    return last;
}

function open(url) {
    driver.get('about:blank');
    driver.get(url);
    // 数字は時刻や件数で変わるので、比べる前に除く
    return settle().replace(/[0-9]+/g, '').replace(/\s+/g, ' ').trim();
}

function login() {
    driver.get(config.loginPageUrl);
    settle();
    var password = driver.findElement(By.cssSelector('input[type=password]'));
    var user = driver.findElement(By.cssSelector('input[name=username], input[type=email], input[type=text]'));
    user.sendKeys('' + System.getenv('YATA_WEB_USER'));
    password.sendKeys('' + System.getenv('YATA_WEB_PASSWORD'));
    password.sendKeys(Keys.RETURN);
    settle();
}

// 同じサイトの、除外していないリンクを返す
function links() {
    var found = [];
    var anchors = driver.findElements(By.cssSelector('a[href]'));
    for (var i = 0; i < anchors.size(); i++) {
        var href = '' + anchors.get(i).getDomProperty('href');
        if (href === config.baseUrl || href.indexOf(config.baseUrl + '/') === 0) {
            found.push(href.substring(config.baseUrl.length) || '/');
        }
    }
    return found;
}

function skipped(target) {
    var path = target.split('#')[0].split('?')[0];
    var full = target.indexOf('#') < 0 ? path : path + target.substring(target.indexOf('#'));
    if (/log-?out|sign-?out/i.test(target) || /\.(js|css|png|jpe?g|gif|svg|ico|woff2?|map|json|xml|txt|pdf|zip)$/i.test(path)) {
        return true;
    }
    return config.excludes.some(function (e) {
        return Pattern.matches(e, path) || Pattern.matches(e, full);
    });
}

try {
    var extension = Java.type('org.parosproxy.paros.control.Control').getSingleton().getExtensionLoader()
        .getExtension('ExtensionSelenium');
    driver = extension.getWebDriverProxyingViaZAP(6, 'firefox-headless');
    if (config.shots) {
        // 縮小して並べても読めるように、小さめの画面で撮る
        driver.manage().window().setSize(new (Java.type('org.openqa.selenium.Dimension'))(800, 600));
    }
    if (config.loginPageUrl) {
        login();
    }
    var queue = [config.startPath].concat(config.screens);
    var done = {};
    var fallbacks = {};
    var opened = 0;
    while (queue.length > 0) {
        var target = queue.shift();
        if (/#.+/.test(target) === false) {
            target = target.split('#')[0];
        }
        if (done[target] || skipped(target)) {
            continue;
        }
        done[target] = true;
        var hash = target.indexOf('#') >= 0;
        if (opened >= LIMIT) {
            if (hash) {
                result.screens.push({ path: target, shown: false });
            }
            continue;
        }
        opened++;
        // 進捗に出す。クエリは値が入るので除く
        System.out.println('YATA-SCREEN ' + target.replace(/\?[^#]*/, ''));
        var text = open(config.baseUrl + target);
        var inside = ('' + driver.getCurrentUrl()).indexOf(config.baseUrl + '/') === 0;
        var found = inside ? links() : [];
        // 対象の設定で撮るとした場合だけ。画面の値が写る
        if (config.shots && inside) {
            var file = 'shot-' + result.shots.length + '.png';
            Files.write(Paths.get('/zap/wrk/' + file), driver.getScreenshotAs(Java.type('org.openqa.selenium.OutputType').BYTES));
            result.shots.push([target.replace(/\?[^#]*/, ''), file]);
        }
        if (hash) {
            // 行き先のない # と同じ表示や、# なしと同じ表示は、その画面を出せたと言えない
            var base = target.split('#')[0];
            if (fallbacks[base] === undefined) {
                fallbacks[base] = [open(config.baseUrl + base + '#yata-no-such-screen'), open(config.baseUrl + base)];
            }
            result.screens.push({ path: target,
                shown: inside && text.length > 0 && fallbacks[base].indexOf(text) < 0 });
        }
        found.forEach(function (link) { queue.push(link); result.links.push([target, link]); });
    }
} catch (e) {
    result.error = '' + e;
} finally {
    if (driver !== null) {
        driver.quit();
    }
    Files.writeString(Paths.get('/zap/wrk/screens.json'), JSON.stringify(result));
}
