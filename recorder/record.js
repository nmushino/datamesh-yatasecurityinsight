'use strict';
// 利用者が操作するブラウザ。残すのはメソッド、パス、状態の番号だけで、入力した値、Cookie、本文は読まず、書き出さない。
const http = require('node:http');
const net = require('node:net');
const fs = require('node:fs');
const {spawn} = require('node:child_process');
const {chromium} = require('playwright');

const START = new URL(process.env.START_URL);
const HOSTS = (process.env.ALLOWED_HOSTS || START.hostname).split(',');
const MAX_MILLIS = 15 * 60 * 1000;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const seen = new Map();

// 対象が手元 (localhost) のときは、コンテナの中の localhost から Mac へ中継する
for (const port of (process.env.FORWARD_PORTS || '').split(',').filter(Boolean)) {
  net.createServer(client => {
    const server = net.connect(Number(port), 'host.containers.internal');
    client.pipe(server).pipe(client);
    client.on('error', () => server.destroy());
    server.on('error', () => client.destroy());
  }).listen(Number(port), '127.0.0.1');
}

async function main() {
  spawn('Xvfb', [':99', '-screen', '0', '1280x800x24', '-nolisten', 'tcp'], {stdio: 'ignore'});
  for (let i = 0; i < 50 && !fs.existsSync('/tmp/.X11-unix/X99'); i++) await sleep(100);
  fs.writeFileSync('/tmp/vncpass', process.env.VNC_PASSWORD + '\n', {mode: 0o600});
  spawn('x11vnc', ['-display', ':99', '-rfbport', '5900', '-localhost', '-forever', '-shared', '-quiet', '-noxdamage', '-add_keysyms',
    '-passwdfile', '/tmp/vncpass'], {stdio: 'ignore'});
  spawn('websockify', ['--web', '/usr/share/novnc', '6080', 'localhost:5900'], {stdio: 'ignore'});

  const browser = await chromium.launch({headless: false, env: {...process.env, DISPLAY: ':99'},
    args: ['--window-position=0,0', '--window-size=1280,800']});
  const context = await browser.newContext({viewport: null, locale: 'ja-JP'});
  // 許可していないホストへの画面の移動は止める (画面が読み込む部品は通す)
  await context.route('**/*', route => {
    const request = route.request();
    if (request.isNavigationRequest() && !HOSTS.includes(new URL(request.url()).hostname)) return route.abort();
    return route.continue();
  });
  context.on('response', response => {
    const request = response.request();
    const url = new URL(request.url());
    if (url.origin !== START.origin || seen.size >= 1000) return;
    const document = request.resourceType() === 'document';
    // クエリは値が入るので捨てる
    seen.set(`${request.method()} ${url.pathname}`,
      {method: request.method(), path: url.pathname, document, status: response.status()});
  });
  context.on('dialog', () => {});
  await (await context.newPage()).goto(START.href).catch(() => {});

  // 結果はコンテナの中からだけ読める (podman exec)
  http.createServer((req, res) => {
    res.writeHead(200, {'Content-Type': 'application/json'});
    res.end(JSON.stringify([...seen.values()]));
  }).listen(8090, '127.0.0.1');
  setTimeout(() => process.exit(0), MAX_MILLIS);
}
main().catch(e => { console.error(String(e.message || e).split('\n')[0]); process.exit(1); });
