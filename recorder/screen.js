// 記録用ブラウザの画面。手元の日本語入力で確定した文字を、記録用のブラウザへ送る (Gangi と同じ方法)
import RFB from './core/rfb.js';

const $ = id => document.getElementById(id);
const password = new URLSearchParams(location.hash.slice(1)).get('password');
history.replaceState(null, '', location.pathname);
const rfb = new RFB($('screen'), `ws://${location.host}/websockify`, {credentials: {password}});
rfb.scaleViewport = true;
rfb.qualityLevel = 9;
// キー入力は画面の映像ではなく #ime が受ける
rfb.focusOnClick = false;
rfb.addEventListener('connect', () => ime.focus({preventScroll: true}));

const ime = $('ime');
let composing = false;

function sendText(text) {
  if (!rfb) return;
  for (const c of text) {
    const code = c.codePointAt(0);
    rfb.sendKey(c === '\n' ? 0xff0d : c === '\t' ? 0xff09 : code < 0x100 ? code : 0x01000000 + code, null);
  }
}

// Shift などは、押している間だけ記録用ブラウザでも押したままにする（Shift+クリックなど）。
// 記録用ブラウザは Linux なので、Mac の Command は Control にする
const MODIFIERS = {Shift: 0xffe1, Control: 0xffe3, Meta: 0xffe3, Alt: 0xffe9};
const held = new Set();
function release() {
  held.forEach(k => rfb?.sendKey(k, null, false));
  held.clear();
}
for (const type of ['keydown', 'keyup']) {
  window.addEventListener(type, e => {
    const key = MODIFIERS[e.key];
    if (!rfb || !key || e.target === $('text')) return;
    if (type === 'keydown' && !held.has(key)) { held.add(key); rfb.sendKey(key, null, true); }
    if (type === 'keyup' && held.delete(key)) rfb.sendKey(key, null, false);
  }, true);
}
window.addEventListener('blur', release);

// 確定した文字（直接の入力、かな漢字変換、貼り付け）を送って空にする
function flush() {
  // 貼り付けのときに Control が残っていると、ショートカットになってしまう
  if (held.has(MODIFIERS.Control)) release();
  sendText(ime.value);
  ime.value = '';
}
ime.addEventListener('compositionstart', () => { composing = true; release(); ime.classList.add('composing'); });
ime.addEventListener('compositionend', () => { composing = false; ime.classList.remove('composing'); flush(); });
ime.addEventListener('input', e => { if (!composing && !e.isComposing) flush(); });

// 文字にならないキーと、ショートカット
const KEYS = {Enter: 0xff0d, Backspace: 0xff08, Tab: 0xff09, Escape: 0xff1b, Delete: 0xffff, Home: 0xff50, End: 0xff57,
  PageUp: 0xff55, PageDown: 0xff56, ArrowLeft: 0xff51, ArrowUp: 0xff52, ArrowRight: 0xff53, ArrowDown: 0xff54};
ime.addEventListener('keydown', e => {
  if (!rfb || composing || e.isComposing || e.keyCode === 229) return;
  const command = e.ctrlKey || e.metaKey;
  // 貼り付けは手元で行い、input で送る
  if (command && e.key.toLowerCase() === 'v') return;
  const key = KEYS[e.key] ?? (command && e.key.length === 1 ? e.key.toLowerCase().codePointAt(0) : null);
  if (key == null) return;
  e.preventDefault();
  rfb.sendKey(key, null);
});

// 画面を押したら、その場所で入力を受ける（変換の候補が近くに出る）
for (const type of ['mousedown', 'mouseup', 'touchend']) {
  $('screen').addEventListener(type, e => {
    const p = e.changedTouches?.[0] || e;
    ime.style.left = Math.min(p.clientX, innerWidth - 270) + 'px';
    ime.style.top = Math.min(p.clientY + 14, innerHeight - 32) + 'px';
    setTimeout(() => ime.focus({preventScroll: true}));
  }, true);
}

$('send').onclick = () => {
  sendText($('text').value);
  $('text').value = '';
  ime.focus({preventScroll: true});
};
$('text').onkeydown = e => { if (e.key === 'Enter' && !e.isComposing) $('send').click(); };

