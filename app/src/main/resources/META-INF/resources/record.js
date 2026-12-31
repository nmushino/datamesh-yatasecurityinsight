'use strict';
// 記録用のウィンドウ。終了と中止は、開いた元の画面に任せる
(function () {
  const byId = id => document.getElementById(id);
  const owner = window.opener;
  const url = decodeURIComponent(location.hash.slice(1));
  history.replaceState(null, '', 'record.html'); // パスワードを含む URL を残さない
  if (!owner || !owner.yataRecording || !url.startsWith('http://127.0.0.1:')) {
    byId('state').textContent = '元の画面の「ブラウザで記録する」から開いてください';
    byId('finish').disabled = true;
    return;
  }
  const t = owner.yataRecording.translated;
  byId('state').textContent = t('記録中: 下の画面を操作してください (最長15分)');
  byId('finish').textContent = t('終了して取り込む');
  byId('cancel').textContent = t('中止');
  byId('screen').src = url;
  const run = action => async () => {
    byId('finish').disabled = byId('cancel').disabled = true;
    try {
      await owner.yataRecording[action]();
      window.close();
    } catch (e) {
      byId('state').textContent = e.message;
      byId('finish').disabled = byId('cancel').disabled = false;
    }
  };
  byId('finish').onclick = run('finish');
  byId('cancel').onclick = run('cancel');
})();
