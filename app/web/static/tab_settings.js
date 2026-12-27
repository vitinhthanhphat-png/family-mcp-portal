// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

import { $, api } from './core.js';

async function saveSettings(){
  try {
    await api('/api/settings', {
      method: 'POST',
      body: JSON.stringify({ music_server_url: $('set-music').value }),
    });
    await testMusicHealth();
  } catch(e){
    $('music-health-out').textContent = 'Lỗi lưu cấu hình: ' + e.message;
  }
}

async function testMusicHealth(){
  $('music-health-out').textContent = 'Đang kiểm tra /health...';
  try {
    const r = await api('/api/music/health');
    $('music-health-out').textContent = JSON.stringify(r, null, 2);
  } catch(e){
    $('music-health-out').textContent = 'Lỗi kiểm tra kết nối: ' + e.message;
  }
}

function renderUpdateStatus(st){
  $('set-repo').value = st.github_repo || '';
  $('btn-upd-apply').disabled = !st.app_update_available || st.updating;
  $('btn-upd-rollback').disabled = !st.has_previous || st.updating;
  const b = $('upd-badge');
  if(st.app_update_available){
    b.className = 'badge b-warn';
    b.textContent = `Có bản mới: ${st.app_latest} (hiện tại v${st.app_version})`;
  } else {
    b.className = 'badge b-ok';
    b.textContent = `Hiện tại v${st.app_version}` + (st.supervised ? ' · Supervisor OK' : ' · Chạy trực tiếp');
  }
  let txt = `Phiên bản hiện tại : v${st.app_version}\nBản mới nhất       : ${st.app_latest || '(chưa kiểm tra)'}\nSupervisor Auto-RB : ${st.supervised ? 'Bật' : 'Tắt (chạy qua Docker để bật)'}\nCó bản dự phòng    : ${st.has_previous ? 'Có' : 'Chưa'}`;
  if(st.error) txt += `\nThông báo          : ${st.error}`;
  if(st.app_release_notes) txt += `\n\n--- Ghi chú phát hành ---\n${st.app_release_notes}`;
  $('upd-out').textContent = txt;
}

export async function loadUpdateStatus(){
  try {
    renderUpdateStatus(await api('/api/updates/status'));
  } catch(e){
    $('upd-out').textContent = 'Không tải được trạng thái cập nhật: ' + e.message;
  }
}

async function checkUpdates(){
  $('upd-out').textContent = 'Đang kiểm tra GitHub Releases...';
  try {
    renderUpdateStatus(await api('/api/updates/check', { method: 'POST' }));
  } catch(e){
    $('upd-out').textContent = 'Lỗi kiểm tra bản mới: ' + e.message;
  }
}

async function waitReconnect(){
  $('upd-out').textContent += '\nĐang khởi động lại server, vui lòng chờ...';
  for(let i = 0; i < 25; i++){
    await new Promise(r => setTimeout(r, 1500));
    try {
      const r = await fetch('/health', {
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
      });
      if(r.ok){
        window.location.reload();
        return;
      }
    } catch(_){}
  }
  $('upd-out').textContent += '\nHãy bấm F5 để tải lại trang.';
}

async function applyAppUpdate(){
  if(!confirm('Tải bản mới, kiểm tra SHA-256 + self-test và khởi động lại Portal?')) return;
  $('upd-out').textContent = 'Đang tải gói cập nhật, kiểm tra SHA-256 và chạy self-test...';
  try {
    const r = await api('/api/updates/app', { method: 'POST' });
    $('upd-out').textContent = JSON.stringify(r, null, 2);
    if(r && r.ok && r.restarting) waitReconnect();
  } catch(e){
    $('upd-out').textContent = 'Lỗi cập nhật: ' + e.message;
  }
}

async function rollbackApp(){
  if(!confirm('Khôi phục về phiên bản trước đó và khởi động lại?')) return;
  try {
    const r = await api('/api/updates/rollback', { method: 'POST' });
    $('upd-out').textContent = JSON.stringify(r, null, 2);
    if(r && r.ok && r.restarting) waitReconnect();
  } catch(e){
    $('upd-out').textContent = 'Lỗi rollback: ' + e.message;
  }
}

export function bindSettingsEvents(){
  $('btn-save-music').addEventListener('click', saveSettings);
  $('btn-test-music').addEventListener('click', testMusicHealth);
  $('btn-upd-check').addEventListener('click', checkUpdates);
  $('btn-upd-apply').addEventListener('click', applyAppUpdate);
  $('btn-upd-rollback').addEventListener('click', rollbackApp);
}
