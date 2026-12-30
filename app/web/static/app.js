// SPDX-License-Identifier: AGPL-3.0-or-later
// Thin Portal Web UI orchestrator (Zero-Build Native ES Modules, SEC-03 / SEC-12 compliant).
'use strict';

import { $, api, el, extractDetail, formatAuthError, hideAuthBar, showAuthBar } from './core.js';
import { bindDeviceEvents, closeScopeEditor, hideOneTimeToken, loadDevices, setDevicesChangeHandler, toggleWssInput } from './tab_devices.js';
import { bindFamilyEvents, loadFamily } from './tab_family.js';
import { bindLogEvents, loadLogs } from './tab_logs.js';
import { bindParentalEvents, clearParentalSecretsUi, loadParental, updateNavBadge } from './tab_parental.js';
import { bindSettingsEvents, loadUpdateStatus } from './tab_settings.js';
import { bindToolEvents, loadPacks } from './tab_tools.js';

let activeTab = 'devices';
let pollTimer = null;

function showTab(name){
  activeTab = name;
  ['devices', 'parental', 'tools', 'family', 'settings', 'logs'].forEach(t => {
    $('tab-' + t).classList.toggle('hidden', t !== name);
    $('nb-' + t).classList.toggle('active', t === name);
  });
  if(name === 'parental') loadParental();
  if(name === 'family') loadFamily();
  if(name === 'settings') loadUpdateStatus();
  if(name === 'logs') loadLogs();
}

async function boot(){
  try {
    const ov = await api('/api/overview', { silent401: true });
    const base = ov.public_base_url || window.location.origin;
    $('ep-gemini-boot').textContent = `GET  ${base}/v1/gemini/bootstrap`;
    $('ep-gemini-call').textContent = `POST ${base}/v1/tools/call`;
    $('ep-mcp').textContent = `POST ${base}/mcp`;
    $('set-music').value = ov.music_server_url || '';
    $('hdr-stats').replaceChildren(
      el('span', { className: 'pill' }, `🧰 ${ov.tool_count} công cụ (${ov.pack_count} Pack)`),
      el('span', { className: 'pill' }, `📱 ${ov.device_count} thiết bị (${ov.xiaozhi_online} WSS Online)`),
      el('span', { className: 'pill' }, `🧒 ${ov.parental_children || 0} hồ sơ bé`),
      el('span', { className: 'pill' }, ov.admin_protected ? '🔒 Bảo vệ mật khẩu' : '🏡 Chế độ LAN mở')
    );
    updateNavBadge(Number(ov.parental_pending_requests || 0));
    $('btn-logout').classList.toggle('hidden', !ov.admin_protected);
    await Promise.all([loadDevices(), loadPacks()]);
    if(activeTab === 'parental') await loadParental();
  } catch(e){
    if(e && e.status === 401){
      $('hdr-stats').replaceChildren(el('span', { className: 'pill' }, '🔒 Yêu cầu đăng nhập'));
      $('admin-pwd').focus();
    } else if(e && (e.status === 403 || e.status === 429 || e.status === 503)){
      $('hdr-stats').replaceChildren(el('span', { className: 'pill' }, `⚠️ Bị chặn (${e.status})`));
    }
  }
}

async function loginAdmin(){
  const pwdInput = $('admin-pwd');
  const password = pwdInput.value.trim();
  if(!password){
    showAuthBar('Vui lòng nhập mật khẩu quản trị.', false);
    pwdInput.focus();
    return;
  }
  const btn = $('btn-login');
  btn.disabled = true;
  try {
    const r = await fetch('/api/auth/login', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    });
    let data = null;
    try { data = await r.json(); } catch(_){ data = null; }
    if(r.ok){
      pwdInput.value = '';
      hideAuthBar();
      await boot();
      return;
    }
    const detail = extractDetail(data);
    const retryAfter = r.headers.get('Retry-After') || '';
    if(r.status === 401){
      pwdInput.value = '';
      pwdInput.focus();
    }
    showAuthBar(formatAuthError(r.status, detail, retryAfter), false);
  } catch(e){
    showAuthBar('Không thể kết nối máy chủ đăng nhập: ' + e.message, false);
  } finally {
    btn.disabled = false;
  }
}

async function logoutAdmin(){
  try {
    await fetch('/api/auth/logout', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
    });
  } catch(_){}
  hideOneTimeToken();
  closeScopeEditor();
  clearParentalSecretsUi();
  updateNavBadge(0);
  $('admin-pwd').value = '';
  $('dev-tbody').replaceChildren(
    el('tr', null, el('td', { colSpan: 4, className: 'muted' }, 'Đã đăng xuất phiên quản trị.'))
  );
  $('pc-children-grid').replaceChildren();
  $('pc-queue-card').classList.add('hidden');
  $('packs-container').replaceChildren();
  $('sb-tool').replaceChildren();
  $('sb-out').textContent = '';
  $('fm-list').replaceChildren();
  $('rem-list').replaceChildren();
  $('sh-list').replaceChildren();
  $('logs-tbody').replaceChildren();
  $('hdr-stats').replaceChildren(el('span', { className: 'pill' }, '🔒 Đã đăng xuất'));
  showAuthBar('Đã đăng xuất. Vui lòng nhập mật khẩu để đăng nhập lại.', true);
  $('admin-pwd').focus();
}

function startVisibilityAwarePolling(){
  if(pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(() => {
    if(document.visibilityState !== 'visible') return;
    if(!$('auth-bar').classList.contains('hidden')) return;
    if(activeTab === 'parental'){
      loadParental();
    }
  }, 10000);
}

$('main-nav').addEventListener('click', e => {
  const btn = e.target.closest('button[data-tab]');
  if(btn) showTab(btn.dataset.tab);
});
$('btn-logout').addEventListener('click', logoutAdmin);
$('auth-form').addEventListener('submit', e => {
  e.preventDefault();
  loginAdmin();
});

setDevicesChangeHandler(boot);
bindDeviceEvents();
bindParentalEvents();
bindToolEvents();
bindFamilyEvents();
bindSettingsEvents();
bindLogEvents();
toggleWssInput();
startVisibilityAwarePolling();
boot();
