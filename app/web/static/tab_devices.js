// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

import { $, api, el } from './core.js';

let currentOneTimeToken = '';
let onDevicesChanged = () => {};

export function setDevicesChangeHandler(fn){
  onDevicesChanged = fn;
}

function setDeviceMsg(text, isError){
  const m = $('d-msg');
  m.textContent = text || '';
  m.className = isError ? 'err-text' : (text ? 'ok-text' : 'muted');
}

export function showOneTimeToken(token, label, isRotated){
  currentOneTimeToken = token || '';
  if(!currentOneTimeToken) return;
  $('token-once-title').textContent = isRotated
    ? `🔑 Token mới sau khi xoay vòng (${label})`
    : `🔑 Device Token mới cho "${label}"`;
  $('token-once-val').textContent = currentOneTimeToken;
  $('token-copy-msg').textContent = '';
  $('token-once-box').classList.remove('hidden');
  $('token-once-box').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

export function hideOneTimeToken(){
  currentOneTimeToken = '';
  $('token-once-val').textContent = '';
  $('token-copy-msg').textContent = '';
  $('token-once-box').classList.add('hidden');
}

async function copyOneTimeToken(){
  if(!currentOneTimeToken) return;
  const msg = $('token-copy-msg');
  try {
    if(navigator.clipboard && window.isSecureContext){
      await navigator.clipboard.writeText(currentOneTimeToken);
    } else {
      const ta = el('textarea', { className: 'sr-copy', readOnly: true, value: currentOneTimeToken });
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    msg.textContent = 'Đã sao chép vào clipboard!';
    msg.className = 'ok-text';
  } catch(_){
    msg.textContent = 'Không thể tự copy — hãy bôi đen token phía trên để sao chép thủ công.';
    msg.className = 'err-text';
  }
}

export function toggleWssInput(){
  $('d-wss-wrap').classList.toggle('hidden', $('d-kind').value !== 'xiaozhi_wss');
}

export async function loadDevices(){
  const tb = $('dev-tbody');
  try {
    const d = await api('/api/devices');
    const devices = (d && Array.isArray(d.devices)) ? d.devices : [];
    if(!devices.length){
      tb.replaceChildren(
        el('tr', null, el('td', { colSpan: 4, className: 'muted' }, 'Chưa có thiết bị nào. Thêm Link WSS xiaozhi.me hoặc thiết bị Gemini Live ở trên!'))
      );
      return;
    }
    const rows = devices.map(x => {
      const st = (x.status && x.status.state) ? String(x.status.state) : 'offline';
      const cls = (st === 'online' || st === 'ready') ? 'b-ok' : (st === 'connecting' ? 'b-warn' : 'b-bad');
      const devId = String(x.id || '');
      const kidsMode = Boolean(x.kids_mode);

      const tdInfo = el('td', null,
        el('b', null, x.name || ''),
        el('div', { className: 'muted' }, `${devId} · ${x.active_member || 'chung'} · vai trò: ${x.device_role || 'shared'}`),
        x.wss_url_masked ? el('div', { className: 'muted mono-sm mt-4' }, `WSS: ${x.wss_url_masked}`) : null
      );

      const tdStatus = el('td', null,
        el('div', null, x.kind || ''),
        el('span', { className: `badge ${cls}` }, st.toUpperCase()),
        (x.status && x.status.last_error) ? el('div', { className: 'muted mt-4' }, x.status.last_error) : null
      );

      const tdMode = el('td', null,
        kidsMode ? el('span', { className: 'badge b-kid' }, '🛡️ Kids Mode') : null,
        el('div', { className: 'muted mt-4' }, (x.enabled_packs || []).join(', '))
      );

      const actions = [];
      if(x.kind === 'xiaozhi_wss'){
        actions.push(el('button', {
          type: 'button',
          className: 'btn sec sm',
          dataset: { action: 'reconnect-dev', id: devId },
        }, 'Kết nối lại'));
      }
      actions.push(el('button', {
        type: 'button',
        className: 'btn sec sm',
        dataset: { action: 'rotate-token', id: devId },
      }, '🔄 Tạo lại Token'));
      actions.push(el('button', {
        type: 'button',
        className: 'btn sec sm',
        dataset: { action: 'toggle-kids', id: devId, kids: String(!kidsMode) },
      }, kidsMode ? 'Tắt Kids' : 'Bật Kids'));
      actions.push(el('button', {
        type: 'button',
        className: 'btn dan sm',
        dataset: { action: 'delete-dev', id: devId },
      }, 'Xóa'));

      const tdToken = el('td', null,
        el('div', { className: 'muted mono-sm' }, x.device_token_preview || '(đã ẩn)'),
        el('div', { className: 'row mt-6' }, actions)
      );

      return el('tr', null, tdInfo, tdStatus, tdMode, tdToken);
    });
    tb.replaceChildren(...rows);
  } catch(e){
    tb.replaceChildren(
      el('tr', null, el('td', { colSpan: 4, className: 'err-text' }, 'Không tải được danh sách thiết bị: ' + e.message))
    );
  }
}

async function addDevice(){
  const packs = [...document.querySelectorAll('#d-packs input:checked')].map(i => i.value);
  const body = {
    name: $('d-name').value.trim() || 'Thiết bị gia đình',
    kind: $('d-kind').value,
    wss_url: $('d-wss').value.trim(),
    enabled_packs: packs,
    kids_mode: $('d-kids').checked,
    active_member: $('d-member').value,
    device_role: $('d-role').value,
  };
  setDeviceMsg('Đang thêm thiết bị...', false);
  try {
    const j = await api('/api/devices', { method: 'POST', body: JSON.stringify(body) });
    setDeviceMsg('Đã thêm thiết bị thành công!', false);
    $('d-name').value = '';
    $('d-wss').value = '';
    if(j && j.device && j.device.device_token){
      showOneTimeToken(j.device.device_token, j.device.name || j.device.id || 'Thiết bị mới', false);
    }
    await onDevicesChanged();
  } catch(e){
    setDeviceMsg('Lỗi: ' + e.message, true);
  }
}

async function reconnectDev(id){
  try {
    await api('/api/devices/' + encodeURIComponent(id) + '/reconnect', { method: 'POST' });
    await loadDevices();
  } catch(e){
    setDeviceMsg('Lỗi kết nối lại: ' + e.message, true);
  }
}

async function rotateDeviceToken(id){
  if(!confirm('Tạo lại device_token mới? Token cũ của thiết bị này sẽ bị vô hiệu hóa ngay lập tức.')) return;
  try {
    const res = await api('/api/devices/' + encodeURIComponent(id) + '/rotate-token', { method: 'POST' });
    if(res && res.device_token){
      showOneTimeToken(res.device_token, res.device_id || id, true);
    }
    await loadDevices();
  } catch(e){
    setDeviceMsg('Lỗi tạo lại token: ' + e.message, true);
  }
}

async function toggleKids(id, km){
  try {
    await api('/api/devices/' + encodeURIComponent(id), {
      method: 'PATCH',
      body: JSON.stringify({ kids_mode: km }),
    });
    await loadDevices();
  } catch(e){
    setDeviceMsg('Lỗi cập nhật Kids Mode: ' + e.message, true);
  }
}

async function delDev(id){
  if(!confirm('Xóa thiết bị này?')) return;
  try {
    await api('/api/devices/' + encodeURIComponent(id), { method: 'DELETE' });
    await onDevicesChanged();
  } catch(e){
    setDeviceMsg('Lỗi xóa thiết bị: ' + e.message, true);
  }
}

export function bindDeviceEvents(){
  $('d-kind').addEventListener('change', toggleWssInput);
  $('btn-add-device').addEventListener('click', addDevice);
  $('btn-refresh-devices').addEventListener('click', loadDevices);
  $('btn-token-copy').addEventListener('click', copyOneTimeToken);
  $('btn-token-close').addEventListener('click', hideOneTimeToken);

  $('dev-tbody').addEventListener('click', e => {
    const btn = e.target.closest('button[data-action]');
    if(!btn) return;
    const { action, id, kids } = btn.dataset;
    if(action === 'reconnect-dev') reconnectDev(id);
    else if(action === 'rotate-token') rotateDeviceToken(id);
    else if(action === 'toggle-kids') toggleKids(id, kids === 'true');
    else if(action === 'delete-dev') delDev(id);
  });
}
