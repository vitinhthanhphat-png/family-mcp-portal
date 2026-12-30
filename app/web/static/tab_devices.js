// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

import { $, api, el } from './core.js';

const DEFAULT_MEMBERS = ['chung', 'be', 'ong_ba', 'ba', 'me'];
const MEMBER_LABELS = {
  chung: 'Cả nhà (chung)',
  be: 'Các bé (be)',
  ong_ba: 'Ông bà (ong_ba)',
  ba: 'Ba (ba)',
  me: 'Mẹ (me)',
};

let currentOneTimeToken = '';
let onDevicesChanged = () => {};
let knownMembers = [...DEFAULT_MEMBERS];
let deviceById = new Map();
let editingDeviceId = '';

export function setDevicesChangeHandler(fn){
  onDevicesChanged = fn;
}

function setDeviceMsg(text, isError){
  const m = $('d-msg');
  m.textContent = text || '';
  m.className = isError ? 'err-text' : (text ? 'ok-text' : 'muted');
}

function setEditorMsg(text, isError){
  const m = $('de-msg');
  if(!m) return;
  m.textContent = text || '';
  m.className = isError ? 'err-text' : (text ? 'ok-text' : 'muted');
}

function memberLabel(tag){
  return MEMBER_LABELS[tag] || tag;
}

function parseExtraTags(raw){
  const out = [];
  const seen = new Set();
  for(const part of String(raw || '').split(/[,;\s]+/)){
    const t = part.trim().toLowerCase();
    if(t && !seen.has(t)){
      seen.add(t);
      out.push(t);
    }
  }
  return out;
}

function collectSelectedMembers(containerId, extraInputId){
  const container = $(containerId);
  const out = [];
  const seen = new Set();
  if(container){
    for(const inp of container.querySelectorAll('input[type="checkbox"]:checked')){
      const v = String(inp.value || '').trim().toLowerCase();
      if(v && !seen.has(v)){
        seen.add(v);
        out.push(v);
      }
    }
  }
  for(const extra of parseExtraTags($(extraInputId) ? $(extraInputId).value : '')){
    if(!seen.has(extra)){
      seen.add(extra);
      out.push(extra);
    }
  }
  return out;
}

function populateMemberSelect(selectEl, members, selectedValue){
  if(!selectEl) return;
  const list = [...members];
  const current = selectedValue || selectEl.value || 'chung';
  if(current && !list.includes(current)) list.push(current);
  selectEl.replaceChildren(
    ...list.map(tag => el('option', { value: tag }, memberLabel(tag)))
  );
  selectEl.value = current;
}

function renderMemberCheckboxes(containerEl, members, selectedTags){
  if(!containerEl) return;
  const list = [...members];
  const selectedSet = new Set((selectedTags || []).map(x => String(x || '').trim().toLowerCase()).filter(Boolean));
  for(const t of selectedSet){
    if(!list.includes(t)) list.push(t);
  }
  containerEl.replaceChildren(
    ...list.map(tag => el('label', { className: 'chk' },
      el('input', { type: 'checkbox', value: tag, checked: selectedSet.has(tag) }),
      ' ',
      memberLabel(tag)
    ))
  );
}

function refreshMemberControls(){
  const createSelect = $('d-member');
  const prevCreateMember = createSelect ? createSelect.value : 'chung';
  populateMemberSelect(createSelect, knownMembers, prevCreateMember);

  const checksWrap = $('d-mem-checks');
  if(checksWrap){
    const existingChecked = [...checksWrap.querySelectorAll('input[type="checkbox"]:checked')].map(i => i.value);
    const defaults = existingChecked.length ? existingChecked : [prevCreateMember || 'chung', 'chung'];
    renderMemberCheckboxes(checksWrap, knownMembers, defaults);
  }
}

function syncCreateScopeUi(){
  const scope = $('d-mem-scope').value;
  const isCustom = scope === 'custom';
  $('d-mem-custom-wrap').classList.toggle('hidden', !isCustom);
  $('d-mem-kids-note').classList.toggle('hidden', !$('d-kids').checked);
}

function syncEditorScopeUi(){
  const scope = $('de-scope').value;
  $('de-custom-wrap').classList.toggle('hidden', scope !== 'custom');
}

function formatScopeBadge(dev){
  const eff = dev.effective_memory_tags;
  const scope = String(dev.memory_scope || 'all_family');
  if(eff === null || eff === undefined){
    return { text: '🌐 Nhớ: Cả gia đình', cls: 'b-scope' };
  }
  const tags = Array.isArray(eff) && eff.length ? eff.join(', ') : (dev.active_member || 'chung');
  if(scope === 'member_only'){
    return { text: `🔐 Nhớ chỉ: ${tags}`, cls: 'b-priv' };
  }
  if(scope === 'member_and_shared'){
    return { text: `👤+🏠 Nhớ: ${tags}`, cls: 'b-scope' };
  }
  return { text: `🎯 Nhớ: ${tags}`, cls: 'b-priv' };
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

export function closeScopeEditor(){
  editingDeviceId = '';
  setEditorMsg('', false);
  const box = $('dev-scope-editor');
  if(box) box.classList.add('hidden');
}

function openScopeEditor(devId){
  const dev = deviceById.get(devId);
  if(!dev) return;
  editingDeviceId = devId;
  $('de-title').textContent = `🔒 Phạm vi Sổ nhớ & Lời nhắc — ${dev.name || devId}`;
  populateMemberSelect($('de-member'), knownMembers, dev.active_member || 'chung');
  $('de-scope').value = dev.memory_scope || (dev.kids_mode ? 'member_and_shared' : 'all_family');
  const preSelected = (Array.isArray(dev.memory_allowed_members) && dev.memory_allowed_members.length)
    ? dev.memory_allowed_members
    : (Array.isArray(dev.effective_memory_tags) && dev.effective_memory_tags.length
      ? dev.effective_memory_tags
      : [dev.active_member || 'chung']);
  renderMemberCheckboxes($('de-checks'), knownMembers, preSelected);
  $('de-extra').value = '';
  $('de-kids-note').classList.toggle('hidden', !dev.kids_mode);
  syncEditorScopeUi();
  setEditorMsg('', false);
  const box = $('dev-scope-editor');
  box.classList.remove('hidden');
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function saveScopeEditor(){
  if(!editingDeviceId) return;
  const scope = $('de-scope').value;
  const activeMember = $('de-member').value;
  let allowed = [];
  if(scope === 'custom'){
    allowed = collectSelectedMembers('de-checks', 'de-extra');
    if(!allowed.length){
      setEditorMsg('Vui lòng chọn hoặc nhập ít nhất 1 thành viên khi dùng chế độ Tùy chọn.', true);
      return;
    }
  }
  setEditorMsg('Đang lưu phạm vi...', false);
  try {
    await api('/api/devices/' + encodeURIComponent(editingDeviceId), {
      method: 'PATCH',
      body: JSON.stringify({
        active_member: activeMember,
        memory_scope: scope,
        memory_allowed_members: allowed,
      }),
    });
    closeScopeEditor();
    setDeviceMsg('Đã cập nhật phạm vi Sổ nhớ & Lời nhắc cho thiết bị!', false);
    await loadDevices();
  } catch(e){
    setEditorMsg('Lỗi: ' + e.message, true);
  }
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
    const [d, mResp] = await Promise.all([
      api('/api/devices'),
      api('/api/family/members').catch(() => null),
    ]);
    if(mResp && Array.isArray(mResp.members) && mResp.members.length){
      knownMembers = mResp.members;
    }
    refreshMemberControls();

    const devices = (d && Array.isArray(d.devices)) ? d.devices : [];
    deviceById = new Map(devices.map(item => [String(item.id || ''), item]));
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
      const scopeBadge = formatScopeBadge(x);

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

      const badgeRow = [];
      if(kidsMode){
        badgeRow.push(el('span', { className: 'badge b-kid' }, '🛡️ Kids Mode'));
      }
      badgeRow.push(el('span', { className: `badge ${scopeBadge.cls}` }, scopeBadge.text));

      const tdMode = el('td', null,
        el('div', { className: 'row' }, badgeRow),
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
        dataset: { action: 'edit-scope', id: devId },
      }, '🔒 Phạm vi nhớ'));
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
  const scope = $('d-mem-scope').value;
  let allowedMembers = [];
  if(scope === 'custom'){
    allowedMembers = collectSelectedMembers('d-mem-checks', 'd-mem-extra');
    if(!allowedMembers.length){
      setDeviceMsg('Vui lòng chọn hoặc nhập ít nhất 1 thành viên khi dùng phạm vi Tùy chọn.', true);
      return;
    }
  }
  const body = {
    name: $('d-name').value.trim() || 'Thiết bị gia đình',
    kind: $('d-kind').value,
    wss_url: $('d-wss').value.trim(),
    enabled_packs: packs,
    kids_mode: $('d-kids').checked,
    active_member: $('d-member').value,
    device_role: $('d-role').value,
    memory_scope: scope,
    memory_allowed_members: allowedMembers,
  };
  setDeviceMsg('Đang thêm thiết bị...', false);
  try {
    const j = await api('/api/devices', { method: 'POST', body: JSON.stringify(body) });
    setDeviceMsg('Đã thêm thiết bị thành công!', false);
    $('d-name').value = '';
    $('d-wss').value = '';
    $('d-mem-extra').value = '';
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
    if(editingDeviceId === id) closeScopeEditor();
    await loadDevices();
  } catch(e){
    setDeviceMsg('Lỗi cập nhật Kids Mode: ' + e.message, true);
  }
}

async function delDev(id){
  if(!confirm('Xóa thiết bị này?')) return;
  try {
    await api('/api/devices/' + encodeURIComponent(id), { method: 'DELETE' });
    if(editingDeviceId === id) closeScopeEditor();
    await onDevicesChanged();
  } catch(e){
    setDeviceMsg('Lỗi xóa thiết bị: ' + e.message, true);
  }
}

export function bindDeviceEvents(){
  $('d-kind').addEventListener('change', toggleWssInput);
  $('d-mem-scope').addEventListener('change', syncCreateScopeUi);
  $('d-kids').addEventListener('change', () => {
    if($('d-kids').checked && $('d-mem-scope').value === 'all_family'){
      $('d-mem-scope').value = 'member_and_shared';
    }
    syncCreateScopeUi();
  });
  $('de-scope').addEventListener('change', syncEditorScopeUi);
  $('btn-de-close').addEventListener('click', closeScopeEditor);
  $('btn-de-cancel').addEventListener('click', closeScopeEditor);
  $('btn-de-save').addEventListener('click', saveScopeEditor);
  $('btn-add-device').addEventListener('click', addDevice);
  $('btn-refresh-devices').addEventListener('click', loadDevices);
  $('btn-token-copy').addEventListener('click', copyOneTimeToken);
  $('btn-token-close').addEventListener('click', hideOneTimeToken);
  syncCreateScopeUi();

  $('dev-tbody').addEventListener('click', e => {
    const btn = e.target.closest('button[data-action]');
    if(!btn) return;
    const { action, id, kids } = btn.dataset;
    if(action === 'reconnect-dev') reconnectDev(id);
    else if(action === 'edit-scope') openScopeEditor(id);
    else if(action === 'rotate-token') rotateDeviceToken(id);
    else if(action === 'toggle-kids') toggleKids(id, kids === 'true');
    else if(action === 'delete-dev') delDev(id);
  });
}
