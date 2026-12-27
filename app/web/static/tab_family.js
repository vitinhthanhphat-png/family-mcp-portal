// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

import { $, api, el } from './core.js';

let fmSearchTimer = null;

function setFamilyMsg(text){
  const m = $('family-msg');
  if(text){
    m.textContent = text;
    m.className = 'err-text mt-0';
  } else {
    m.textContent = '';
    m.className = 'err-text mt-0 hidden';
  }
}

export async function loadFamily(){
  setFamilyMsg('');
  try {
    const q = encodeURIComponent($('fm-search').value.trim());
    const d = await api('/api/family?q=' + q);
    const memories = (d && Array.isArray(d.memories)) ? d.memories : [];
    const reminders = (d && Array.isArray(d.reminders)) ? d.reminders : [];
    const shopping = (d && Array.isArray(d.shopping)) ? d.shopping : [];

    if(memories.length){
      $('fm-list').replaceChildren(...memories.map(m => el('div', { className: 'row row-item' },
        el('div', { className: 'flex-1' },
          el('span', { className: 'badge b-kid' }, m.member_tag || 'chung'),
          ' ',
          el('b', null, m.title || ''),
          el('div', { className: 'muted' }, m.content || '')
        ),
        el('button', {
          type: 'button',
          className: 'btn dan sm',
          dataset: { action: 'del-mem', id: String(m.id) },
        }, 'Xóa')
      )));
    } else {
      $('fm-list').replaceChildren(el('div', { className: 'muted' }, 'Chưa có ghi nhớ.'));
    }

    if(reminders.length){
      $('rem-list').replaceChildren(...reminders.map(r => {
        const titleNode = el('b', null, r.title || '');
        return el('div', { className: 'row row-item' },
          el('div', { className: 'flex-1' },
            el('span', { className: 'badge b-warn' }, r.member_tag || 'chung'),
            ' ',
            r.done ? el('s', null, titleNode) : titleNode,
            ' ',
            el('span', { className: 'muted' }, r.due_text || '')
          ),
          el('button', {
            type: 'button',
            className: 'btn dan sm',
            dataset: { action: 'del-rem', id: String(r.id) },
          }, 'Xóa')
        );
      }));
    } else {
      $('rem-list').replaceChildren(el('div', { className: 'muted' }, 'Chưa có lời nhắc.'));
    }

    if(shopping.length){
      $('sh-list').replaceChildren(...shopping.map(s => {
        const label = `${s.item || ''}${s.qty ? ` (${s.qty})` : ''}`;
        return el('div', { className: 'row row-item' },
          el('div', { className: 'flex-1' }, s.done ? el('s', null, label) : label),
          el('button', {
            type: 'button',
            className: 'btn dan sm',
            dataset: { action: 'del-shop', id: String(s.id) },
          }, 'Xóa')
        );
      }));
    } else {
      $('sh-list').replaceChildren(el('div', { className: 'muted' }, 'Danh sách trống.'));
    }
  } catch(e){
    setFamilyMsg('Lỗi tải sổ tay gia đình: ' + e.message);
  }
}

async function addMemory(){
  setFamilyMsg('');
  try {
    await api('/api/family/memories', {
      method: 'POST',
      body: JSON.stringify({
        member_tag: $('fm-member').value.trim() || 'chung',
        title: $('fm-title').value,
        content: $('fm-content').value,
      }),
    });
    $('fm-title').value = '';
    $('fm-content').value = '';
    await loadFamily();
  } catch(e){
    setFamilyMsg('Lỗi lưu ghi nhớ: ' + e.message);
  }
}

async function delMem(id){
  setFamilyMsg('');
  try {
    await api('/api/family/memories/' + encodeURIComponent(id), { method: 'DELETE' });
    await loadFamily();
  } catch(e){
    setFamilyMsg('Lỗi xóa ghi nhớ: ' + e.message);
  }
}

async function addReminder(){
  setFamilyMsg('');
  try {
    await api('/api/family/reminders', {
      method: 'POST',
      body: JSON.stringify({
        member_tag: $('rem-member').value.trim() || 'chung',
        title: $('rem-title').value,
        due_text: $('rem-due').value,
      }),
    });
    $('rem-title').value = '';
    $('rem-due').value = '';
    await loadFamily();
  } catch(e){
    setFamilyMsg('Lỗi thêm lời nhắc: ' + e.message);
  }
}

async function delRem(id){
  setFamilyMsg('');
  try {
    await api('/api/family/reminders/' + encodeURIComponent(id), { method: 'DELETE' });
    await loadFamily();
  } catch(e){
    setFamilyMsg('Lỗi xóa lời nhắc: ' + e.message);
  }
}

async function addShopping(){
  setFamilyMsg('');
  try {
    await api('/api/family/shopping', {
      method: 'POST',
      body: JSON.stringify({
        item: $('sh-item').value,
        qty: $('sh-qty').value,
      }),
    });
    $('sh-item').value = '';
    $('sh-qty').value = '';
    await loadFamily();
  } catch(e){
    setFamilyMsg('Lỗi thêm mục đi chợ: ' + e.message);
  }
}

async function delShop(id){
  setFamilyMsg('');
  try {
    await api('/api/family/shopping/' + encodeURIComponent(id), { method: 'DELETE' });
    await loadFamily();
  } catch(e){
    setFamilyMsg('Lỗi xóa mục đi chợ: ' + e.message);
  }
}

export function bindFamilyEvents(){
  $('btn-add-memory').addEventListener('click', addMemory);
  $('fm-search').addEventListener('input', () => {
    clearTimeout(fmSearchTimer);
    fmSearchTimer = setTimeout(loadFamily, 180);
  });
  $('btn-add-reminder').addEventListener('click', addReminder);
  $('btn-add-shopping').addEventListener('click', addShopping);
  $('tab-family').addEventListener('click', e => {
    const btn = e.target.closest('button[data-action]');
    if(!btn) return;
    const { action, id } = btn.dataset;
    if(action === 'del-mem') delMem(id);
    else if(action === 'del-rem') delRem(id);
    else if(action === 'del-shop') delShop(id);
  });
}
