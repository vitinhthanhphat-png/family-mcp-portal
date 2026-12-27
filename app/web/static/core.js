// SPDX-License-Identifier: AGPL-3.0-or-later
// Core DOM builder (strict textContent/createElement only) & CSRF-safe fetch client (SEC-03/05).
'use strict';

export const $ = id => document.getElementById(id);

export function el(tag, attrs, ...children){
  const node = document.createElement(tag);
  if(attrs){
    for(const [k, v] of Object.entries(attrs)){
      if(v === null || v === undefined || v === false) continue;
      if(k === 'className'){
        node.className = String(v);
      } else if(k === 'dataset' && typeof v === 'object'){
        for(const [dk, dv] of Object.entries(v)){
          if(dv !== null && dv !== undefined) node.dataset[dk] = String(dv);
        }
      } else if(k === 'disabled' || k === 'checked' || k === 'readOnly'){
        node[k] = Boolean(v);
      } else if(k === 'value'){
        node.value = String(v);
      } else if(k === 'type' || k === 'colSpan' || k === 'title' || k === 'id' || k === 'max'){
        node[k] = v;
      } else {
        node.setAttribute(k, String(v));
      }
    }
  }
  for(const ch of children.flat()){
    if(ch === null || ch === undefined || ch === false) continue;
    if(typeof ch === 'string' || typeof ch === 'number'){
      node.appendChild(document.createTextNode(String(ch)));
    } else {
      node.appendChild(ch);
    }
  }
  return node;
}

export function extractDetail(payload){
  if(!payload) return '';
  if(typeof payload.detail === 'string') return payload.detail;
  if(Array.isArray(payload.detail)){
    return payload.detail.map(x => (x && x.msg) ? String(x.msg) : String(x)).join('; ');
  }
  return '';
}

export function formatAuthError(status, detail, retryAfter){
  const suffix = detail ? ` (${detail})` : '';
  if(status === 401){
    return 'Sai mật khẩu quản trị hoặc phiên đăng nhập đã hết hạn.' + suffix;
  }
  if(status === 429){
    const wait = retryAfter ? ` Vui lòng thử lại sau ${retryAfter} giây.` : '';
    return 'Tài khoản bị khóa tạm thời do thử sai quá nhiều lần.' + wait + suffix;
  }
  if(status === 403){
    return 'Truy cập bị từ chối (403 — IP công cộng không được phép hoặc lỗi xác thực CSRF).' + suffix;
  }
  if(status === 503){
    return 'Cổng đang khóa bảo mật (503 — cấu hình thiếu ADMIN_PASSWORD).' + suffix;
  }
  return `Yêu cầu thất bại (HTTP ${status}).` + suffix;
}

export function showAuthBar(message, isInfo){
  $('auth-bar').classList.remove('hidden');
  $('btn-logout').classList.add('hidden');
  const msgEl = $('auth-msg');
  if(message){
    msgEl.textContent = message;
    msgEl.className = (isInfo ? 'muted' : 'err-text') + ' mt-8';
  } else {
    msgEl.textContent = '';
    msgEl.className = 'err-text mt-8 hidden';
  }
}

export function hideAuthBar(){
  $('auth-bar').classList.add('hidden');
  $('auth-msg').textContent = '';
  $('auth-msg').className = 'err-text mt-8 hidden';
}

export async function api(url, opts = {}){
  const { silent401 = false, headers = {}, ...fetchOpts } = opts;
  const r = await fetch(url, {
    ...fetchOpts,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...headers },
  });
  let data = null;
  try {
    data = await r.json();
  } catch(_){
    data = null;
  }
  const detail = extractDetail(data);
  const retryAfter = r.headers.get('Retry-After') || '';
  if(r.status === 401){
    if(silent401){
      showAuthBar('', false);
    } else {
      showAuthBar(formatAuthError(401, detail, retryAfter), false);
    }
    const err = new Error(detail || 'Unauthorized');
    err.status = 401;
    throw err;
  }
  if(r.status === 403 || r.status === 429 || r.status === 503){
    const msg = formatAuthError(r.status, detail, retryAfter);
    showAuthBar(msg, false);
    const err = new Error(msg);
    err.status = r.status;
    throw err;
  }
  if(!r.ok){
    const err = new Error(detail || `HTTP ${r.status}`);
    err.status = r.status;
    throw err;
  }
  hideAuthBar();
  return data;
}
