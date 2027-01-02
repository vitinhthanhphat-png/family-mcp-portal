// SPDX-License-Identifier: AGPL-3.0-or-later
// Parental Control Dashboard Tab (strict DOM-node rendering, <progress> quota bars).
'use strict';

import { $, api, el } from './core.js';
import { clearQrCanvas, renderQrToCanvas } from './qr_canvas.js';

function isSafeUrl(url){
  return typeof url === 'string' && (url.startsWith('/') || /^https?:\/\//i.test(url));
}

const MODE_LABELS = {
  free: ['🟢 Tự do', 'b-ok'],
  study: ['📚 Giờ học', 'b-warn'],
  sleep: ['🌙 Giờ ngủ', 'b-bad'],
  locked: ['🔒 Đang khóa', 'b-bad'],
  quota_exceeded: ['⏳ Hết giờ', 'b-bad'],
};

const PLATFORM_ICONS = {
  android_tv_adb: '📺 TV ADB',
  network_only: '🌐 DNS LAN',
  ios_doh: '🍎 iPhone/iPad',
  windows_agent: '💻 Windows',
  android_agent: '📱 Android',
  android_tv_agent: '📺 TV Agent',
};

function setPcMsg(text, isError){
  const m = $('pc-msg');
  if(!text){
    m.textContent = '';
    m.className = 'err-text mt-0 hidden';
    return;
  }
  m.textContent = text;
  m.className = (isError ? 'err-text' : 'ok-text') + ' mt-0 mb-8';
}

export function clearParentalSecretsUi(){
  const tgOut = $('pc-tg-out');
  if(tgOut) tgOut.textContent = '';
  const agOut = $('pc-ag-out');
  if(agOut) agOut.textContent = '';
  const pairBox = $('pc-pair-box');
  if(pairBox) pairBox.classList.add('hidden');
  const pairCode = $('pc-pair-code');
  if(pairCode) pairCode.textContent = '';
  const pairQr = $('pc-pair-qr');
  if(pairQr) clearQrCanvas(pairQr);
  const iosBox = $('pc-ios-box');
  if(iosBox) iosBox.classList.add('hidden');
  const iosUrl = $('pc-ios-enroll-url');
  if(iosUrl) iosUrl.textContent = '';
  const iosMeta = $('pc-ios-meta');
  if(iosMeta) iosMeta.textContent = '';
  const iosDl = $('pc-ios-dl');
  if(iosDl) iosDl.setAttribute('href', '#');
  const iosQr = $('pc-ios-qr');
  if(iosQr) clearQrCanvas(iosQr);
  const eventsList = $('pc-events-list');
  if(eventsList) eventsList.replaceChildren();
  const agClients = $('pc-ag-clients-out');
  if(agClients) agClients.textContent = '';
  const agPass = $('pc-ag-pass');
  if(agPass) agPass.value = '';
  const tgTok = $('pc-tg-token');
  if(tgTok) tgTok.value = '';
  const pinIn = $('pc-pin-input');
  if(pinIn) pinIn.value = '';
}

export function updateNavBadge(count){
  const badge = $('nav-parental-badge');
  if(!badge) return;
  if(count > 0){
    badge.textContent = String(count);
    badge.classList.remove('hidden');
  } else {
    badge.textContent = '';
    badge.classList.add('hidden');
  }
}

function renderApprovalQueue(requests, children){
  const card = $('pc-queue-card');
  const list = $('pc-queue-list');
  const byId = new Map((children || []).map(c => [c.id, c]));
  updateNavBadge((requests || []).length);

  if(!requests || !requests.length){
    card.classList.add('hidden');
    list.replaceChildren();
    return;
  }
  card.classList.remove('hidden');
  const rows = requests.map(r => {
    const ch = byId.get(r.child_id);
    const chName = ch ? `${ch.avatar_emoji || '🧒'} ${ch.display_name}` : r.child_id;
    return el('div', { className: 'row row-item justify-between' },
      el('div', { className: 'flex-1' },
        el('b', null, `${chName} · ${r.action_kind === 'bonus_time' ? `+${r.requested_minutes} phút` : r.action_kind}`),
        el('div', { className: 'muted' }, `Lý do: ${r.reason || '(không có)'} · Hết hạn: ${r.expires_at || ''}`)
      ),
      el('div', { className: 'row' },
        el('button', { type: 'button', className: 'btn pri sm', dataset: { pcAction: 'decide', id: r.id, decision: 'approve', mins: '15' } }, '✅ +15p'),
        el('button', { type: 'button', className: 'btn pri sm', dataset: { pcAction: 'decide', id: r.id, decision: 'approve', mins: '30' } }, '✅ +30p'),
        el('button', { type: 'button', className: 'btn sec sm', dataset: { pcAction: 'decide', id: r.id, decision: 'deny' } }, '❌ Từ chối'),
        el('button', { type: 'button', className: 'btn dan sm', dataset: { pcAction: 'decide', id: r.id, decision: 'lockday' } }, '🔒 Khóa')
      )
    );
  });
  list.replaceChildren(...rows);
}

function renderChildren(children){
  const grid = $('pc-children-grid');
  if(!children || !children.length){
    grid.replaceChildren(
      el('div', { className: 'muted' }, 'Chưa có hồ sơ bé nào. Hãy tạo hồ sơ đầu tiên ở thẻ "Tạo Hồ sơ Bé mới" bên dưới!')
    );
    return;
  }
  const cards = children.map(ch => {
    const ev = ch.evaluation || {};
    const mode = String(ev.effective_mode || 'free');
    const [modeTxt, modeCls] = MODE_LABELS[mode] || [mode, 'b-ok'];
    const usedMin = Math.floor(Number(ev.used_seconds || 0) / 60);
    const limMin = Math.floor(Number(ev.limit_seconds || 0) / 60);
    const ratio = limMin > 0 ? (usedMin / limMin) : 0;
    const progCls = ratio >= 1 ? 'quota-over' : (ratio >= 0.75 ? 'quota-warn' : 'quota-ok');
    const isStudy = ch.manual_mode === 'study';
    const isSleep = ch.manual_mode === 'sleep';
    const isLocked = Boolean(ch.is_paused || ch.manual_mode === 'locked');

    const epNodes = (ch.endpoints || []).map(ep => {
      const st = String(ep.last_state || 'unknown');
      const stCls = st === 'online' ? 'b-ok' : (st === 'locked' ? 'b-bad' : 'b-warn');
      const isAgent = ep.platform === 'windows_agent' || ep.platform === 'android_agent' || ep.platform === 'android_tv_agent';
      const metaParts = [ep.lan_ip || ep.adguard_client_id || ep.id];
      if(ep.agent_version){
        metaParts.push(`v${String(ep.agent_version).replace(/^v/i, '')}`);
      }
      if(ep.last_foreground_app){
        metaParts.push(`đang mở: ${ep.last_foreground_app}`);
      }

      const badges = [];
      if(ep.ws_online === true){
        badges.push(el('span', { className: 'badge b-ok' }, '🟢 WSS ONLINE'));
      }
      badges.push(el('span', { className: `badge ${stCls}` }, st.toUpperCase()));

      const btns = [];
      if(ep.platform === 'android_tv_adb'){
        btns.push(el('button', { type: 'button', className: 'btn sec sm', dataset: { pcAction: 'adb-test', id: ep.id } }, 'Test ADB'));
      }
      if(ep.platform === 'ios_doh'){
        btns.push(el('button', { type: 'button', className: 'btn sec sm', dataset: { pcAction: 'ios-qr', id: ep.id, name: ep.name } }, '🍎 QR / Tải iOS DoH'));
      }
      if(isAgent){
        btns.push(el('button', { type: 'button', className: 'btn sec sm', dataset: { pcAction: 'pair-code', id: ep.id, name: ep.name } }, '🔗 Mã ghép'));
        btns.push(el('button', { type: 'button', className: 'btn warn sm', dataset: { pcAction: 'cmd-lock', id: ep.id, name: ep.name } }, '🔒 Khóa máy'));
        btns.push(el('button', { type: 'button', className: 'btn sec sm', dataset: { pcAction: 'cmd-toast', id: ep.id, name: ep.name } }, '💬 Nhắn màn hình'));
        if(ep.platform === 'windows_agent'){
          btns.push(el('button', { type: 'button', className: 'btn sec sm', dataset: { pcAction: 'cmd-update', id: ep.id, name: ep.name } }, '⬇️ Cập nhật'));
        }
      }
      btns.push(el('button', { type: 'button', className: 'btn dan sm', dataset: { pcAction: 'del-ep', id: ep.id } }, 'Xóa'));
      return el('div', { className: 'ep-row' },
        el('div', null,
          el('b', null, `${PLATFORM_ICONS[ep.platform] || ep.platform} · ${ep.name}`),
          el('div', { className: 'muted mono-sm' }, metaParts.join(' · '))
        ),
        el('div', { className: 'ep-actions' },
          ...badges,
          ...btns
        )
      );
    });

    return el('div', { className: `child-card mode-${mode}` },
      el('div', { className: 'row justify-between' },
        el('div', null,
          el('h3', { className: 'mt-0' }, `${ch.avatar_emoji || '🧒'} ${ch.display_name}`),
          el('div', { className: 'muted' }, `slug: ${ch.slug} · ⭐ ${ch.reward_points || 0} điểm thưởng`)
        ),
        el('span', { className: `badge ${modeCls}` }, modeTxt)
      ),
      el('div', null,
        el('div', { className: 'row justify-between muted' },
          el('span', null, limMin > 0 ? `Đã dùng: ${usedMin} / ${limMin} phút` : `Đã dùng: ${usedMin} phút`),
          el('span', null, ev.bonus_minutes > 0 ? `🎁 +${ev.bonus_minutes}p thưởng` : (ev.reason_vi || ''))
        ),
        el('progress', {
          className: `quota-bar ${progCls} mt-4`,
          value: limMin > 0 ? Math.min(usedMin, limMin) : 0,
          max: limMin > 0 ? limMin : 60,
        })
      ),
      el('div', { className: 'row' },
        el('button', {
          type: 'button',
          className: isStudy ? 'btn warn sm' : 'btn sec sm',
          dataset: { pcAction: 'mode', id: ch.id, mode: isStudy ? '' : 'study' },
        }, isStudy ? '📚 Tắt Giờ học' : '📚 Giờ học'),
        el('button', {
          type: 'button',
          className: isSleep ? 'btn dan sm' : 'btn sec sm',
          dataset: { pcAction: 'mode', id: ch.id, mode: isSleep ? '' : 'sleep' },
        }, isSleep ? '🌙 Tắt Giờ ngủ' : '🌙 Giờ ngủ'),
        el('button', {
          type: 'button',
          className: isLocked ? 'btn pri sm' : 'btn dan sm',
          dataset: { pcAction: 'mode', id: ch.id, mode: isLocked ? '' : 'locked' },
        }, isLocked ? '🔓 Mở khóa' : '🔒 Khóa ngay'),
        el('button', {
          type: 'button',
          className: 'btn pri sm',
          dataset: { pcAction: 'bonus', id: ch.id, mins: '15' },
        }, '+15 phút'),
        el('button', {
          type: 'button',
          className: 'btn dan sm',
          dataset: { pcAction: 'del-child', id: ch.id },
        }, 'Xóa')
      ),
      epNodes.length ? el('div', null, ...epNodes) : el('div', { className: 'muted' }, 'Chưa gán thiết bị nào cho bé này.')
    );
  });
  grid.replaceChildren(...cards);
}

function renderSelects(children, policies){
  const polSel = $('pc-ch-policy');
  polSel.replaceChildren(
    ...(policies || []).map(p => el('option', { value: p.id }, `${p.name} (${p.daily_limit_minutes}p/ngày)`))
  );
  const chSel = $('pc-ep-child');
  if(!children || !children.length){
    chSel.replaceChildren(el('option', { value: '' }, '-- Tạo hồ sơ bé trước --'));
  } else {
    chSel.replaceChildren(
      ...children.map(c => el('option', { value: c.id }, `${c.avatar_emoji || '🧒'} ${c.display_name} (${c.slug})`))
    );
  }
}

function renderInfra(infra){
  if(!infra) return;
  const ag = infra.adguard || {};
  const tg = infra.telegram || {};
  const adb = infra.adb || {};
  const pin = infra.pin || {};

  $('pc-infra-badges').replaceChildren(
    el('span', { className: `badge ${ag.configured ? 'b-ok' : 'b-warn'}` }, `AdGuard: ${ag.mode || 'none'}`),
    el('span', { className: `badge ${ag.doh_url ? 'b-ok' : 'b-warn'}` }, ag.doh_url ? 'iOS DoH: Đã bật' : 'iOS DoH: Chưa cấu hình'),
    el('span', { className: `badge ${adb.enabled && adb.library_available ? 'b-ok' : 'b-warn'}` },
      adb.library_available ? (adb.enabled ? 'ADB TV: Sẵn sàng' : 'ADB TV: Đang khóa') : 'ADB TV: Cần image v0.2.0+'
    ),
    el('span', { className: `badge ${tg.configured ? 'b-ok' : (tg.misconfigured ? 'b-bad' : 'b-warn')}` },
      tg.configured ? 'Telegram: Đã bật' : (tg.misconfigured ? 'Telegram: Thiếu Chat ID!' : 'Telegram: Chưa bật')
    ),
    el('span', { className: `badge ${pin.has_pin || pin.has_totp ? 'b-kid' : 'b-warn'}` },
      `PIN: ${pin.has_pin ? 'Có' : 'Chưa'} · TOTP: ${pin.has_totp ? 'Có' : 'Chưa'}`
    )
  );

  $('pc-ag-url').value = ag.url_masked || '';
  $('pc-ag-url').readOnly = Boolean(ag.env_locked);
  $('pc-ag-user').value = ag.username || '';
  $('pc-ag-user').readOnly = Boolean(ag.env_locked);
  $('pc-ag-pass').readOnly = Boolean(ag.env_locked);
  $('pc-ag-doh').value = ag.doh_url || '';
  $('pc-ag-doh').readOnly = Boolean(ag.doh_env_locked ?? ag.env_locked);
  $('btn-pc-save-ag').disabled = Boolean(ag.env_locked && (ag.doh_env_locked ?? true));

  $('pc-tg-chats').value = (tg.allowed_chat_ids || []).join(', ');
  $('pc-tg-report').value = infra.daily_report_hhmm || '21:00';
  $('pc-tg-token').readOnly = Boolean(tg.env_locked);
  $('btn-pc-save-tg').disabled = Boolean(tg.env_locked);
}

function renderEvents(events){
  const box = $('pc-events-list');
  if(!events || !events.length){
    box.replaceChildren(el('div', { className: 'muted' }, 'Chưa có sự kiện nào.'));
    return;
  }
  box.replaceChildren(...events.slice(0, 20).map(ev => {
    const cls = ev.severity === 'critical' ? 'b-bad' : (ev.severity === 'warn' ? 'b-warn' : 'b-ok');
    return el('div', { className: 'row row-item' },
      el('span', { className: `badge ${cls}` }, ev.event_type || 'event'),
      el('span', { className: 'flex-1' }, ev.summary || ''),
      el('span', { className: 'muted mono-sm' }, ev.created_at || '')
    );
  }));
}

export async function loadParental(){
  setPcMsg('', false);
  try {
    const ov = await api('/api/parental/overview');
    renderApprovalQueue(ov.pending_requests, ov.children);
    renderChildren(ov.children);
    renderSelects(ov.children, ov.policies);
    renderInfra(ov.infrastructure);
    renderEvents(ov.events);
  } catch(e){
    setPcMsg('Không tải được bảng Quản lý Bé: ' + e.message, true);
  }
}

async function addChild(){
  setPcMsg('', false);
  try {
    await api('/api/parental/children', {
      method: 'POST',
      body: JSON.stringify({
        avatar_emoji: $('pc-ch-emoji').value.trim() || '🧒',
        display_name: $('pc-ch-name').value.trim(),
        slug: $('pc-ch-slug').value.trim(),
        active_policy_id: $('pc-ch-policy').value || null,
      }),
    });
    $('pc-ch-name').value = '';
    $('pc-ch-slug').value = '';
    setPcMsg('Đã tạo hồ sơ bé thành công!', false);
    await loadParental();
  } catch(e){
    setPcMsg('Lỗi tạo hồ sơ bé: ' + e.message, true);
  }
}

async function addEndpoint(){
  setPcMsg('', false);
  const childId = $('pc-ep-child').value;
  if(!childId){
    setPcMsg('Hãy tạo hồ sơ bé trước khi thêm thiết bị.', true);
    return;
  }
  const platform = $('pc-ep-platform').value;
  const tier = platform === 'android_tv_adb' ? 'adb' : (platform.endsWith('_agent') ? 'agent' : 'network');
  try {
    await api('/api/parental/endpoints', {
      method: 'POST',
      body: JSON.stringify({
        child_id: childId,
        name: $('pc-ep-name').value.trim(),
        platform,
        enforce_tier: tier,
        lan_ip: $('pc-ep-ip').value.trim(),
        adb_port: parseInt($('pc-ep-port').value || '5555', 10) || 5555,
        mac_address: $('pc-ep-mac').value.trim(),
        adguard_client_id: $('pc-ep-agid').value.trim(),
      }),
    });
    $('pc-ep-name').value = '';
    $('pc-ep-ip').value = '';
    $('pc-ep-mac').value = '';
    $('pc-ep-agid').value = '';
    setPcMsg('Đã thêm thiết bị của bé!', false);
    await loadParental();
  } catch(e){
    setPcMsg('Lỗi thêm thiết bị: ' + e.message, true);
  }
}

export function bindParentalEvents(){
  $('btn-pc-refresh').addEventListener('click', loadParental);
  $('btn-pc-refresh-top').addEventListener('click', loadParental);
  $('btn-pc-reconcile').addEventListener('click', async () => {
    setPcMsg('Đang đồng bộ AdGuard & Android TV...', false);
    try {
      const r = await api('/api/parental/reconcile', { method: 'POST' });
      setPcMsg(`Đồng bộ xong (${r.endpoints_synced || 0} thiết bị).`, false);
      await loadParental();
    } catch(e){
      setPcMsg('Lỗi đồng bộ: ' + e.message, true);
    }
  });
  $('btn-pc-add-child').addEventListener('click', addChild);
  $('btn-pc-add-ep').addEventListener('click', addEndpoint);
  $('btn-pc-pair-close').addEventListener('click', () => {
    $('pc-pair-box').classList.add('hidden');
    $('pc-pair-code').textContent = '';
    clearQrCanvas($('pc-pair-qr'));
  });
  $('btn-pc-ios-close').addEventListener('click', () => {
    $('pc-ios-box').classList.add('hidden');
    $('pc-ios-enroll-url').textContent = '';
    $('pc-ios-meta').textContent = '';
    $('pc-ios-dl').setAttribute('href', '#');
    clearQrCanvas($('pc-ios-qr'));
  });

  $('btn-pc-load-ag-clients').addEventListener('click', async () => {
    $('pc-ag-clients-out').textContent = 'Đang đọc danh sách client từ AdGuard Home...';
    try {
      const r = await api('/api/parental/adguard/clients');
      if(!r.ok){
        $('pc-ag-clients-out').textContent = r.detail || 'AdGuard Home chưa cấu hình.';
        return;
      }
      const names = (r.auto_clients || []).slice(0, 10).map(c => `${c.name || 'Device'} (${c.ip})`);
      $('pc-ag-clients-out').textContent = names.length ? 'Thiết bị LAN AdGuard thấy: ' + names.join(' · ') : 'Chưa thấy auto-client nào.';
    } catch(e){
      $('pc-ag-clients-out').textContent = 'Lỗi: ' + e.message;
    }
  });

  $('btn-pc-save-ag').addEventListener('click', async () => {
    try {
      const pwd = $('pc-ag-pass').value;
      const r = await api('/api/parental/settings/adguard', {
        method: 'POST',
        body: JSON.stringify({
          url: $('pc-ag-url').value.trim(),
          username: $('pc-ag-user').value.trim(),
          password: pwd ? pwd : null,
          doh_url: $('pc-ag-doh').value.trim(),
        }),
      });
      $('pc-ag-pass').value = '';
      $('pc-ag-out').textContent = JSON.stringify(r, null, 2);
      await loadParental();
    } catch(e){
      $('pc-ag-out').textContent = 'Lỗi lưu AdGuard: ' + e.message;
    }
  });

  $('btn-pc-test-ag').addEventListener('click', async () => {
    $('pc-ag-out').textContent = 'Đang kiểm tra AdGuard Home...';
    try {
      const r = await api('/api/parental/adguard/test', { method: 'POST' });
      $('pc-ag-out').textContent = JSON.stringify(r, null, 2);
    } catch(e){
      $('pc-ag-out').textContent = 'Lỗi kiểm tra AdGuard: ' + e.message;
    }
  });

  $('btn-pc-save-tg').addEventListener('click', async () => {
    try {
      const tok = $('pc-tg-token').value;
      const r = await api('/api/parental/settings/telegram', {
        method: 'POST',
        body: JSON.stringify({
          bot_token: tok ? tok : null,
          allowed_chat_ids: $('pc-tg-chats').value.trim(),
          daily_report_hhmm: $('pc-tg-report').value.trim(),
        }),
      });
      $('pc-tg-token').value = '';
      $('pc-tg-out').textContent = JSON.stringify(r, null, 2);
      await loadParental();
    } catch(e){
      $('pc-tg-out').textContent = 'Lỗi lưu Telegram: ' + e.message;
    }
  });

  $('btn-pc-test-tg').addEventListener('click', async () => {
    $('pc-tg-out').textContent = 'Đang gửi tin nhắn thử tới Telegram phụ huynh...';
    try {
      const r = await api('/api/parental/telegram/test', { method: 'POST' });
      $('pc-tg-out').textContent = JSON.stringify(r, null, 2);
    } catch(e){
      $('pc-tg-out').textContent = 'Lỗi gửi Telegram: ' + e.message;
    }
  });

  $('btn-pc-save-pin').addEventListener('click', async () => {
    try {
      const r = await api('/api/parental/settings/pin', {
        method: 'POST',
        body: JSON.stringify({ pin: $('pc-pin-input').value.trim() }),
      });
      $('pc-pin-input').value = '';
      $('pc-tg-out').textContent = 'Đã cập nhật Mã PIN phụ huynh (băm scrypt): ' + JSON.stringify(r.pin);
      await loadParental();
    } catch(e){
      $('pc-tg-out').textContent = 'Lỗi đặt PIN: ' + e.message;
    }
  });

  $('btn-pc-gen-totp').addEventListener('click', async () => {
    if(!confirm('Tạo mã bí mật TOTP 2FA mới? Mã cũ trên app Authenticator sẽ hết hiệu lực.')) return;
    try {
      const r = await api('/api/parental/settings/totp', { method: 'POST' });
      $('pc-tg-out').textContent = `🔑 Khóa TOTP (chỉ hiện 1 lần — nhập vào Google/Microsoft Authenticator):\nSecret: ${r.totp_secret}\nURI   : ${r.otpauth_uri}`;
      await loadParental();
    } catch(e){
      $('pc-tg-out').textContent = 'Lỗi tạo TOTP: ' + e.message;
    }
  });

  $('tab-parental').addEventListener('click', async e => {
    const btn = e.target.closest('button[data-pc-action]');
    if(!btn) return;
    const { pcAction, id, mode, mins, decision, name } = btn.dataset;
    try {
      if(pcAction === 'mode'){
        await api('/api/parental/children/' + encodeURIComponent(id) + '/mode', {
          method: 'POST',
          body: JSON.stringify({ mode: mode || '' }),
        });
        await loadParental();
      } else if(pcAction === 'bonus'){
        await api('/api/parental/children/' + encodeURIComponent(id) + '/bonus', {
          method: 'POST',
          body: JSON.stringify({ minutes: parseInt(mins || '15', 10) }),
        });
        await loadParental();
      } else if(pcAction === 'del-child'){
        if(!confirm('Xóa hồ sơ bé này và toàn bộ thiết bị gắn kèm?')) return;
        await api('/api/parental/children/' + encodeURIComponent(id), { method: 'DELETE' });
        await loadParental();
      } else if(pcAction === 'del-ep'){
        if(!confirm('Xóa thiết bị quản lý này?')) return;
        await api('/api/parental/endpoints/' + encodeURIComponent(id), { method: 'DELETE' });
        await loadParental();
      } else if(pcAction === 'adb-test'){
        $('pc-ag-out').textContent = 'Đang kiểm tra kết nối ADB tới Android TV...';
        const r = await api('/api/parental/endpoints/' + encodeURIComponent(id) + '/adb-test', { method: 'POST' });
        $('pc-ag-out').textContent = JSON.stringify(r, null, 2);
      } else if(pcAction === 'pair-code'){
        const r = await api('/api/parental/endpoints/' + encodeURIComponent(id) + '/pair-code', { method: 'POST' });
        const code = String(r.pairing_code || '');
        $('pc-pair-title').textContent = `🔗 Mã ghép nối cho "${name || id}" (hết hạn: ${r.expires_at || '5 phút'})`;
        $('pc-pair-code').textContent = code;
        renderQrToCanvas($('pc-pair-qr'), JSON.stringify({ u: window.location.origin, c: code }));
        $('pc-pair-box').classList.remove('hidden');
      } else if(pcAction === 'ios-qr'){
        const r = await api('/api/parental/endpoints/' + encodeURIComponent(id) + '/ios-enroll-link', { method: 'POST' });
        const rawEnroll = String(r.enroll_url || r.url || r.enroll_path || '');
        const enrollTarget = rawEnroll || (r.token ? `/enroll/ios/${encodeURIComponent(r.token)}.mobileconfig` : '');
        const fullEnrollUrl = enrollTarget.startsWith('/') ? (window.location.origin + enrollTarget) : enrollTarget;
        const directHref = '/api/parental/endpoints/' + encodeURIComponent(id) + '/ios-profile';
        $('pc-ios-title').textContent = `🍎 QR Code iOS DoH cho "${name || id}" (hết hạn: ${r.expires_at || '5 phút'})`;
        $('pc-ios-enroll-url').textContent = fullEnrollUrl || directHref;
        $('pc-ios-meta').textContent = r.doh_client_id ? `ClientID: ${r.doh_client_id}` : '';
        $('pc-ios-dl').setAttribute('href', isSafeUrl(directHref) ? directHref : '#');
        if(isSafeUrl(fullEnrollUrl)){
          renderQrToCanvas($('pc-ios-qr'), fullEnrollUrl);
        } else {
          clearQrCanvas($('pc-ios-qr'));
        }
        $('pc-ios-box').classList.remove('hidden');
      } else if(pcAction === 'cmd-lock'){
        if(!confirm(`Khóa màn hình thiết bị "${name || id}" ngay bây giờ?`)) return;
        const r = await api('/api/parental/endpoints/' + encodeURIComponent(id) + '/command', {
          method: 'POST',
          body: JSON.stringify({
            action: 'lock_now',
            params: { reason: 'Phụ huynh đã khóa máy từ xa.' },
          }),
        });
        setPcMsg(r.detail || r.summary_vi || `Đã gửi lệnh khóa máy tới "${name || id}".`, false);
        await loadParental();
      } else if(pcAction === 'cmd-toast'){
        const msg = prompt(`Nhập lời nhắn hiển thị trên màn hình "${name || id}":`, 'Sắp hết giờ dùng máy rồi con ơi!');
        if(!msg || !msg.trim()) return;
        const text = msg.trim();
        const r = await api('/api/parental/endpoints/' + encodeURIComponent(id) + '/command', {
          method: 'POST',
          body: JSON.stringify({
            action: 'toast',
            params: { title: 'Thông báo từ Ba Mẹ', body: text, level: 'info' },
          }),
        });
        setPcMsg(r.detail || r.summary_vi || `Đã gửi lời nhắn tới "${name || id}".`, false);
      } else if(pcAction === 'cmd-update'){
        if(!confirm(`Gửi lệnh kiểm tra & tự cập nhật Agent trên "${name || id}" từ GitHub Releases?`)) return;
        const r = await api('/api/parental/endpoints/' + encodeURIComponent(id) + '/command', {
          method: 'POST',
          body: JSON.stringify({
            action: 'check_update',
            params: {},
          }),
        });
        setPcMsg(r.detail || r.summary_vi || `Đã gửi lệnh kiểm tra cập nhật tới "${name || id}".`, false);
        await loadParental();
      } else if(pcAction === 'decide'){
        btn.disabled = true;
        const body = { decision };
        if(mins) body.approved_minutes = parseInt(mins, 10);
        const r = await api('/api/parental/requests/' + encodeURIComponent(id) + '/decide', {
          method: 'POST',
          body: JSON.stringify(body),
        });
        setPcMsg(r.summary_vi || 'Đã xử lý yêu cầu.', false);
        await loadParental();
      }
    } catch(err){
      setPcMsg(err.message || 'Thao tác thất bại.', true);
      if(err && err.status === 409) await loadParental();
    }
  });
}
