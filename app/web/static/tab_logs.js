// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

import { $, api, el } from './core.js';

export async function loadLogs(){
  const tb = $('logs-tbody');
  try {
    const d = await api('/api/logs?limit=60');
    const logs = (d && Array.isArray(d.logs)) ? d.logs : [];
    if(!logs.length){
      tb.replaceChildren(
        el('tr', null, el('td', { colSpan: 5, className: 'muted' }, 'Chưa có nhật ký gọi công cụ.'))
      );
      return;
    }
    const rows = logs.map(l => el('tr', null,
      el('td', { className: 'muted' }, l.created_at || ''),
      el('td', null,
        (l.device_id || '') + ' ',
        el('span', { className: 'badge b-kid' }, l.gateway || '')
      ),
      el('td', null, el('b', null, l.tool_name || '')),
      el('td', null, el('span', { className: 'badge ' + (l.ok ? 'b-ok' : 'b-bad') }, `${l.ok ? 'OK' : 'ERR'} (${l.latency_ms}ms)`)),
      el('td', { className: 'muted' }, l.summary || '')
    ));
    tb.replaceChildren(...rows);
  } catch(e){
    tb.replaceChildren(
      el('tr', null, el('td', { colSpan: 5, className: 'err-text' }, 'Lỗi tải nhật ký: ' + e.message))
    );
  }
}

export function bindLogEvents(){
  $('btn-refresh-logs').addEventListener('click', loadLogs);
}
