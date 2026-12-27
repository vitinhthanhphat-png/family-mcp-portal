// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

import { $, api, el } from './core.js';

let allTools = [];

export async function loadPacks(){
  const d = await api('/api/packs');
  const allPacks = (d && Array.isArray(d.packs)) ? d.packs : [];
  allTools = allPacks.flatMap(p => Array.isArray(p.tools) ? p.tools : []);

  $('sb-tool').replaceChildren(
    ...allTools.map(t => el('option', { value: t.name }, `${t.title_vi} (${t.name})`))
  );
  fillSandboxTemplate();

  const packCards = allPacks.map(p => {
    const toolCards = (p.tools || []).map(t => el('div', { className: 'tool-card' },
      el('div', null,
        el('div', { className: 'row justify-between' },
          el('b', null, t.title_vi || ''),
          t.kids_safe
            ? el('span', { className: 'badge b-kid' }, 'Kids Safe')
            : el('span', { className: 'badge b-warn' }, 'Người lớn')
        ),
        el('div', { className: 'muted my-6' }, t.description || '')
      ),
      el('div', null,
        el('div', { className: 'ex' }, `Dùng: "${t.example_prompt || ''}"`),
        el('button', {
          type: 'button',
          className: 'btn sec sm mt-6',
          dataset: { action: 'pick-sandbox', tool: t.name },
        }, 'Test thử')
      )
    ));

    return el('div', { className: 'card' },
      el('h2', null,
        `${p.icon || ''} ${p.name_vi || ''} `,
        el('span', { className: 'badge b-ok' }, `${p.tool_count || 0} công cụ`)
      ),
      el('p', { className: 'muted mt-0' }, p.description_vi || ''),
      el('div', { className: 'tools-grid' }, toolCards)
    );
  });
  $('packs-container').replaceChildren(...packCards);
}

function fillSandboxTemplate(){
  const t = allTools.find(x => x.name === $('sb-tool').value);
  if(!t) return;
  const sample = {};
  const props = (t.parameters && t.parameters.properties) || {};
  const required = (t.parameters && t.parameters.required) || [];
  for(const [k, v] of Object.entries(props)){
    if(required.includes(k)){
      sample[k] = v.enum ? v.enum[0] : (v.type === 'number' || v.type === 'integer' ? 1 : '');
    }
  }
  $('sb-args').value = JSON.stringify(sample, null, 2);
}

function pickSandbox(name){
  $('sb-tool').value = name;
  fillSandboxTemplate();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

async function runSandbox(){
  $('sb-out').textContent = 'Đang chạy...';
  try {
    const args = JSON.parse($('sb-args').value || '{}');
    const res = await api('/api/tools/test', {
      method: 'POST',
      body: JSON.stringify({
        tool_name: $('sb-tool').value,
        args,
        kids_mode: $('sb-kids').checked,
      }),
    });
    $('sb-out').textContent = (res.text || '') + (res.device_action ? '\n\n[device_action]\n' + JSON.stringify(res.device_action, null, 2) : '');
  } catch(e){
    $('sb-out').textContent = 'Lỗi: ' + e.message;
  }
}

export function bindToolEvents(){
  $('sb-tool').addEventListener('change', fillSandboxTemplate);
  $('btn-run-sandbox').addEventListener('click', runSandbox);
  $('packs-container').addEventListener('click', e => {
    const btn = e.target.closest('button[data-action="pick-sandbox"]');
    if(btn) pickSandbox(btn.dataset.tool);
  });
}
