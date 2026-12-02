/**
 * Minimal read-only popup displaying the active tab's strictly bound Ghost Compartment address.
 * Holds ZERO keys and performs ZERO signing.
 */

import type { BridgeResponseEnvelope, PopupStatusRequest } from './protocol';

async function initPopup(): Promise<void> {
  const box = document.getElementById('status');
  if (!box) return;

  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const tabUrl = tabs[0]?.url;
  if (!tabUrl) {
    box.textContent = 'No active web tab detected.';
    return;
  }

  const req: PopupStatusRequest = { kind: 'zk_popup_get_tab_status', tabUrl };
  chrome.runtime.sendMessage(req, (resp?: BridgeResponseEnvelope) => {
    if (!resp) {
      box.textContent = 'Bridge background unreachable.';
      return;
    }
    if (resp.status === 'ok' && resp.data.kind === 'bound_account') {
      box.textContent = '';
      const line1 = document.createElement('div');
      line1.textContent = `Origin Lock: ${resp.data.bound_origin}`;
      const line2 = document.createElement('div');
      line2.textContent = `Ghost: ${resp.data.label}`;
      line2.style.marginTop = '4px';
      const line3 = document.createElement('div');
      line3.className = 'mono';
      line3.style.marginTop = '6px';
      line3.textContent = resp.data.pubkey_base58;
      box.append(line1, line2, line3);
      return;
    }
    if (resp.status === 'error') {
      box.textContent = `${resp.code}: ${resp.message}`;
    } else {
      box.textContent = 'Unexpected response from desktop host.';
    }
  });
}

void initPopup();
