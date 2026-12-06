'use strict';
const $ = (id) => document.getElementById(id);
let state;
async function post(path, body) {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok)
    throw new Error(
      'Operation failed. Check network setup, endpoint, credential, and permissions.',
    );
  return response.json();
}
function run(fn) {
  return async () => {
    $('error').textContent = '';
    $('notice').textContent = '';
    try {
      await fn();
    } catch (e) {
      $('error').textContent = e.message;
    }
  };
}
function bytes(value) {
  if (value < 1024) return value + ' B';
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let unit = -1;
  do {
    value /= 1024;
    unit++;
  } while (value >= 1024 && unit < units.length - 1);
  return value.toFixed(1) + ' ' + units[unit];
}
function recent(seconds) {
  if (seconds == null) return '—';
  const elapsed = Math.max(0, Math.floor(Date.now() / 1000 - seconds));
  if (elapsed < 60) return 'Just now';
  if (elapsed < 3600) return Math.floor(elapsed / 60) + ' min ago';
  if (elapsed < 86400) return Math.floor(elapsed / 3600) + ' hr ago';
  return Math.floor(elapsed / 86400) + ' days ago';
}
let refreshId = 0;
async function refresh() {
  const id = ++refreshId;
  try {
    const response = await fetch('state', { cache: 'no-store' });
    if (!response.ok) throw new Error('State request failed');
    const next = await response.json();
    if (id !== refreshId) return;
    state = next;
    $('state-error').textContent = '';
  } catch {
    if (id === refreshId)
      $('state-error').textContent =
        'Could not refresh connector status. Reload the page to retry.';
    return;
  }
  const requesting = !!state.scope;
  $('management').hidden = requesting || !state.manage;
  $('access-open').hidden = !state.access;
  $('dns-open').hidden = !state.resolver;
  if (state.resolver) {
    const names = {
      cloudflare: 'Cloudflare',
      google: 'Google Public DNS',
      adguard: 'AdGuard DNS',
    };
    const resolver = state.resolver;
    $('dns-summary').textContent =
      'DNS: ' +
      (resolver.provider === 'custom'
        ? resolver.url
        : names[resolver.provider]);
  }
  if (state.access) {
    const count = state.access.entries.length;
    $('access-summary').textContent = state.access.enabled
      ? 'Public IPs + ' + count + (count === 1 ? ' exception' : ' exceptions')
      : 'Only Public IPs';
  }
  $('connections').hidden = requesting;
  $('status').hidden = requesting && state.network && !state.legacyNetwork;
  const networkState = state.legacyNetwork
    ? 'legacy'
    : state.network
      ? 'connected'
      : 'disconnected';
  $('status').dataset.state = networkState;
  $('network-state').textContent = {
    connected: 'Connected',
    disconnected: 'Disconnected',
    legacy: 'Network upgrade required',
  }[networkState];
  $('network-detail').textContent = state.legacyNetwork
    ? 'Create a new connector grain and reconnect your consumer to replace the legacy TLS network.'
    : state.network
      ? 'TCP network access is granted. HTTPS connections use certificate verification.'
      : 'A Sandstorm administrator must grant TCP network access from this grain.';
  $('network').hidden = requesting || !state.manage || state.network;
  $('disconnect').hidden = requesting || !state.manage || !state.network;
  $('approval').hidden =
    !state.manage || !requesting || !state.network || state.legacyNetwork;
  if (state.scope) {
    const auth = state.scope.authentication;
    const placement =
      auth === 'Bearer'
        ? 'Authorization: Bearer [value]'
        : auth === 'None'
          ? 'No authentication'
          : auth.ApiKey + ': [value]';
    $('endpoint').textContent = state.scope.base_url;
    $('methods').textContent = state.scope.methods.join('\n');
    const needsSecret = auth !== 'None';
    $('credential').hidden = !needsSecret;
    $('credential-label').textContent =
      auth === 'Bearer' ? 'Bearer token' : 'API key';
    $('secret').disabled = !needsSecret;
    $('secret').required = needsSecret;
    $('auth-note').textContent =
      auth === 'None'
        ? 'No authentication required.'
        : 'Sent as ' +
          placement +
          '. Stored only for this connection; forgotten when revoked.';
  }
  const focusedGrant = document.activeElement?.dataset.grantId;
  const rows = document.createDocumentFragment();
  $('empty-grants').hidden = state.grants.length !== 0;
  $('grant-table').hidden = state.grants.length === 0;
  for (const grant of state.grants) {
    const row = document.createElement('tr');
    const usage = grant.usage;
    const values = [
      grant.scope.base_url,
      grant.scope.methods.join(', '),
      grant.enabled ? 'Enabled' : 'Revoked',
      usage ? String(usage.requests) : '—',
      recent(usage?.last_request),
      usage ? bytes(usage.uploaded) : '—',
      usage ? bytes(usage.downloaded) : '—',
      '',
    ];
    const cells = values.map((value) => {
      const cell = document.createElement('td');
      cell.textContent = value;
      row.append(cell);
      return cell;
    });
    const id = document.createElement('small');
    id.textContent = grant.id.slice(0, 8);
    id.title = grant.id;
    cells[0].append(id);
    if (usage?.last_request != null)
      cells[4].title = new Date(usage.last_request * 1000).toLocaleString();
    if (state.manage && grant.enabled) {
      const button = document.createElement('button');
      button.textContent = 'Revoke';
      button.dataset.grantId = grant.id;
      button.setAttribute(
        'aria-label',
        'Revoke connection to ' + grant.scope.base_url,
      );
      button.onclick = run(async () => {
        await post('revoke', { id: grant.id });
        await refresh();
      });
      cells[7].append(button);
    }
    rows.append(row);
  }
  $('grants').replaceChildren(rows);
  if (focusedGrant) {
    const target = Array.from($('grants').querySelectorAll('button')).find(
      (button) => button.dataset.grantId === focusedGrant,
    );
    (target || $('grant-table')).focus({ preventScroll: true });
  }
}
$('refresh-connections').onclick = async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await refresh();
  } finally {
    button.disabled = false;
  }
};

function toggleAccessList() {
  const enabled = $('access-enabled').checked;
  $('access-list').disabled = !enabled;
  $('access-list').hidden = !enabled;
}
$('access-open').onclick = () => {
  $('access-enabled').checked = state.access.enabled;
  $('access-entries').value = state.access.entries.join('\n');
  $('access-error').textContent = '';
  toggleAccessList();
  $('access-dialog').showModal();
};
$('access-enabled').onchange = toggleAccessList;
$('access-cancel').onclick = () => $('access-dialog').close();
$('access-form').onsubmit = async (event) => {
  event.preventDefault();
  const enabled = $('access-enabled').checked;
  const entries = enabled
    ? $('access-entries')
        .value.split(/[,\n]/)
        .map((s) => s.trim())
        .filter(Boolean)
    : [];
  if (enabled && !entries.length) {
    $('access-error').textContent = 'Enter at least one allowed destination.';
    return;
  }
  $('access-save').disabled = true;
  try {
    await post('access', { enabled, entries });
    await refresh();
    $('access-dialog').close();
    $('notice').textContent = 'Destination access saved.';
  } catch {
    $('access-error').textContent =
      'Could not save. Check each entry for a valid IP, CIDR network, IP range, or exact hostname.';
  } finally {
    $('access-save').disabled = false;
  }
};
function selectProvider() {
  const custom = $('dns-provider').value === 'custom';
  $('dns-custom').hidden = !custom;
  $('dns-custom').disabled = !custom;
}
$('dns-open').onclick = () => {
  const settings = state.resolver;
  $('dns-provider').value = settings.provider;
  $('dns-url').value = settings.url || '';
  $('dns-address').value = settings.address || '';
  $('dns-error').textContent = '';
  selectProvider();
  $('dns-dialog').showModal();
};
$('dns-provider').onchange = selectProvider;
$('dns-cancel').onclick = () => $('dns-dialog').close();
$('dns-form').onsubmit = async (event) => {
  event.preventDefault();
  const settings = { provider: $('dns-provider').value };
  if (settings.provider === 'custom') {
    settings.url = $('dns-url').value.trim();
    settings.address = $('dns-address').value.trim() || null;
  }
  $('dns-save').disabled = true;
  try {
    await post('resolver', settings);
    await refresh();
    $('dns-dialog').close();
    $('notice').textContent = 'DNS settings saved.';
  } catch {
    $('dns-error').textContent =
      'Could not save DNS settings. For a custom resolver, use an HTTPS URL and a public bootstrap IP.';
  } finally {
    $('dns-save').disabled = false;
  }
};
$('disconnect').onclick = run(async () => {
  $('disconnect').disabled = true;
  try {
    const result = await post('disconnect', {});
    await refresh();
    $('notice').textContent = result.warning || 'Disconnected.';
  } finally {
    $('disconnect').disabled = false;
  }
});
$('network').onclick = run(async () => {
  const rpcId = Array.from(crypto.getRandomValues(new Uint32Array(4)), (n) =>
    n.toString(16),
  ).join('-');
  const handler = async (event) => {
    if (event.source !== window.parent || event.data?.rpcId !== rpcId) return;
    window.removeEventListener('message', handler);
    try {
      if (event.data.token) {
        await post('network', {
          token: event.data.token,
          networkMode: 'plain_tcp',
        });
        await refresh();
      }
    } catch (e) {
      $('error').textContent = e.message;
    } finally {
      $('network').disabled = false;
    }
  };
  $('network').disabled = true;
  window.addEventListener('message', handler);
  window.parent.postMessage(
    {
      powerboxRequest: {
        rpcId,
        query: [state.networkQuery],
        saveLabel: {
          defaultText: 'TCP network for outbound HTTP shim (TLS in grain)',
        },
      },
    },
    '*',
  );
});
$('approval').onsubmit = (event) => {
  event.preventDefault();
  run(async () => {
    const secret = $('secret').value;
    $('secret').value = '';
    $('grant').disabled = true;
    try {
      await post('grant', { secret });
    } finally {
      $('grant').disabled = false;
    }
  })();
};
refresh().catch((e) => {
  $('error').textContent = e.message;
});
// Keep activity current only while the management page is visible.
setInterval(() => {
  if (!state?.scope && !document.hidden) refresh();
}, 10000);
