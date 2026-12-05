'use strict';
const $ = id => document.getElementById(id);
let state;
async function post(path, body) {
  const response = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  if (!response.ok) throw new Error('Operation failed. Check network setup, endpoint, credential, and permissions.');
  return response.json();
}
function run(fn) { return () => fn().catch(e => { $('error').textContent = e.message; }); }
function bytes(value) {
  if (value < 1024) return value + ' B';
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let unit = -1;
  do { value /= 1024; unit++; } while (value >= 1024 && unit < units.length - 1);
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
async function refresh() {
  state = await (await fetch('state')).json();
  const requesting = !!state.scope;
  $('management').hidden = requesting;
  $('connections').hidden = requesting;
  $('status').hidden = requesting && state.network && !state.legacyNetwork;
  $('status').textContent = state.legacyNetwork ? 'This grain uses the old Sandstorm TLS network. Create a new connector grain and reconnect your consumer; the old network cannot be reused.' : state.network ? 'Network configured. This grain encrypts HTTPS connections and verifies server certificates.' : 'Open this grain directly and grant TCP network access. This grain handles TLS encryption and certificate verification.';
  $('network').hidden = requesting || !state.manage || state.network;
  $('disconnect').hidden = requesting || !state.manage || !state.network;
  $('approval').hidden = !state.manage || !requesting || !state.network || state.legacyNetwork;
  if (state.scope) {
    const auth = state.scope.authentication;
    const placement = auth === 'Bearer' ? 'Authorization: Bearer [value]' : auth === 'None' ? 'No authentication' : auth.ApiKey + ': [value]';
    $('endpoint').textContent = state.scope.base_url;
    $('methods').textContent = state.scope.methods.join('\n');
    const needsSecret = auth !== 'None';
    $('credential').hidden = !needsSecret;
    $('credential-label').textContent = auth === 'Bearer' ? 'Bearer token' : 'API key';
    $('secret').disabled = !needsSecret;
    $('secret').required = needsSecret;
    $('auth-note').textContent = auth === 'None' ? 'No authentication required.' :
      'Sent as ' + placement + '. Stored only for this connection; forgotten when revoked.';
  }
  $('grants').replaceChildren();
  $('empty-grants').hidden = state.grants.length !== 0;
  $('grant-table').hidden = state.grants.length === 0;
  for (const grant of state.grants) {
    const row = document.createElement('tr');
    const usage = grant.usage;
    const values = [grant.scope.base_url, grant.scope.methods.join(', '), grant.enabled ? 'Enabled' : 'Revoked',
      usage ? String(usage.requests) : '—', recent(usage?.last_request),
      usage ? bytes(usage.uploaded) : '—', usage ? bytes(usage.downloaded) : '—', ''];
    const cells = values.map(value => {
      const cell = document.createElement('td'); cell.textContent = value; row.append(cell); return cell;
    });
    const id = document.createElement('small'); id.textContent = grant.id.slice(0, 8); id.title = grant.id; cells[0].append(id);
    if (usage?.last_request != null) cells[4].title = new Date(usage.last_request * 1000).toLocaleString();
    if (state.manage && grant.enabled) {
      const button = document.createElement('button'); button.textContent = 'Revoke';
      button.onclick = run(async () => { await post('revoke', {id:grant.id}); await refresh(); }); cells[7].append(button);
    }
    $('grants').append(row);
  }
}
$('disconnect').onclick = run(async () => {
  $('disconnect').disabled = true;
  try {
    const result = await post('disconnect', {});
    await refresh();
    $('notice').textContent = result.warning || 'Disconnected.';
  }
  finally { $('disconnect').disabled = false; }
});
$('network').onclick = run(async () => {
  const rpcId = Array.from(crypto.getRandomValues(new Uint32Array(4)), n => n.toString(16)).join("-");
  const handler = async event => {
    if (event.source !== window.parent || event.data?.rpcId !== rpcId) return;
    window.removeEventListener('message', handler);
    try { if (event.data.token) { await post('network', {token:event.data.token,networkMode:'plain_tcp'}); await refresh(); } }
    catch (e) { $('error').textContent = e.message; }
  };
  window.addEventListener('message', handler);
  window.parent.postMessage({powerboxRequest:{rpcId,query:[state.networkQuery],saveLabel:{defaultText:'TCP network for outbound HTTP shim (TLS in grain)'}}}, '*');
});
$('approval').onsubmit = event => {
  event.preventDefault();
  run(async () => {
  const secret = $('secret').value; $('secret').value = '';
  $('grant').disabled = true;
  try { await post('grant', {secret}); }
  finally { $('grant').disabled = false; }
  })();
};
refresh().catch(e => { $('error').textContent = e.message; });
// Keep activity current only while the management page is visible.
setInterval(() => {
  if (state && !state.scope && !document.hidden) run(refresh)();
}, 10000);
