'use strict';

const state = {
  me: null,
  providers: [],
  tokens: JSON.parse(sessionStorage.getItem('authx.tokens') || 'null'),
  pendingTotp: null,
  mailboxAfter: 0,
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const field = (form, name) => new FormData(form).get(name)?.toString().trim() || '';
const csv = value => value.split(',').map(v => v.trim()).filter(Boolean);
const prop = (obj, lower, upper) => obj?.[lower] ?? obj?.[upper];

function getCookie(name) {
  const prefix = `${name}=`;
  for (const part of document.cookie.split(';')) {
    const item = part.trim();
    if (item.startsWith(prefix)) return decodeURIComponent(item.slice(prefix.length));
  }
  return '';
}
function csrfToken() { return getCookie('__Host-authx_csrf') || getCookie('authx_csrf'); }

async function api(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});
  if (options.body && typeof options.body !== 'string') {
    headers.set('Content-Type', 'application/json');
    options.body = JSON.stringify(options.body);
  }
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    const csrf = csrfToken();
    if (csrf) headers.set('X-CSRF-Token', csrf);
  }
  const credentials = options.credentials || 'same-origin';
  const response = await fetch(url, {...options, method, headers, credentials});
  let data = null;
  const contentType = response.headers.get('content-type') || '';
  if (response.status !== 204) {
    data = contentType.includes('json') ? await response.json().catch(() => null) : await response.text();
  }
  if (!response.ok) {
    const message = data?.message || data?.error || (typeof data === 'string' ? data : response.statusText);
    const error = new Error(message || `HTTP ${response.status}`);
    error.status = response.status;
    error.data = data;
    throw error;
  }
  return data;
}

function notify(message, type = 'success') {
  const box = $('#notice');
  box.textContent = message;
  box.className = `notice ${type}`;
  clearTimeout(notify.timer);
  notify.timer = setTimeout(() => box.classList.add('hidden'), 6000);
}
function showError(error) {
  console.error(error);
  const suffix = error?.data?.reason ? ` (${error.data.reason})` : '';
  notify(`${error.message || 'Request failed'}${suffix}`, 'error');
}
function storeTokens(tokens) {
  if (!tokens) return;
  state.tokens = tokens;
  sessionStorage.setItem('authx.tokens', JSON.stringify(tokens));
  renderTokens();
}
function tokenValue(name) {
  return prop(state.tokens, name, name.replace(/_([a-z])/g, (_, c) => c.toUpperCase())) || '';
}
function renderTokens() {
  $('#tokenPanel').textContent = state.tokens ? JSON.stringify(state.tokens, null, 2) : 'No token stored in this browser tab.';
  const access = tokenValue('access_token');
  $('#curlPanel').textContent = access
    ? `curl -H 'Authorization: Bearer ${access}' ${location.origin}/v1/auth/me\n\n# Cookie session\ncurl -b 'authx_session=<cookie>' ${location.origin}/v1/auth/me`
    : 'Sign in to generate examples.';
}

function setAuthenticated(me) {
  state.me = me;
  const user = me?.user || me?.User;
  const principal = me?.principal || me?.Principal;
  const name = prop(user, 'display_name', 'DisplayName') || prop(user, 'email', 'Email') || 'Authenticated user';
  $('#identityName').textContent = name;
  $('#identityMeta').textContent = `${prop(principal, 'tenant_id', 'TenantID') || ''} · AAL${prop(principal, 'assurance', 'Assurance') || 1}`;
  $('#avatar').textContent = name.slice(0, 1).toUpperCase();
  $('#logoutButton').classList.remove('hidden');
}
function setAnonymous() {
  state.me = null;
  $('#identityName').textContent = 'Not signed in';
  $('#identityMeta').textContent = 'Use any enabled provider';
  $('#avatar').textContent = '?';
  $('#logoutButton').classList.add('hidden');
}

async function loadMe(silent = false) {
  try {
    const me = await api('/v1/auth/me');
    setAuthenticated(me);
    renderProfile(me);
    return me;
  } catch (error) {
    if (error.status === 401) {
      setAnonymous();
      if (!silent) showView('signin');
      return null;
    }
    if (!silent) showError(error);
    return null;
  }
}

function renderProfile(me) {
  const user = me?.user || me?.User || {};
  const membership = me?.membership || me?.Membership || {};
  const principal = me?.principal || me?.Principal || {};
  $('#profilePanel').className = 'data-panel';
  $('#profilePanel').innerHTML = dataList({
    'User ID': prop(user, 'id', 'ID'),
    'Email': prop(user, 'email', 'Email'),
    'Email verified': String(prop(user, 'email_verified', 'EmailVerified') ?? false),
    'Display name': prop(user, 'display_name', 'DisplayName'),
    'Status': prop(user, 'status', 'Status'),
    'Authentication': prop(principal, 'auth_method', 'AuthMethod'),
    'Assurance': `AAL${prop(principal, 'assurance', 'Assurance') || 0}`,
  });
  $('#membershipPanel').className = 'data-panel';
  $('#membershipPanel').innerHTML = dataList({
    'Tenant': prop(membership, 'tenant_id', 'TenantID'),
    'Roles': arrayText(prop(membership, 'roles', 'Roles')),
    'Scopes': arrayText(prop(membership, 'scopes', 'Scopes')),
    'Permissions': arrayText(prop(membership, 'permissions', 'Permissions')),
    'Entitlement version': prop(membership, 'entitlement_version', 'EntitlementVersion'),
  });
}
function dataList(values) {
  return Object.entries(values).map(([key, value]) => `<dt>${escapeHTML(key)}</dt><dd>${escapeHTML(value ?? '—')}</dd>`).join('');
}
function arrayText(value) { return Array.isArray(value) ? value.join(', ') : (value || '—'); }
function escapeHTML(value) { return String(value).replace(/[&<>'"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[c])); }
function formatDate(value) { if (!value || String(value).startsWith('0001-')) return '—'; const d = new Date(value); return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString(); }

function showView(name) {
  $$('.view').forEach(v => v.classList.toggle('active', v.id === `view-${name}`));
  $$('#nav button').forEach(b => b.classList.toggle('active', b.dataset.view === name));
  if (name !== 'signin' && !state.me) loadMe();
  if (name === 'account') loadAccount();
  if (name === 'security') loadSecurity();
  if (name === 'sessions') loadSessions();
  if (name === 'apiKeys') loadApiKeys();
  if (name === 'policyLab') loadPolicyLab();
  if (name === 'developer') loadDeveloper();
}

async function loadProviders() {
  try {
    const meta = await api('/v1/auth/providers');
    state.providers = meta.providers || [];
    $('#registrationCard').classList.toggle('hidden', !meta.registration_enabled);
    $('#emailOtpCard').classList.toggle('hidden', !meta.email_otp_enabled);
    $('#magicCard').classList.toggle('hidden', !meta.magic_link_enabled);
    const interactive = state.providers.filter(p => p.interactive && !['magic_link'].includes(p.id));
    $('#providerButtons').innerHTML = interactive.length ? interactive.map(p => `<button class="secondary provider-button" data-provider="${escapeHTML(p.id)}">Continue with ${escapeHTML(providerLabel(p.id))}</button>`).join('') : '<span class="muted">No external OIDC/social providers configured.</span>';
    $$('.provider-button').forEach(button => button.addEventListener('click', () => {
      const provider = encodeURIComponent(button.dataset.provider);
      const redirectURI = `${location.origin}/v1/auth/providers/${provider}/callback`;
      location.href = `/v1/auth/providers/${provider}/begin?redirect_uri=${encodeURIComponent(redirectURI)}&return_to=${encodeURIComponent('/')}`;
    }));
  } catch (error) { showError(error); }
}
function providerLabel(id) { return id.split(/[-_]/).map(v => v.charAt(0).toUpperCase() + v.slice(1)).join(' '); }

function onLogin(result) {
  storeTokens(result.tokens || result.Tokens);
  setAuthenticated({user: result.user || result.User, membership: result.membership || result.Membership, principal: result.principal || result.Principal});
  notify('Signed in successfully.');
  showView('account');
  loadAccount();
}

async function loadAccount() {
  if (!await loadMe(true)) return;
  try {
    const identities = await api('/v1/auth/identities');
    renderIdentities(identities.identities || []);
  } catch (error) { if (error.status !== 401) showError(error); }
  renderTokens();
}
function renderIdentities(items) {
  const panel = $('#identitiesPanel');
  panel.classList.toggle('empty', items.length === 0);
  panel.innerHTML = items.length ? items.map(item => listItem(
    `${prop(item, 'ProviderID', 'ProviderID') || prop(item, 'provider_id', 'provider_id') || 'provider'}`,
    `${prop(item, 'Issuer', 'Issuer') || ''} · ${prop(item, 'ProviderSubject', 'ProviderSubject') || ''}`
  )).join('') : 'No external identities linked.';
}

async function loadSessions() {
  if (!await loadMe(true)) return;
  try {
    const data = await api('/v1/auth/sessions');
    const sessions = data.sessions || [];
    const current = prop(state.me?.principal || {}, 'session_id', 'SessionID');
    const panel = $('#sessionsPanel');
    panel.classList.toggle('empty', sessions.length === 0);
    panel.innerHTML = sessions.length ? sessions.map(session => {
      const id = prop(session, 'ID', 'ID') || session.id;
      const revoked = prop(session, 'RevokedAt', 'RevokedAt') || session.revoked_at;
      const title = `${id === current ? 'Current session' : 'Session'}${revoked && !String(revoked).startsWith('0001-') ? ' · revoked' : ''}`;
      return listItem(title, `${prop(session, 'DeviceID', 'DeviceID') || 'Unknown device'} · last seen ${formatDate(prop(session, 'LastSeenAt', 'LastSeenAt'))}`, `<button class="danger secondary revoke-session" data-id="${escapeHTML(id)}">Revoke</button>`);
    }).join('') : 'No sessions found.';
    $$('.revoke-session').forEach(b => b.addEventListener('click', async () => {
      try { await api(`/v1/auth/sessions/${encodeURIComponent(b.dataset.id)}`, {method:'DELETE'}); notify('Session revoked.'); await loadSessions(); await loadMe(true); } catch (e) { showError(e); }
    }));
  } catch (error) { showError(error); }
}

async function loadApiKeys() {
  if (!await loadMe(true)) return;
  try {
    const data = await api('/v1/auth/api-keys');
    const items = data.api_keys || [];
    const panel = $('#apiKeysPanel');
    panel.classList.toggle('empty', items.length === 0);
    panel.innerHTML = items.length ? items.map(key => {
      const id = prop(key, 'ID', 'ID') || key.id;
      const revoked = prop(key, 'RevokedAt', 'RevokedAt') || key.revoked_at;
      return listItem(prop(key, 'Name', 'Name') || id, `${prop(key, 'LookupPrefix', 'LookupPrefix')} · ${arrayText(prop(key, 'Scopes', 'Scopes'))} · ${revoked && !String(revoked).startsWith('0001-') ? 'revoked' : 'active'}`, `<button class="danger secondary revoke-key" data-id="${escapeHTML(id)}">Revoke</button>`);
    }).join('') : 'No API keys found.';
    $$('.revoke-key').forEach(b => b.addEventListener('click', async () => {
      try { await api(`/v1/auth/api-keys/${encodeURIComponent(b.dataset.id)}`, {method:'DELETE'}); notify('API key revoked.'); loadApiKeys(); } catch(e) { showError(e); }
    }));
  } catch (error) {
    if (error.status === 401 && error.data?.error === 'STEP_UP_REQUIRED') notify('Verify TOTP in Security to reach AAL2 before managing API keys.', 'error');
    else showError(error);
  }
}

async function loadSecurity() {
  if (!await loadMe(true)) return;
  await Promise.allSettled([loadPasskeys(), loadTotpStatus()]);
}
async function loadPasskeys() {
  try {
    const data = await api('/v1/auth/passkeys');
    const items = data.passkeys || [];
    const panel = $('#passkeysPanel');
    panel.classList.toggle('empty', items.length === 0);
    panel.innerHTML = items.length ? items.map(key => listItem(key.name || 'Passkey', `Created ${formatDate(key.created_at)} · last used ${formatDate(key.last_used_at)}`, `<button class="danger secondary revoke-passkey" data-id="${escapeHTML(key.id)}">Revoke</button>`)).join('') : 'No passkeys registered.';
    $$('.revoke-passkey').forEach(b => b.addEventListener('click', async () => {
      try { await api(`/v1/auth/passkeys/${encodeURIComponent(b.dataset.id)}`, {method:'DELETE'}); notify('Passkey revoked.'); loadPasskeys(); } catch(e) { showError(e); }
    }));
  } catch(error) { showError(error); }
}
async function loadTotpStatus() {
  try {
    const data = await api('/v1/auth/totp');
    $('#totpBadge').textContent = data.enabled ? 'Enabled' : 'Not enabled';
    $('#totpEnrollment').classList.toggle('hidden', data.enabled);
    $('#totpManagement').classList.toggle('hidden', !data.enabled);
    if (data.enabled) $('#confirmTotpForm').classList.add('hidden');
  } catch(error) { showError(error); }
}

function listItem(title, meta, actions = '') {
  return `<div class="list-item"><div class="main"><strong>${escapeHTML(title)}</strong><small>${escapeHTML(meta)}</small></div>${actions ? `<div class="actions">${actions}</div>` : ''}</div>`;
}

function b64urlToBytes(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
function bytesToB64url(value) {
  const bytes = new Uint8Array(value || []);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function registerPasskey() {
  if (!window.PublicKeyCredential) throw new Error('WebAuthn is unavailable in this browser or origin.');
  const options = await api('/v1/auth/passkeys/register/begin', {method:'POST', body:{}});
  const credential = await navigator.credentials.create({publicKey:{
    challenge: b64urlToBytes(options.challenge), rp:{id:options.rp_id,name:options.rp_name},
    user:{id:b64urlToBytes(options.user_id),name:options.user_name,displayName:options.display_name || options.user_name},
    pubKeyCredParams: options.algorithms.map(alg => ({type:'public-key',alg})), timeout:options.timeout_ms,
    excludeCredentials:(options.exclude_credential_ids || []).map(id => ({type:'public-key',id:b64urlToBytes(id)})),
    authenticatorSelection:{residentKey:'preferred',userVerification:options.user_verification}, attestation:options.attestation,
  }});
  if (!credential) throw new Error('Passkey creation was cancelled.');
  const name = prompt('Name this passkey', 'My passkey') || 'Passkey';
  await api('/v1/auth/passkeys/register/finish', {method:'POST',body:{
    challenge_id:options.challenge_id, client_data_json:bytesToB64url(credential.response.clientDataJSON),
    attestation_object:bytesToB64url(credential.response.attestationObject),
    transports:credential.response.getTransports ? credential.response.getTransports() : [], name,
  }});
}
async function loginPasskey(userID) {
  if (!window.PublicKeyCredential) throw new Error('WebAuthn is unavailable in this browser or origin.');
  const options = await api('/v1/auth/passkeys/login/begin', {method:'POST',body:{user_id:userID}});
  const credential = await navigator.credentials.get({publicKey:{
    challenge:b64urlToBytes(options.challenge), rpId:options.rp_id, timeout:options.timeout_ms,
    allowCredentials:(options.allow_credential_ids || []).map(id => ({type:'public-key',id:b64urlToBytes(id)})),
    userVerification:options.user_verification,
  }});
  if (!credential) throw new Error('Passkey authentication was cancelled.');
  return api('/v1/auth/passkeys/login/finish', {method:'POST',body:{response:{
    challenge_id:options.challenge_id, credential_id:bytesToB64url(credential.rawId),
    client_data_json:bytesToB64url(credential.response.clientDataJSON), authenticator_data:bytesToB64url(credential.response.authenticatorData),
    signature:bytesToB64url(credential.response.signature), user_handle:credential.response.userHandle ? bytesToB64url(credential.response.userHandle) : '',
  }}});
}

async function loadPolicyLab() {
  if (!await loadMe(true)) return;
  const form = $('#paymentDemoForm');
  const account = field(form, 'account_id') || 'account-1';
  const currency = (field(form, 'currency') || 'USD').toUpperCase();
  const panel = $('#policyBalance');
  try {
    const data = await api(`/v1/demo/funds/${encodeURIComponent(account)}?currency=${encodeURIComponent(currency)}`);
    const balance = data.balance || {};
    panel.className = 'data-panel';
    panel.innerHTML = dataList({
      'Account': data.account_id || account,
      'Available': prop(balance, 'available', 'Available'),
      'Currency': prop(balance, 'currency', 'Currency') || currency,
      'Version': prop(balance, 'version', 'Version'),
      'Environment': data.development_only ? 'Local demo only' : 'Configured',
    });
  } catch (error) {
    panel.className = 'data-panel empty';
    if (error.status === 404) panel.textContent = 'Policy lab is disabled or the demo account does not exist.';
    else if (error.status === 401) panel.textContent = 'Sign in to use the policy lab.';
    else panel.textContent = error.message;
  }
}

async function loadDeveloper() {
  const diagnostics = {};
  for (const endpoint of ['/healthz','/readyz','/v1/auth/providers']) {
    try { diagnostics[endpoint] = await api(endpoint); } catch(e) { diagnostics[endpoint] = {error:e.message,status:e.status}; }
  }
  $('#diagnosticsPanel').textContent = JSON.stringify(diagnostics, null, 2);
  await loadMailbox();
}
async function loadMailbox() {
  try {
    const data = await api(`/v1/dev/mailbox?after=0`);
    const messages = data.messages || [];
    const panel = $('#mailboxPanel');
    panel.classList.toggle('empty', messages.length === 0);
    panel.innerHTML = messages.length ? messages.slice().reverse().map(message => listItem(message.subject, `${message.to} · ${formatDate(message.created_at)}`, `<button class="secondary open-mail" data-id="${message.id}">Open</button>`)).join('') : 'No local messages.';
    $$('.open-mail').forEach(button => button.addEventListener('click', () => openMail(messages.find(m => String(m.id) === button.dataset.id))));
  } catch (error) {
    $('#mailboxPanel').className = 'list-panel empty';
    $('#mailboxPanel').textContent = error.status === 404 ? 'Development mailbox is disabled.' : error.message;
  }
}
function openMail(message) {
  $('#dialogTitle').textContent = message.subject;
  $('#dialogBody').innerHTML = `<p><strong>To:</strong> ${escapeHTML(message.to)}</p><pre class="code-panel">${escapeHTML(message.text || message.html || '')}</pre>`;
  $('#dialog').showModal();
  const otp = (message.text || '').match(/\b(\d{6,10})\b/);
  if (otp) {
    $('#emailVerifyForm [name=code]').value = otp[1];
    $('#emailVerifyForm').classList.remove('hidden');
  }
  const link = (message.text || '').match(/https?:\/\/\S+/);
  if (link) {
    try {
      const u = new URL(link[0]);
      $('#magicVerifyForm [name=challenge_id]').value = u.searchParams.get('challenge') || '';
      $('#magicVerifyForm [name=token]').value = u.searchParams.get('token') || '';
      $('#magicVerifyForm').classList.remove('hidden');
    } catch (_) {}
  }
}

function bindForms() {
  $('#passwordLoginForm').addEventListener('submit', async event => {
    event.preventDefault();
    try { onLogin(await api('/v1/auth/login/password',{method:'POST',body:{email:field(event.target,'email'),password:field(event.target,'password')}})); } catch(e){showError(e);}
  });
  $('#registerForm').addEventListener('submit', async event => {
    event.preventDefault();
    try {
      await api('/v1/auth/register',{method:'POST',body:{email:field(event.target,'email'),password:field(event.target,'password'),display_name:field(event.target,'display_name')}});
      notify('Account created. You can sign in now.');
      $('#passwordLoginForm [name=email]').value = field(event.target,'email');
    } catch(e){showError(e);}
  });
  $('#emailStartForm').addEventListener('submit', async event => {
    event.preventDefault();
    try { const data=await api('/v1/auth/email/start',{method:'POST',body:{email:field(event.target,'email')}}); $('#emailVerifyForm [name=challenge_id]').value=data.challenge_id; $('#emailVerifyForm').classList.remove('hidden'); notify(data.message); setTimeout(loadMailbox,300); } catch(e){showError(e);}
  });
  $('#emailVerifyForm').addEventListener('submit', async event => {
    event.preventDefault();
    try { onLogin(await api('/v1/auth/email/verify',{method:'POST',body:{challenge_id:field(event.target,'challenge_id'),code:field(event.target,'code')}})); } catch(e){showError(e);}
  });
  $('#magicStartForm').addEventListener('submit', async event => {
    event.preventDefault();
    try { const data=await api('/v1/auth/magic/start',{method:'POST',body:{email:field(event.target,'email'),return_to:'/'}}); $('#magicVerifyForm [name=challenge_id]').value=data.challenge_id; $('#magicVerifyForm').classList.remove('hidden'); notify(data.message); setTimeout(loadMailbox,300); } catch(e){showError(e);}
  });
  $('#magicVerifyForm').addEventListener('submit', async event => {
    event.preventDefault();
    try { onLogin(await api('/v1/auth/magic/verify',{method:'POST',body:{challenge_id:field(event.target,'challenge_id'),token:field(event.target,'token')}})); } catch(e){showError(e);}
  });
  $('#passkeyLoginForm').addEventListener('submit', async event => { event.preventDefault(); try { onLogin(await loginPasskey(field(event.target,'user_id'))); } catch(e){showError(e);} });
  $('#changePasswordForm').addEventListener('submit', async event => { event.preventDefault(); try { await api('/v1/auth/password/change',{method:'POST',body:{old_password:field(event.target,'old_password'),new_password:field(event.target,'new_password')}}); state.tokens=null; sessionStorage.removeItem('authx.tokens'); setAnonymous(); notify('Password changed. All sessions were revoked.'); showView('signin'); } catch(e){showError(e);} });
  $('#resetPasswordForm').addEventListener('submit', async event => { event.preventDefault(); try { await api('/v1/auth/password/reset',{method:'POST',body:{new_password:field(event.target,'new_password')}}); state.tokens=null; sessionStorage.removeItem('authx.tokens'); setAnonymous(); notify('Password reset. All sessions were revoked. Sign in with the new password.'); showView('signin'); } catch(e){showError(e);} });
  $('#apiKeyForm').addEventListener('submit', async event => {
    event.preventDefault();
    const expires = field(event.target,'expires_at');
    try { const data=await api('/v1/auth/api-keys',{method:'POST',body:{name:field(event.target,'name'),scopes:csv(field(event.target,'scopes')),permissions:csv(field(event.target,'permissions')),allowed_cidrs:csv(field(event.target,'allowed_cidrs')),allowed_origins:csv(field(event.target,'allowed_origins')),expires_at:expires?new Date(expires).toISOString():null}}); $('#plainApiKey').textContent=data.key; notify('API key created. Copy it now.'); loadApiKeys(); } catch(e){showError(e);}
  });
  $('#confirmTotpForm').addEventListener('submit', async event => { event.preventDefault(); try { const data=await api('/v1/auth/totp/enroll/confirm',{method:'POST',body:{enrollment_id:state.pendingTotp,code:field(event.target,'code')}}); showRecoveryCodes(data.recovery_codes); storeTokens(data.tokens); notify('Authenticator enabled and session upgraded to AAL2.'); state.pendingTotp=null; await loadMe(true); loadTotpStatus(); } catch(e){showError(e);} });
  $('#verifyTotpForm').addEventListener('submit', async event => { event.preventDefault(); try { const data=await api('/v1/auth/totp/verify',{method:'POST',body:{code:field(event.target,'code'),recovery:new FormData(event.target).get('recovery')==='on'}}); storeTokens(data.tokens); notify('Session upgraded to AAL2.'); await loadMe(true); } catch(e){showError(e);} });
  $('#regenerateRecoveryForm').addEventListener('submit', async event => { event.preventDefault(); try { const data=await api('/v1/auth/totp/recovery/regenerate',{method:'POST',body:{code:field(event.target,'code')}}); showRecoveryCodes(data.recovery_codes); notify('Recovery codes regenerated.'); } catch(e){showError(e);} });
  $('#paymentDemoForm').addEventListener('submit', async event => {
    event.preventDefault();
    const form = event.target;
    const idempotencyKey = globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    try {
      const data = await api('/v1/demo/payments', {
        method: 'POST',
        headers: {'Idempotency-Key': idempotencyKey},
        body: {
          account_id: field(form, 'account_id'),
          amount: Number(field(form, 'amount')),
          currency: (field(form, 'currency') || 'USD').toUpperCase(),
        },
      });
      $('#policyResult').textContent = JSON.stringify(data, null, 2);
      notify('Payment passed authorization and was committed.');
      await loadPolicyLab();
    } catch (error) {
      $('#policyResult').textContent = JSON.stringify(error.data || {error: error.message, status: error.status}, null, 2);
      if (error.status === 401 && error.data?.error === 'STEP_UP_REQUIRED') {
        notify('Policy requires AAL2 and recent authentication. Complete TOTP step-up under Security.', 'error');
      } else {
        showError(error);
      }
    }
  });
}
function showRecoveryCodes(codes) { $('#recoveryCodes').textContent=(codes||[]).join('\n'); $('#recoveryCard').classList.remove('hidden'); }

function bindButtons() {
  $$('#nav button').forEach(button => button.addEventListener('click', () => showView(button.dataset.view)));
  $('#logoutButton').addEventListener('click', async () => { try { await api('/v1/auth/logout',{method:'POST',body:{}}); } catch(e){ if(e.status!==401) showError(e); } state.tokens=null; sessionStorage.removeItem('authx.tokens'); setAnonymous(); notify('Signed out.'); showView('signin'); });
  $('#refreshAccount').addEventListener('click', loadAccount);
  $('#refreshSessions').addEventListener('click', loadSessions);
  $('#refreshApiKeys').addEventListener('click', loadApiKeys);
  $('#refreshPolicyLab').addEventListener('click', loadPolicyLab);
  $('#refreshMailbox').addEventListener('click', loadMailbox);
  $('#refreshTokenButton').addEventListener('click', async () => { const refresh=tokenValue('refresh_token'); if(!refresh) return notify('No refresh token is stored in this browser tab.','error'); try { const tokens=await api('/v1/auth/token/refresh',{method:'POST',body:{refresh_token:refresh}}); storeTokens(tokens); notify('Tokens rotated.'); } catch(e){showError(e);} });
  $('#registerPasskeyButton').addEventListener('click', async () => { try { await registerPasskey(); notify('Passkey registered.'); loadPasskeys(); } catch(e){showError(e);} });
  $('#beginTotpButton').addEventListener('click', async () => { try { const data=await api('/v1/auth/totp/enroll/begin',{method:'POST',body:{}}); state.pendingTotp=data.enrollment_id; $('#totpUri').value=data.otpauth_uri; $('#confirmTotpForm').classList.remove('hidden'); $('#totpEnrollment').classList.add('hidden'); } catch(e){showError(e);} });
  $('#disableTotpButton').addEventListener('click', async () => { if(!confirm('Disable TOTP and invalidate recovery codes?')) return; try { await api('/v1/auth/totp',{method:'DELETE'}); notify('Authenticator disabled.'); loadTotpStatus(); } catch(e){showError(e);} });
  $('#copyTotpUri').addEventListener('click', () => copyText($('#totpUri').value));
  $('#copyRecoveryCodes').addEventListener('click', () => copyText($('#recoveryCodes').textContent));
  $('#copyApiKey').addEventListener('click', () => copyText($('#plainApiKey').textContent));
  $('#testApiKey').addEventListener('click', async () => {
    const key = $('#plainApiKey').textContent.trim();
    if (!key || key === 'No new key.') return notify('Create an API key first.', 'error');
    try {
      const result = await api('/v1/auth/me', {headers: {'X-API-Key': key}, credentials: 'omit'});
      $('#apiKeyTestResult').textContent = JSON.stringify(result, null, 2);
      notify('API key authenticated successfully.');
    } catch (error) {
      $('#apiKeyTestResult').textContent = JSON.stringify(error.data || {error: error.message, status: error.status}, null, 2);
      showError(error);
    }
  });
  $('#testAccessToken').addEventListener('click', async () => {
    const token = tokenValue('access_token');
    if (!token) return notify('No access token is stored in this browser tab.', 'error');
    try {
      const result = await api('/v1/auth/me', {headers: {Authorization: `Bearer ${token}`}, credentials: 'omit'});
      $('#bearerTestResult').textContent = JSON.stringify(result, null, 2);
      notify('Bearer token authenticated successfully.');
    } catch (error) {
      $('#bearerTestResult').textContent = JSON.stringify(error.data || {error: error.message, status: error.status}, null, 2);
      showError(error);
    }
  });
  $('#themeButton').addEventListener('click', toggleTheme);
}
async function copyText(value) { try { await navigator.clipboard.writeText(value); notify('Copied to clipboard.'); } catch(e){ showError(e); } }
function toggleTheme() { const next=document.documentElement.dataset.theme==='dark'?'light':'dark'; document.documentElement.dataset.theme=next; localStorage.setItem('authx.theme',next); }

async function checkHealth() {
  try { await api('/healthz'); $('#healthDot').className='dot ok'; $('#healthText').textContent='Service healthy'; } catch(e) { $('#healthDot').className='dot bad'; $('#healthText').textContent='Service unavailable'; }
}
function handleMagicCallback() {
  if (location.pathname !== '/auth/magic/callback') return;
  const params = new URLSearchParams(location.search);
  const challenge = params.get('challenge'); const token=params.get('token');
  if (challenge && token) { $('#magicVerifyForm [name=challenge_id]').value=challenge; $('#magicVerifyForm [name=token]').value=token; $('#magicVerifyForm').classList.remove('hidden'); showView('signin'); notify('Magic link loaded. Confirm to sign in.'); }
}

async function init() {
  document.documentElement.dataset.theme = localStorage.getItem('authx.theme') || (matchMedia('(prefers-color-scheme:dark)').matches ? 'dark' : 'light');
  bindForms(); bindButtons(); renderTokens(); handleMagicCallback();
  await Promise.allSettled([checkHealth(), loadProviders(), loadMe(true)]);
  setInterval(checkHealth, 30000);
}

document.addEventListener('DOMContentLoaded', init);
