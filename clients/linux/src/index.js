import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { mkdir, readFile, writeFile, chmod } from 'node:fs/promises';
import { createInterface } from 'node:readline/promises';
import { stdin, stdout } from 'node:process';
import { detectPlatform } from './platform.js';
import { secureServiceUrl } from './security.js';

const API_URL = secureServiceUrl(
  process.env.ROARNET_API_URL || 'http://127.0.0.1:3180',
  'RoarNet API URL'
);

const CONFIG_DIR = path.join(
  process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'),
  'roarnet'
);
const SESSION_FILE = path.join(CONFIG_DIR, 'session.json');
const INSTALLATION_FILE = path.join(CONFIG_DIR, 'installation-id');

let rl = createInterface({ input: stdin, output: stdout });

let session = null;

async function questionHidden(prompt) {
  if (!stdin.isTTY || typeof stdin.setRawMode !== 'function') {
    throw new Error('Password input requires an interactive terminal.');
  }

  rl.close();
  stdout.write(prompt);
  stdin.setRawMode(true);
  stdin.resume();

  return new Promise((resolve, reject) => {
    let value = '';
    let finished = false;

    function cleanup() {
      if (finished) return;
      finished = true;
      stdin.off('data', onData);
      stdin.setRawMode(false);
      stdout.write('\n');
      rl = createInterface({ input: stdin, output: stdout });
    }

    function onData(chunk) {
      for (const char of chunk.toString('utf8')) {
        if (char === '\u0003') {
          cleanup();
          reject(new Error('Password input cancelled.'));
          return;
        }

        if (char === '\r' || char === '\n') {
          cleanup();
          resolve(value);
          return;
        }

        if (char === '\u007f' || char === '\b') {
          value = value.slice(0, -1);
          continue;
        }

        if (char >= ' ' && char !== '\u007f') {
          value += char;
        }
      }
    }

    stdin.on('data', onData);
  });
}

async function saveSession(data) {
  await mkdir(CONFIG_DIR, { recursive: true, mode: 0o700 });
  await chmod(CONFIG_DIR, 0o700);

  await writeFile(
    SESSION_FILE,
    JSON.stringify(data, null, 2),
    { mode: 0o600 }
  );

  await chmod(SESSION_FILE, 0o600);
  session = data;
}

async function getInstallationId() {
  await mkdir(CONFIG_DIR, { recursive: true, mode: 0o700 });
  await chmod(CONFIG_DIR, 0o700);

  try {
    const id = (await readFile(INSTALLATION_FILE, 'utf8')).trim();
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) {
      return id;
    }
  } catch {}

  const id = crypto.randomUUID();
  await writeFile(INSTALLATION_FILE, id, { mode: 0o600 });
  await chmod(INSTALLATION_FILE, 0o600);
  return id;
}

async function loadSession() {
  try {
    const raw = await readFile(SESSION_FILE, 'utf8');
    const data = JSON.parse(raw);

    if (
      typeof data.token !== 'string' ||
      !data.token ||
      typeof data.provider !== 'string'
    ) return null;

    session = data;
    return data;
  } catch {
    return null;
  }
}


async function refreshSupabaseSession() {
  if (
    session?.provider !== 'supabase' ||
    !session.refreshToken
  ) {
    throw new Error('Supabase session cannot be refreshed. Please log in again.');
  }

  const supabaseUrl = secureServiceUrl(
    session.supabaseUrl || process.env.ROARNET_SUPABASE_URL || '',
    'Supabase URL'
  );

  const anonKey =
    session.anonKey ||
    process.env.ROARNET_SUPABASE_ANON_KEY ||
    '';

  if (!supabaseUrl || !anonKey) {
    throw new Error('Supabase URL and publishable/anon key are required for refresh.');
  }

  const response = await fetch(
    `${supabaseUrl}/auth/v1/token?grant_type=refresh_token`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        apikey: anonKey
      },
      body: JSON.stringify({ refresh_token: session.refreshToken }),
      signal: AbortSignal.timeout(15000)
    }
  );

  const auth = await response.json().catch(() => ({}));

  if (!response.ok || !auth.access_token) {
    throw new Error(
      auth.msg || auth.message || auth.error_description ||
      'Supabase session refresh failed. Please log in again.'
    );
  }

  const expiresAt = Number(
    auth.expires_at ||
    (auth.expires_in
      ? Math.floor(Date.now() / 1000) + auth.expires_in
      : 0)
  ) || null;

  await saveSession({
    ...session,
    token: auth.access_token,
    refreshToken: auth.refresh_token || session.refreshToken,
    expiresAt
  });
}

async function ensureFreshSession() {
  if (
    session?.provider === 'supabase' &&
    session.refreshToken &&
    Number.isFinite(Number(session.expiresAt)) &&
    Number(session.expiresAt) <= Math.floor(Date.now() / 1000) + 60
  ) {
    await refreshSupabaseSession();
  }
}

async function api(endpoint, options = {}, retried = false) {
  if (!retried) await ensureFreshSession();
  const headers = {
    Accept: 'application/json',
    ...(options.body ? { 'Content-Type': 'application/json' } : {}),
    ...(session?.token
      ? { Authorization: `Bearer ${session.token}` }
      : {}),
    ...options.headers
  };

  const response = await fetch(`${API_URL}${endpoint}`, {
    ...options,
    headers,
    signal: AbortSignal.timeout(15000)
  });

  if (
    response.status === 401 &&
    !retried &&
    session?.provider === 'supabase' &&
    session.refreshToken
  ) {
    await refreshSupabaseSession();
    return api(endpoint, options, true);
  }

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const error = new Error(
      data.error || `HTTP ${response.status}`
    );
    error.status = response.status;
    throw error;
  }

  return data;
}

async function loginLegacy() {
  const loginId = (await rl.question('Email / Login ID: ')).trim();
  const password = await questionHidden('Password: ');

  const data = await api('/api/participant/login', {
    method: 'POST',
    body: JSON.stringify({ loginId, password })
  });

  await saveSession({
    token: data.token,
    provider: 'legacy',
    expiresAt: data.expiresAt,
    participant: data.participant
  });

  console.log('\nLogin successful.');
}

async function loginSupabase() {
  const supabaseUrl = secureServiceUrl(
    process.env.ROARNET_SUPABASE_URL ||
      await rl.question('Supabase URL: '),
    'Supabase URL'
  );

  const anonKey = process.env.ROARNET_SUPABASE_ANON_KEY ||
    await rl.question('Supabase publishable/anon key: ');

  const email = (await rl.question('Email: ')).trim();
  const password = await questionHidden('Password: ');

  const response = await fetch(
    `${supabaseUrl}/auth/v1/token?grant_type=password`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        apikey: anonKey
      },
      body: JSON.stringify({ email, password }),
      signal: AbortSignal.timeout(15000)
    }
  );

  const auth = await response.json().catch(() => ({}));

  if (!response.ok || !auth.access_token) {
    throw new Error(
      auth.msg || auth.message || auth.error_description ||
      'Supabase login failed'
    );
  }

  const previous = session;
  session = {
    token: auth.access_token,
    provider: 'supabase',
    refreshToken: auth.refresh_token || null,
    expiresAt: Number(auth.expires_at || 0) || null,
    supabaseUrl,
    anonKey
  };

  try {
    const account = await api('/api/participant/account');

    await saveSession({
      token: auth.access_token,
      provider: 'supabase',
      refreshToken: auth.refresh_token || null,
      expiresAt: Number(auth.expires_at || 0) || null,
      supabaseUrl,
      anonKey,
      participant: account.participant
    });

    console.log('\nSupabase login successful.');
  } catch (error) {
    session = previous;
    throw error;
  }
}

async function showAccount() {
  const data = await api('/api/participant/me');

  console.log('\n=== ACCOUNT ===');
  console.log(JSON.stringify(data.participant, null, 2));
}

async function showWallet() {
  const data = await api('/api/participant/wallet');

  console.log('\n=== WALLET ===');
  console.log(JSON.stringify(data, null, 2));
}

async function showDevices() {
  const data = await api('/api/participant/devices');

  console.log('\n=== LINKED DEVICES ===');
  console.log(JSON.stringify(data.devices || [], null, 2));
}

async function registerDevice() {
  const installationId = await getInstallationId();
  const label = `RoarNet Linux - ${os.hostname()}`;

  const data = await api('/api/participant/devices/register', {
    method: 'POST',
    body: JSON.stringify({ installationId, label })
  });

  console.log('\n=== DEVICE REGISTRATION ===');
  console.log(JSON.stringify(data, null, 2));
}

async function logout() {
  const current = session;
  let serverLogoutError = null;

  try {
    await api('/api/participant/logout', { method: 'POST' });
  } catch (error) {
    serverLogoutError = error;
  }

  if (current?.provider === 'supabase' && current.token) {
    let supabaseUrl = '';
    try {
      supabaseUrl = secureServiceUrl(
        current.supabaseUrl || process.env.ROARNET_SUPABASE_URL || '',
        'Supabase URL'
      );
    } catch (error) {
      console.error('Supabase logout URL rejected:', error.message);
    }

    const anonKey =
      current.anonKey ||
      process.env.ROARNET_SUPABASE_ANON_KEY ||
      '';

    if (supabaseUrl && anonKey) {
      try {
        const response = await fetch(
          `${supabaseUrl}/auth/v1/logout`,
          {
            method: 'POST',
            headers: {
              apikey: anonKey,
              Authorization: `Bearer ${current.token}`
            },
            signal: AbortSignal.timeout(15000)
          }
        );

        if (!response.ok) {
          throw new Error(`Supabase logout HTTP ${response.status}`);
        }
      } catch (error) {
        console.error('Supabase remote logout failed:', error.message);
      }
    }
  }

  session = null;

  try {
    await writeFile(SESSION_FILE, '', { mode: 0o600 });
    await chmod(SESSION_FILE, 0o600);
  } catch {}

  if (serverLogoutError) {
    console.error('RoarNet server logout failed:', serverLogoutError.message);
  }

  console.log('Local session cleared.');
}

async function gatewayStatus() {
  let gateway;

  try {
    gateway = secureServiceUrl(
      process.env.ROARNET_GATEWAY_URL || 'http://127.0.0.1:3182',
      'RoarNet Gateway URL'
    );
  } catch (error) {
    console.error('Gateway URL rejected:', error.message);
    return;
  }

  try {
    const response = await fetch(`${gateway}/health`, {
      signal: AbortSignal.timeout(5000)
    });

    const data = await response.json();

    console.log('\n=== GATEWAY ===');
    console.log('HTTP:', response.status);
    console.log('Status:', data.status ?? 'unknown');
    console.log('Mode:', data.mode ?? 'unknown');
    console.log('Traffic forwarding:', data.trafficForwarding ?? 'unknown');
  } catch {
    console.log('\nGateway unavailable.');
  }
}

async function menu() {
  while (session) {
    console.log(`
=== RoarNet Linux ===
1. Account
2. Wallet
3. Linked devices
4. Register this Linux device
5. Gateway status
6. Logout
0. Exit
`);

    const choice = (await rl.question('Select: ')).trim();

    try {
      switch (choice) {
        case '1': await showAccount(); break;
        case '2': await showWallet(); break;
        case '3': await showDevices(); break;
        case '4': await registerDevice(); break;
        case '5': await gatewayStatus(); break;
        case '6': await logout(); break;
        case '0': return;
        default: console.log('Invalid selection.');
      }
    } catch (error) {
      console.error('\nOperation failed:', error.message);

      if (error.status === 401) {
        console.log('Session expired or invalid. Please log in again.');
        session = null;
      }
    }
  }
}

async function main() {
  if (process.platform !== 'linux') {
    throw new Error('This client requires a real Linux environment.');
  }

  if (Number(process.versions.node.split('.')[0]) < 22) {
    throw new Error('Node.js 22 or newer is required.');
  }

  const platform = await detectPlatform();

  console.log('=== RoarNet Linux Client 0.2.0 ===');
  console.log('Distribution:', platform.distribution.name);
  console.log('Architecture:', platform.architecture);
  console.log('Kernel:', platform.kernelRelease);
  console.log('Node.js:', platform.nodeVersion);
  console.log('API:', API_URL);
  console.log('Relay: disabled');
  console.log('Traffic sharing: disabled');

  await loadSession();

  if (session) {
    try {
      await showAccount();
    } catch {
      session = null;
      console.log('\nSaved session is invalid. Please log in again.');
    }
  }

  while (!session) {
    console.log(`
=== Sign in to RoarNet ===
1. Legacy RoarNet account
2. Supabase account
0. Exit
`);

    const choice = (await rl.question('Select: ')).trim();

    try {
      if (choice === '1') await loginLegacy();
      else if (choice === '2') await loginSupabase();
      else if (choice === '0') return;
      else console.log('Invalid selection.');
    } catch (error) {
      console.error('Login failed:', error.message);
    }
  }

  await menu();
}

main()
  .catch(error => {
    console.error('RoarNet error:', error.message);
    process.exitCode = 1;
  })
  .finally(() => rl.close());
