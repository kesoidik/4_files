'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const read = name => fs.readFileSync(path.join(__dirname, name), 'utf8');

test('server and browser application parse as JavaScript', () => {
  for (const file of ['server.js','app.js','ton-raw-deposit-verifier.js']) assert.doesNotThrow(() => new vm.Script(read(file), { filename: file }));
});
test('HTML loads frontend assets and has unique static IDs', () => {
  const html = read('index.html');
  assert.ok(html.includes('<html lang="ru">'));
  assert.ok(html.includes('src="app.js?v=20261207-account-sections"'), 'frontend script cache version must match current release');
  assert.ok(html.includes('href="style.css'));
  const ids = [...html.matchAll(/id="([^"]+)"/g)].map(match => match[1]);
  for (const id of ['depositAssetSelect','depositNetworkSelect','accountDepositBalances','cryptoExchangeSettings']) assert.ok(ids.includes(id), 'missing HTML id ' + id);
  assert.equal(ids.length, new Set(ids).size, 'HTML contains duplicate id attributes');
});

test('deposit and admin endpoints remain wired to the frontend', () => {
  const server = read('server.js'), app = read('app.js');
  for (const route of ['/api/deposits','/api/admin/deposits','/api/admin/users','/api/admin/audit']) {
    assert.ok(server.includes(route), 'missing server route ' + route);
    assert.ok(app.includes(route), 'missing frontend call ' + route);
  }
  assert.ok(app.includes('function depositNetworkLabel(network)'), 'missing GRAM display-label helper');
  assert.ok(app.includes('const ownOrders = orders;'), 'order history must use server-scoped user_id results');
  assert.ok(server.includes('CREATE UNIQUE INDEX IF NOT EXISTS idx_deposit_payment_amount_unique'), 'deposit amount index must be idempotent');
  assert.ok(server.includes('users_primary_email_not_backup_insert'), 'primary and backup emails must not overlap');
  assert.ok(server.includes('parseSafeJsonObject(Buffer.concat(chunks))') && server.includes('parseSafeFormBody(Buffer.concat(chunks))'), 'request readers must decode complete UTF-8 buffers through safe parsers');
  assert.ok(server.includes('BEGIN IMMEDIATE'), 'deposit allocation must be serialized');
  assert.match(app, /data-deposit-verify/);
});

test('request security guardrails are wired into the HTTP and API entry points', () => {
  const server = read('server.js');
  const requestSecurity = read('request-security.js');
  assert.ok(server.includes("checkRateLimit(req, 'http-global', 1_200, 60_000)"), 'missing per-IP global HTTP rate limit');
  assert.ok(server.includes("checkRateLimit(req, 'api-global', 300, 60_000)"), 'missing per-IP API-wide rate limit');
  assert.ok(server.includes('MAX_IN_FLIGHT_REQUESTS = 200'), 'missing global in-flight request cap');
  assert.ok(server.includes('MAX_IN_FLIGHT_PER_IP = 32'), 'missing per-IP concurrency cap');
  assert.ok(server.includes('createBoundedConcurrencyLimiter'), 'missing bounded per-IP concurrency limiter');
  assert.ok(server.includes('server.maxConnections = 500'), 'missing HTTP connection cap');
  assert.ok(server.includes('API_MAX_BODY_BYTES = 3 * 1024 * 1024'), 'missing API body size cap');
  assert.ok(server.includes('server.requestTimeout = 30_000'), 'missing bounded request timeout');
  assert.ok(server.includes('normalizeImageSource(raw.image)'), 'product images must use scheme validation');
  assert.ok(requestSecurity.includes('FORBIDDEN_KEYS'), 'JSON parser must reject prototype-pollution keys');
  assert.ok(requestSecurity.includes('normalizeSafeLink'), 'contact links must use an explicit URL scheme allow-list');
  assert.ok(server.includes("return cleanContactLinks(JSON.parse(raw || '[]'));"), 'legacy contact links must be revalidated when read');
  assert.ok(server.includes("if (['stars', 'premium', 'usdt'].includes(raw.special)) product.special = raw.special;"), 'product writes must use an explicit property allow-list');
});

test('native deposit wallets are validated with their recipient address for every supported network', () => {
  const server = read('server.js');
  const start = server.indexOf('function cleanDepositWallets(raw) {');
  const end = server.indexOf('\nfunction randomOrderId()', start);
  assert.ok(start >= 0 && end > start, 'cleanDepositWallets must be available for regression testing');
  const source = server.slice(start, end).trim();
  const calls = [];
  const cleanDepositWallets = new vm.Script('(' + source + ')', { filename: 'cleanDepositWallets' })
    .runInNewContext({
      DEPOSIT_NETWORKS: ['SOL', 'ETH', 'BNB', 'TRX', 'TON', 'BASE'],
      DEPOSIT_ASSETS: ['USDT', 'USDC', 'GRAM', 'TON', 'SOL', 'ETH', 'BNB', 'TRX'],
      validateWallet: (address, network) => address === 'wallet-' + network,
      isValidDepositWalletConfig: (network, asset, wallet) => {
        assert.equal(wallet.address, 'wallet-' + network,
          'recipient address must be passed to isValidDepositWalletConfig for ' + network + ':' + asset);
        calls.push(network + ':' + asset);
        return true;
      }
    });
  const pairs = [
    ['TON', 'GRAM'], ['TON', 'TON'], ['SOL', 'SOL'], ['TRX', 'TRX'],
    ['ETH', 'ETH'], ['BNB', 'BNB'], ['BASE', 'ETH']
  ];
  const cleaned = cleanDepositWallets(pairs.map(([network, asset]) => ({
    network, asset, address: 'wallet-' + network
  })));
  assert.equal(cleaned.length, pairs.length);
  assert.deepEqual(calls, pairs.map(([network, asset]) => network + ':' + asset));
});

test('account dashboard is organized into accessible independent sections', () => {
  const html = read('index.html');
  const app = read('app.js');
  const expected = ['overview','deposits','profile','security','sessions','activity','orders'];
  const panels = [...html.matchAll(/data-account-panel="([^"]+)"/g)].map(match => match[1]);
  const nav = [...html.matchAll(/class="account-nav-button[^"]*" data-account-tab="([^"]+)"/g)].map(match => match[1]);
  assert.deepEqual(panels, expected, 'account panels must remain in the agreed order');
  assert.deepEqual(nav, expected, 'every account panel must have one sidebar navigation item');
  assert.ok(html.includes('class="account-workspace"'), 'account layout must use the section workspace');
  assert.ok(html.includes('class="account-sidebar"'), 'account sidebar must be present');
  assert.ok(html.includes('data-account-tab="deposits"'), 'overview shortcuts must open their target section');
  assert.ok(html.includes('id="accountSessionsPanel"'), 'sessions must have a separate panel');
  assert.ok(html.includes('id="accountActivityPanel"'), 'security history must have a separate panel');
  assert.ok(app.includes('function setAccountTab(tab)'), 'account tab switching handler must exist');
  assert.ok(app.includes("setAccountTab(currentUser ? activeAccountTab : 'overview')"), 'account navigation must initialize on login');
});

test('disabled 2FA and unregistered passkeys never become mandatory for deposits', () => {
  const server = read('server.js');
  const app = read('app.js');
  const depositStart = server.indexOf('// BERSERK_DEPOSITS_V2:');
  const depositEnd = server.indexOf('// BERSERK_EMAIL_CHANGE_V1:', depositStart);
  assert.ok(depositStart >= 0 && depositEnd > depositStart, 'deposit handlers must remain isolated');
  const depositHandlers = server.slice(depositStart, depositEnd);
  assert.ok(!depositHandlers.includes('consumeTotpOrRecoveryCode'), 'deposit creation, submission and verification must not require TOTP');

  assert.match(server, /const rootPasskeyCount = rootSession && mutatingMethod[\s\S]*?COUNT\(\*\).*?passkeys[\s\S]*?: 0;/,
    'root WebAuthn protection must be based on actually registered passkeys');
  assert.match(server, /if \(rootPasskeyCount > 0\) \{[\s\S]*?требуется подтверждение Windows Hello или FIDO2/,
    'root actions require WebAuthn only when a passkey exists');
  assert.match(server, /if \(!passkeys\.length\) return sendJson\(res, 200, \{ required: false \}\);/,
    'root proof options must explicitly report that passkey proof is not required when none are registered');
  assert.ok(app.includes('if (challengeData.required === false) return null;'),
    'the browser must skip WebAuthn when the server reports no registered passkey');
  assert.ok(app.includes('if (proof) headers[\'X-BM-Passkey-Proof\']'),
    'the browser must attach passkey proof only when a proof was actually requested');
});

test('2FA fields and passkey recovery request a code only when 2FA is enabled', () => {
  const html = read('index.html');
  const app = read('app.js');
  const server = read('server.js');
  for (const id of ['accountEmailChangeTotp','accountPasswordTotp','accountLoginLockTotpCode','sessionRenewalTotpCode']) {
    const field = html.match(new RegExp('<input[^>]*id="' + id + '"[^>]*>'));
    assert.ok(field, 'missing optional 2FA field ' + id);
    assert.match(field[0], /data-totp-optional/);
    assert.match(field[0], /hidden/);
  }
  assert.ok(app.includes('function renderOptionalTotpInputs(enabled)'), 'optional 2FA fields must follow the actual account setting');
  assert.match(app, /if \(currentStatus\.totpEnabled\) \{[\s\S]*?Введите действующий код 2FA/,
    'passkey recovery prompts for TOTP only when it is enabled');
  assert.match(server, /if \(Number\(account\.totp_enabled\) === 1\) \{\s*recoveryResult = consumeTotpOrRecoveryCode\(user\.id, totpCode\);/,
    'passkey recovery verifies TOTP only when enabled');
  assert.ok(!server.includes('Для безопасного восстановления сначала должна быть включена двухфакторная аутентификация'),
    'passkey recovery must remain available when TOTP is disabled');
});

test('admin deposit filters bind request input through SQL parameters', () => {
  const server = read('server.js');
  const start = server.indexOf("if (pathname === '/api/admin/deposits' && method === 'GET') {");
  const end = server.indexOf("if (pathname === '/api/admin/audit' && method === 'GET') {", start);
  assert.ok(start >= 0 && end > start, 'admin deposit query block must exist');
  const block = server.slice(start, end);
  assert.ok(block.includes("clauses.push('d.created_at>=?'); params.push(from);"), 'date filter must bind its value');
  assert.ok(block.includes("clauses.push('d.created_at<?'); params.push(to);"), 'end-date filter must bind its value');
  assert.ok(block.includes("['successful','processing','rejected'].includes(x)"), 'deposit state filters must be allow-listed');
  assert.ok(block.includes('DEPOSIT_NETWORKS.includes(x)'), 'network filters must be allow-listed');
  assert.ok(block.includes('.all(...params, limit)'), 'query values must be passed as prepared-statement parameters');
});
