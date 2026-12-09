'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } = require('@simplewebauthn/server');
const nodemailer = require('nodemailer');
const { normalizeTonApiTrace, verifyNativeGramTrace, verifyJettonNotificationTrace, decodeTonStackAddress, verifySolanaTransaction, verifyEvmTransaction, verifyTronTransaction, tronBase58ToHex } = require('./ton-raw-deposit-verifier');
const { canonicalBalanceAtomic, randomIncrementAtomic, normalizeDecimalInput } = require('./deposit-accounting');
const { parseSafeJsonObject, parseSafeFormBody, createBoundedRateLimiter, normalizeImageSource } = require('./request-security');

// Tiny .env reader (no extra runtime dependencies required).
const ENV_PATH = path.join(__dirname, '.env');
if (fs.existsSync(ENV_PATH)) {
  for (const rawLine of fs.readFileSync(ENV_PATH, 'utf8').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const index = line.indexOf('=');
    if (index < 1) continue;
    const key = line.slice(0, index).trim();
    const value = line.slice(index + 1).trim().replace(/^([\"'])(.*)\1$/, '$2');
    if (!process.env[key]) process.env[key] = value;
  }
}

const PORT = Number(process.env.PORT || 3000);
const WEBAUTHN_RP_ID = String(process.env.WEBAUTHN_RP_ID || 'localhost').trim().toLowerCase();
const WEBAUTHN_ORIGIN = String(process.env.WEBAUTHN_ORIGIN || `http://localhost:${PORT}`).trim().replace(/\/$/, '');
const HOST = process.env.HOST || '127.0.0.1';
const OWNER_EMAIL = String(process.env.OWNER_EMAIL || '').trim().toLowerCase();
const OWNER_PASSWORD = String(process.env.OWNER_PASSWORD || '');
const SESSION_DAYS = 30;
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });

const DEFAULT_TON_ADDRESS = 'UQAk6xAouiQGBkqE1t5roCbOQ8rMsomlhl9ekKQiTkpjn2Oy';
const NETWORKS = ['SOL', 'ETH', 'BNB', 'TRX', 'TON', 'BASE'];
const DEFAULT_PRODUCTS = [
  { id: 1, title: 'CS2 Prime Status Account', price: 1890, category: 'accounts', description: 'Полный прайм-статус, 5+ лет, чистая история. Мгновенная доставка после оплаты.', image: '', active: true },
  { id: 2, title: 'Steam Gift — Elden Ring', price: 2499, category: 'games', description: 'Лицензионный ключ Elden Ring (Steam). Регион: Россия + СНГ.', image: '', active: true },
  { id: 3, title: 'Discord Nitro 1 месяц', price: 399, category: 'keys', description: 'Подарочный код Discord Nitro Classic на 1 месяц.', image: '', active: true },
  { id: 4, title: 'Valorant VP 5350', price: 3200, category: 'other', description: 'Пополнение Valorant Points на аккаунт. Безопасно, через официальный магазин.', image: '', active: true },
  { id: 5, title: 'Telegram Stars', price: 1.5, category: 'telegram', description: 'Подарочные Telegram Stars. Укажите количество и username получателя.', image: '', active: true, special: 'stars' },
  { id: 6, title: 'Telegram Premium', price: 1290, category: 'telegram', description: 'Подписка Telegram Premium. Выберите срок: 3, 6, 12 или 24 месяца.', image: '', active: true, special: 'premium' },
  { id: 7, title: 'USDT', price: 0, priceTon: 5, category: 'crypto', description: 'Покупка USDT от $500. Чем больше сумма — тем выгоднее курс в GRAM.', image: '', active: true, networks: [...NETWORKS], special: 'usdt' }
];

const db = new DatabaseSync(path.join(DATA_DIR, 'berserk-market.sqlite'));
let OWNER_USER_ID = 0;
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'customer',
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY,
    data TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    guest_token_hash TEXT,
    data TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_orders_user_id ON orders(user_id);
  CREATE INDEX IF NOT EXISTS idx_orders_guest_token_hash ON orders(guest_token_hash);
  CREATE TABLE IF NOT EXISTS order_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id TEXT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_type TEXT NOT NULL,
    event_type TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT,
    details TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_order_events_order_id ON order_events(order_id, id);
  CREATE TRIGGER IF NOT EXISTS order_events_no_update
    BEFORE UPDATE ON order_events BEGIN SELECT RAISE(ABORT, 'order events are immutable'); END;
  CREATE TRIGGER IF NOT EXISTS order_events_no_delete
    BEFORE DELETE ON order_events BEGIN SELECT RAISE(ABORT, 'order events are immutable'); END;
  CREATE TABLE IF NOT EXISTS admin_audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL DEFAULT '',
    before_data TEXT NOT NULL DEFAULT '{}',
    after_data TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_events(created_at DESC, id DESC);
  CREATE INDEX IF NOT EXISTS idx_admin_audit_actor ON admin_audit_events(actor_user_id, created_at DESC);
  CREATE TRIGGER IF NOT EXISTS admin_audit_no_update
    BEFORE UPDATE ON admin_audit_events BEGIN SELECT RAISE(ABORT, 'admin audit events are immutable'); END;
  CREATE TRIGGER IF NOT EXISTS admin_audit_no_delete
    BEFORE DELETE ON admin_audit_events BEGIN SELECT RAISE(ABORT, 'admin audit events are immutable'); END;
  INSERT INTO order_events(order_id,actor_user_id,actor_type,event_type,from_status,to_status,details,created_at)
    SELECT o.id,o.user_id,CASE WHEN o.user_id IS NULL THEN 'guest' ELSE 'user' END,
      'created',NULL,json_extract(o.data,'$.status'),
      json_object('type',json_extract(o.data,'$.type'),'legacyImport',1),o.created_at
    FROM orders o
    WHERE NOT EXISTS (SELECT 1 FROM order_events e WHERE e.order_id=o.id AND e.event_type='created');
  INSERT INTO order_events(order_id,actor_user_id,actor_type,event_type,from_status,to_status,details,created_at)
    SELECT o.id,NULL,'system','paid','awaiting_payment','paid',
      json_object('txHash',json_extract(o.data,'$.txHash'),'legacyImport',1),
      COALESCE(json_extract(o.data,'$.paidAt'),o.created_at)
    FROM orders o
    WHERE json_extract(o.data,'$.txHash') IS NOT NULL
      AND json_extract(o.data,'$.txHash')<>''
      AND NOT EXISTS (SELECT 1 FROM order_events e WHERE e.order_id=o.id AND e.event_type='paid');
  INSERT INTO order_events(order_id,actor_user_id,actor_type,event_type,from_status,to_status,details,created_at)
    SELECT o.id,NULL,'system','usdt_sent','paid','usdt_sent',
      json_object('legacyImport',1),COALESCE(json_extract(o.data,'$.fulfilledAt'),o.created_at)
    FROM orders o
    WHERE json_extract(o.data,'$.status')='usdt_sent'
      AND NOT EXISTS (SELECT 1 FROM order_events e WHERE e.order_id=o.id AND e.event_type='usdt_sent');
  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS deposit_requests (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    network TEXT NOT NULL,
    asset TEXT NOT NULL,
    wallet_address TEXT NOT NULL,
    amount TEXT NOT NULL,
    memo TEXT,
    status TEXT NOT NULL DEFAULT 'awaiting_payment',
    tx_hash TEXT,
    created_at INTEGER NOT NULL,
    submitted_at INTEGER,
    verified_at INTEGER,
    rejection_reason TEXT,
    payment_amount TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_deposit_requests_user ON deposit_requests(user_id, created_at DESC);
  CREATE UNIQUE INDEX IF NOT EXISTS idx_deposit_tx_unique ON deposit_requests(network, tx_hash) WHERE tx_hash IS NOT NULL;

  CREATE TABLE IF NOT EXISTS account_balances (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asset TEXT NOT NULL,
    amount_atomic TEXT NOT NULL DEFAULT '0',
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(user_id, asset)
  );
  CREATE TABLE IF NOT EXISTS balance_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asset TEXT NOT NULL,
    amount_atomic TEXT NOT NULL,
    entry_type TEXT NOT NULL,
    reference_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(entry_type, reference_id)
  );
  CREATE TRIGGER IF NOT EXISTS balance_ledger_no_update
    BEFORE UPDATE ON balance_ledger BEGIN SELECT RAISE(ABORT, 'balance ledger is immutable'); END;
  CREATE TRIGGER IF NOT EXISTS balance_ledger_no_delete
    BEFORE DELETE ON balance_ledger BEGIN SELECT RAISE(ABORT, 'balance ledger is immutable'); END;
`);

// BERSERK_DEPOSIT_PAYMENT_AMOUNT_V1: add a nullable exact-payment field for existing databases.
const depositColumnNames = new Set(db.prepare('PRAGMA table_info(deposit_requests)').all().map(column => column.name));
if (!depositColumnNames.has('token_address')) db.exec('ALTER TABLE deposit_requests ADD COLUMN token_address TEXT');
if (!depositColumnNames.has('asset_decimals')) db.exec('ALTER TABLE deposit_requests ADD COLUMN asset_decimals INTEGER');
if (!depositColumnNames.has('payment_amount')) {
  db.exec('ALTER TABLE deposit_requests ADD COLUMN payment_amount TEXT');
}
db.exec("DROP INDEX IF EXISTS idx_deposit_payment_amount_unique");
const activePaymentAmountDuplicate = db.prepare("SELECT network,asset,wallet_address,payment_amount,COUNT(*) AS total FROM deposit_requests WHERE payment_amount IS NOT NULL AND network NOT IN ('TON','SOL') AND status IN ('awaiting_payment','pending_verification') GROUP BY network,asset,wallet_address,payment_amount HAVING COUNT(*)>1 LIMIT 1").get();
db.exec('CREATE INDEX IF NOT EXISTS idx_deposit_payment_amount_lookup ON deposit_requests(network,asset,wallet_address,payment_amount)');
if (!activePaymentAmountDuplicate) {
  db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_deposit_payment_amount_unique ON deposit_requests(network, asset, wallet_address, payment_amount) WHERE payment_amount IS NOT NULL AND network NOT IN ('TON','SOL') AND status IN ('awaiting_payment','pending_verification')");
} else {
  console.warn('Legacy duplicate pending deposit amounts detected; serialized uniqueness checks remain enabled until those requests are resolved.');
}

// Normalize all account balances to 18 decimal places across every chain and token.
const balanceLedgerColumns = new Set(db.prepare('PRAGMA table_info(balance_ledger)').all().map(column => column.name));
if (!balanceLedgerColumns.has('amount_decimals')) db.exec('ALTER TABLE balance_ledger ADD COLUMN amount_decimals INTEGER');
const balanceScaleVersion = db.prepare('SELECT value FROM settings WHERE key=?').get('balanceScaleVersion')?.value;
if (balanceScaleVersion !== '18') {
  const ledgerRows = db.prepare(`SELECT l.id,l.user_id,l.asset,l.amount_atomic,l.entry_type,l.reference_id,l.amount_decimals,
      d.user_id AS deposit_user_id,d.asset AS deposit_asset,d.network,d.asset_decimals
    FROM balance_ledger l LEFT JOIN deposit_requests d ON l.entry_type='deposit' AND l.reference_id=d.id ORDER BY l.id`).all();
  const unsupportedTypes = db.prepare('SELECT DISTINCT entry_type FROM balance_ledger WHERE entry_type<>?').all('deposit');
  const oldBalances = db.prepare('SELECT user_id,asset,amount_atomic FROM account_balances').all();
  if (unsupportedTypes.length) throw new Error('Balance scale migration stopped: unsupported ledger entry types exist');
  if (!ledgerRows.length && oldBalances.some(row => BigInt(row.amount_atomic || '0') !== 0n)) throw new Error('Balance scale migration stopped: non-zero balances exist without ledger history; manual reconciliation is required');
  const ledgerKeys = new Set(ledgerRows.map(row => JSON.stringify([Number(row.user_id), row.asset])));
  for (const row of oldBalances) if (BigInt(row.amount_atomic || '0') !== 0n && !ledgerKeys.has(JSON.stringify([Number(row.user_id), row.asset]))) throw new Error('Balance scale migration stopped: an existing non-zero balance has no ledger entry');
  const totals = new Map();
  for (const row of ledgerRows) {
    if (!row.network || !row.reference_id || Number(row.deposit_user_id) !== Number(row.user_id) || row.deposit_asset !== row.asset) throw new Error('Balance scale migration stopped: a deposit ledger entry does not match its original deposit');
    const decimals = row.amount_decimals == null ? (row.asset_decimals == null ? depositAssetDecimals(row.network, row.asset) : Number(row.asset_decimals)) : Number(row.amount_decimals);
    if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) throw new Error('Balance scale migration stopped: invalid historical asset precision');
    const key = JSON.stringify([Number(row.user_id), row.asset]);
    totals.set(key, (totals.get(key) || 0n) + canonicalBalanceAtomic(row.amount_atomic, decimals));
  }
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare('DELETE FROM account_balances').run();
    const insertBalance = db.prepare('INSERT INTO account_balances(user_id,asset,amount_atomic,updated_at) VALUES(?,?,?,?)');
    const updatedAt = Date.now();
    for (const [key, amount] of totals) { const [userId, asset] = JSON.parse(key); insertBalance.run(userId, asset, amount.toString(), updatedAt); }
    db.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run('balanceScaleVersion', '18');
    db.exec('COMMIT');
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; }
}

// BERSERK_SESSION_MANAGEMENT_V1: extend sessions without deleting existing rows.
const sessionColumnNames = new Set(db.prepare('PRAGMA table_info(sessions)').all().map(column => column.name));
const sessionColumnDefinitions = [
  ['id', 'TEXT'],
  ['device_name', "TEXT NOT NULL DEFAULT 'Unknown device'"],
  ['user_agent', "TEXT NOT NULL DEFAULT ''"],
  ['ip_address', "TEXT NOT NULL DEFAULT ''"],
  ['last_seen_at', 'INTEGER'],
  ['revoked_at', 'INTEGER'],
  ['device_public_key', 'TEXT'],
  ['device_key_created_at', 'INTEGER']
];
for (const [columnName, definition] of sessionColumnDefinitions) {
  if (!sessionColumnNames.has(columnName)) {
    db.exec('ALTER TABLE sessions ADD COLUMN ' + columnName + ' ' + definition);
  }
}
const sessionsNeedingId = db.prepare("SELECT token_hash, created_at FROM sessions WHERE id IS NULL OR id = ''").all();
const assignLegacySessionId = db.prepare('UPDATE sessions SET id=?, last_seen_at=COALESCE(last_seen_at, created_at) WHERE token_hash=?');
for (const row of sessionsNeedingId) assignLegacySessionId.run(crypto.randomUUID(), row.token_hash);
db.prepare('UPDATE sessions SET last_seen_at=created_at WHERE last_seen_at IS NULL').run();
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_id ON sessions(id)');
db.exec('CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)');

// BERSERK_DEVICE_KEY_BINDING_V1: nonce store prevents replay of signed requests.
db.exec('CREATE TABLE IF NOT EXISTS device_proof_nonces (session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE, nonce TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(session_id, nonce)); CREATE INDEX IF NOT EXISTS idx_device_proof_nonces_expiry ON device_proof_nonces(expires_at);');
// BERSERK_BROWSER_CLIENTS_V1: one session may be observed from several browsers.
db.exec(`
  CREATE TABLE IF NOT EXISTS session_clients (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_hash TEXT NOT NULL,
    device_name TEXT NOT NULL DEFAULT 'Unknown device',
    user_agent TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    UNIQUE(session_id, client_hash)
  );
  CREATE INDEX IF NOT EXISTS idx_session_clients_user_session
    ON session_clients(user_id, session_id);
`);
// BERSERK_ACCOUNT_IDENTITY_V1: additive account profile fields; users.id remains immutable.
const userColumnNames = new Set(db.prepare('PRAGMA table_info(users)').all().map(column => column.name));
const userColumnDefinitions = [
  ['backup_email', 'TEXT'],
  ['backup_email_verified_at', 'INTEGER'],
  ['display_name', 'TEXT'],
  ['bio', 'TEXT'],
  ['email_verified_at', 'INTEGER'],
  ['password_changed_at', 'INTEGER'],
  ['email_changed_at', 'INTEGER'],
  ['backup_email_changed_at', 'INTEGER'],
  ['login_locked', 'INTEGER NOT NULL DEFAULT 0'],
  ['totp_secret_enc', 'TEXT'],
  ['totp_pending_secret_enc', 'TEXT'],
  ['totp_pending_expires_at', 'INTEGER'],
  ['totp_enabled', 'INTEGER NOT NULL DEFAULT 0'],
  ['totp_last_counter', 'INTEGER NOT NULL DEFAULT -1'],
  ['root_session_id', 'TEXT'],
  ['deposit_instructions_dismissed_at', 'INTEGER']
];
for (const [columnName, definition] of userColumnDefinitions) {
  if (!userColumnNames.has(columnName)) {
    db.exec('ALTER TABLE users ADD COLUMN ' + columnName + ' ' + definition);
  }
}

// BERSERK_DEVICE_KEY_BINDING_V1: invalidate old cookie-only sessions exactly once.
// A fresh root session is assigned after the account's next successful login.
db.exec('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
const deviceBindingMigration = db.prepare('SELECT value FROM settings WHERE key=?').get('browserDeviceBindingVersion');
if (deviceBindingMigration?.value !== '1') {
  const migrationNow = Date.now();
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare('UPDATE sessions SET revoked_at=? WHERE revoked_at IS NULL').run(migrationNow);
    db.prepare('UPDATE users SET root_session_id=NULL').run();
    db.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run('browserDeviceBindingVersion', '1');
    db.exec('COMMIT');
  } catch (error) {
    try { db.exec('ROLLBACK'); } catch {}
    throw error;
  }
}
db.exec(`
  CREATE TABLE IF NOT EXISTS totp_recovery_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(user_id, code_hash)
  );
  CREATE INDEX IF NOT EXISTS idx_totp_recovery_user ON totp_recovery_codes(user_id);
  CREATE TABLE IF NOT EXISTS auth_challenges (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_auth_challenges_expiry ON auth_challenges(expires_at);
  CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}',
    ip_hash TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_security_events_user_created ON security_events(user_id, created_at DESC);
  CREATE TABLE IF NOT EXISTS security_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    notification_type TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}',
    read_at INTEGER,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_security_notifications_user_created ON security_notifications(user_id, created_at DESC);
  CREATE TABLE IF NOT EXISTS pending_email_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK(purpose IN ('primary','backup')),
    target_email TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(user_id,purpose)
  );
  CREATE INDEX IF NOT EXISTS idx_pending_email_expiry ON pending_email_changes(expires_at);
  CREATE TABLE IF NOT EXISTS password_reset_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_password_reset_expiry ON password_reset_tokens(expires_at);

  CREATE TABLE IF NOT EXISTS passkeys (
    credential_id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    public_key BLOB NOT NULL,
    counter INTEGER NOT NULL DEFAULT 0,
    transports TEXT NOT NULL DEFAULT '[]',
    device_type TEXT NOT NULL DEFAULT 'singleDevice',
    backed_up INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id);
  CREATE TABLE IF NOT EXISTS webauthn_challenges (
    request_id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    challenge TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expiry ON webauthn_challenges(expires_at);
`);
db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_backup_email_unique ON users(LOWER(backup_email)) WHERE backup_email IS NOT NULL AND backup_email <> ''");
const duplicatePrimaryEmail = db.prepare("SELECT LOWER(email) AS normalized,COUNT(*) AS total FROM users GROUP BY LOWER(email) HAVING COUNT(*)>1 LIMIT 1").get();
if (duplicatePrimaryEmail) throw new Error('В базе найдены основные email, отличающиеся только регистром. Исправьте дубликаты перед запуском.');
db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique_lower ON users(LOWER(email))");
db.exec(`
  CREATE TRIGGER IF NOT EXISTS users_primary_email_not_backup_insert BEFORE INSERT ON users
  WHEN EXISTS(SELECT 1 FROM users WHERE LOWER(backup_email)=LOWER(NEW.email))
    OR (NEW.backup_email IS NOT NULL AND LOWER(NEW.backup_email)=LOWER(NEW.email))
  BEGIN SELECT RAISE(ABORT,'email already used as a backup address'); END;
  CREATE TRIGGER IF NOT EXISTS users_primary_email_not_backup_update BEFORE UPDATE OF email ON users
  WHEN EXISTS(SELECT 1 FROM users WHERE id<>NEW.id AND LOWER(backup_email)=LOWER(NEW.email))
    OR (NEW.backup_email IS NOT NULL AND LOWER(NEW.backup_email)=LOWER(NEW.email))
  BEGIN SELECT RAISE(ABORT,'email already used as a backup address'); END;
  CREATE TRIGGER IF NOT EXISTS users_backup_email_not_primary_insert BEFORE INSERT ON users
  WHEN NEW.backup_email IS NOT NULL AND NEW.backup_email<>'' AND EXISTS(SELECT 1 FROM users WHERE LOWER(email)=LOWER(NEW.backup_email))
  BEGIN SELECT RAISE(ABORT,'backup email already used as a primary address'); END;
  CREATE TRIGGER IF NOT EXISTS users_backup_email_not_primary_update BEFORE UPDATE OF backup_email ON users
  WHEN NEW.backup_email IS NOT NULL AND NEW.backup_email<>'' AND (
    LOWER(NEW.email)=LOWER(NEW.backup_email)
    OR EXISTS(SELECT 1 FROM users WHERE id<>NEW.id AND LOWER(email)=LOWER(NEW.backup_email))
  )
  BEGIN SELECT RAISE(ABORT,'backup email already used as a primary address'); END;
`);
const legacyEmailConflict = db.prepare("SELECT p.id AS primary_user_id,b.id AS backup_user_id FROM users p JOIN users b ON LOWER(p.email)=LOWER(b.backup_email) WHERE p.id<>b.id OR LOWER(p.email)=LOWER(p.backup_email) LIMIT 1").get();
if (legacyEmailConflict) console.warn('Legacy primary/backup email overlap detected; new conflicting changes are blocked until the existing backup address is corrected.');

// Upgrade databases created by earlier authenticated-only versions.
// A guest order has no user_id; its private browser token is stored as a hash only.
const orderColumns = db.prepare('PRAGMA table_info(orders)').all();
const userIdColumn = orderColumns.find(column => column.name === 'user_id');
if ((userIdColumn && Number(userIdColumn.notnull) === 1) || !orderColumns.some(column => column.name === 'guest_token_hash')) {
  db.exec('PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE;');
  try {
    db.exec(`
      CREATE TABLE orders_migrated (
        id TEXT PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        guest_token_hash TEXT,
        data TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      INSERT INTO orders_migrated(id,user_id,guest_token_hash,data,created_at)
        SELECT id,user_id,NULL,data,created_at FROM orders;
      DROP TABLE orders;
      ALTER TABLE orders_migrated RENAME TO orders;
      CREATE INDEX IF NOT EXISTS idx_orders_user_id ON orders(user_id);
      CREATE INDEX IF NOT EXISTS idx_orders_guest_token_hash ON orders(guest_token_hash);
    `);
    db.exec('COMMIT;');
  } catch (error) {
    db.exec('ROLLBACK;');
    throw error;
  } finally {
    db.exec('PRAGMA foreign_keys = ON;');
  }
}

// BERSERK_PAYMENT_TX_CLAIMS_V1: a chain transaction can settle at most one order.
// Legacy hashes are imported without failing startup if old data contains duplicates.
db.exec(`
  CREATE TABLE IF NOT EXISTS payment_transaction_claims (
    tx_hash TEXT PRIMARY KEY,
    order_id TEXT NOT NULL UNIQUE REFERENCES orders(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL
  );
  INSERT OR IGNORE INTO payment_transaction_claims(tx_hash, order_id, created_at)
    SELECT json_extract(data, '$.txHash'), id, COALESCE(json_extract(data, '$.paidAt'), created_at)
    FROM orders
    WHERE json_extract(data, '$.txHash') IS NOT NULL
      AND json_extract(data, '$.txHash') <> '';
`);

if (db.prepare('SELECT COUNT(*) AS n FROM products').get().n === 0) {
  const insert = db.prepare('INSERT INTO products(id, data, updated_at) VALUES (?, ?, ?)');
  const now = Date.now();
  for (const product of DEFAULT_PRODUCTS) insert.run(product.id, JSON.stringify(product), now);
}
if (!db.prepare('SELECT value FROM settings WHERE key = ?').get('tonAddress')) {
  db.prepare('INSERT INTO settings(key, value) VALUES (?, ?)').run('tonAddress', DEFAULT_TON_ADDRESS);
}

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.webp': 'image/webp', '.gif': 'image/gif', '.webm': 'video/webm', '.svg': 'image/svg+xml', '.ico': 'image/x-icon'
};
const API_MAX_BODY_BYTES = 3 * 1024 * 1024;
const rateLimiter = createBoundedRateLimiter({ maxEntries: 5_000, cleanupEvery: 128 });

function sendJson(res, status, payload, headers = {}) {
  const body = JSON.stringify(payload);
  const responseHeaders = { ...headers };
  const suppliedCookies = responseHeaders['Set-Cookie'];
  delete responseHeaders['Set-Cookie'];
  const pendingCookies = Array.isArray(res.__bmSetCookies) ? res.__bmSetCookies : [];
  const cookieHeaders = [
    ...pendingCookies,
    ...(Array.isArray(suppliedCookies) ? suppliedCookies : (suppliedCookies ? [suppliedCookies] : []))
  ];
  if (cookieHeaders.length) responseHeaders['Set-Cookie'] = cookieHeaders;
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...responseHeaders });
  res.end(body);
}
function validateIncomingBodyHeaders(req, maxBytes) {
  const rawLength = req.headers['content-length'];
  if (rawLength !== undefined) {
    const lengthText = String(rawLength);
    if (!/^\\d+$/.test(lengthText)) throw Object.assign(new Error('Некорректный Content-Length'), { status: 400 });
    const length = Number(lengthText);
    if (!Number.isSafeInteger(length) || length < 0) throw Object.assign(new Error('Некорректный Content-Length'), { status: 400 });
    if (length > maxBytes) throw Object.assign(new Error('Слишком большой запрос'), { status: 413 });
  }
  const encoding = String(req.headers['content-encoding'] || 'identity').trim().toLowerCase();
  if (encoding && encoding !== 'identity') throw Object.assign(new Error('Сжатое тело запроса не поддерживается.'), { status: 415 });
}
function readBody(req, maxBytes = API_MAX_BODY_BYTES) {
  try { validateIncomingBodyHeaders(req, maxBytes); }
  catch (error) { return Promise.reject(error); }
  if (Buffer.isBuffer(req.__bmRawBody)) {
    const rawBody = req.__bmRawBody;
    if (rawBody.length > maxBytes) return Promise.reject(Object.assign(new Error('Слишком большой запрос'), { status: 413 }));
    if (!rawBody.length) return Promise.resolve({});
    try { return Promise.resolve(parseSafeJsonObject(rawBody)); }
    catch (error) { return Promise.reject(error); }
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0, tooLarge = false;
    req.on('data', chunk => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > maxBytes) { tooLarge = true; chunks.length = 0; return; }
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    req.on('end', () => {
      if (tooLarge) return reject(Object.assign(new Error('Слишком большой запрос'), { status: 413 }));
      if (!size) return resolve({});
      try { resolve(parseSafeJsonObject(Buffer.concat(chunks))); }
      catch (error) { reject(error); }
    });
    req.on('aborted', () => reject(Object.assign(new Error('Запрос был прерван'), { status: 400 })));
    req.on('error', reject);
  });
}
function readFormBody(req, maxBytes = 8_000) {
  try { validateIncomingBodyHeaders(req, maxBytes); }
  catch (error) { return Promise.reject(error); }
  if (Buffer.isBuffer(req.__bmRawBody)) {
    const rawBody = req.__bmRawBody;
    if (rawBody.length > maxBytes) return Promise.reject(Object.assign(new Error('Слишком большой запрос'), { status: 413 }));
    try { return Promise.resolve(parseSafeFormBody(rawBody)); }
    catch (error) { return Promise.reject(error); }
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0, tooLarge = false;
    req.on('data', chunk => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > maxBytes) { tooLarge = true; chunks.length = 0; return; }
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    req.on('end', () => {
      if (tooLarge) return reject(Object.assign(new Error('Слишком большой запрос'), { status: 413 }));
      try { resolve(parseSafeFormBody(Buffer.concat(chunks))); }
      catch (error) { reject(error); }
    });
    req.on('aborted', () => reject(Object.assign(new Error('Запрос был прерван'), { status: 400 })));
    req.on('error', reject);
  });
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const digest = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${digest}`;
}
function verifyPassword(password, stored) {
  const [salt, digest] = String(stored || '').split(':');
  if (!salt || !digest) return false;
  const candidate = crypto.scryptSync(password, salt, 64).toString('hex');
  return safeEqual(candidate, digest);
}
// BERSERK_TOTP_V1: RFC 6238 TOTP with encrypted-at-rest secrets and one-time recovery codes.
function totpEncryptionKey() {
  const key = Buffer.from(String(process.env.TOTP_ENCRYPTION_KEY || ''), 'base64');
  if (key.length !== 32) throw new Error('TOTP_ENCRYPTION_KEY is missing or invalid in .env');
  return key;
}
function encryptTotpSecret(secret) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', totpEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(String(secret), 'utf8'), cipher.final()]);
  return ['v1', iv.toString('base64url'), cipher.getAuthTag().toString('base64url'), encrypted.toString('base64url')].join(':');
}
function decryptTotpSecret(payload) {
  const parts = String(payload || '').split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') throw new Error('Invalid encrypted TOTP secret');
  const decipher = crypto.createDecipheriv('aes-256-gcm', totpEncryptionKey(), Buffer.from(parts[1], 'base64url'));
  decipher.setAuthTag(Buffer.from(parts[2], 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(parts[3], 'base64url')), decipher.final()]).toString('utf8');
}
function base32Encode(buffer) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += alphabet[(value << (5 - bits)) & 31];
  return output;
}
function base32Decode(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(input || '').toUpperCase().replace(/[=\s-]/g, '');
  let bits = 0;
  let value = 0;
  const output = [];
  for (const character of clean) {
    const index = alphabet.indexOf(character);
    if (index < 0) throw new Error('Invalid Base32 TOTP secret');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(output);
}
function matchingTotpCounter(secret, code, now = Date.now(), lastCounter = -1) {
  const supplied = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(supplied)) return null;
  const current = Math.floor(Number(now) / 30000);
  for (const counter of [current - 1, current, current + 1]) {
    if (counter < 0 || counter <= Number(lastCounter)) continue;
    const message = Buffer.alloc(8);
    message.writeBigUInt64BE(BigInt(counter));
    const digest = crypto.createHmac('sha1', secret).update(message).digest();
    const offset = digest[digest.length - 1] & 15;
    const binary = ((digest[offset] & 127) << 24) | ((digest[offset + 1] & 255) << 16) | ((digest[offset + 2] & 255) << 8) | (digest[offset + 3] & 255);
    const expected = String(binary % 1000000).padStart(6, '0');
    if (safeEqual(supplied, expected)) return counter;
  }
  return null;
}
function consumeTotpCode(userId, code) {
  const row = db.prepare('SELECT totp_secret_enc, totp_last_counter FROM users WHERE id=? AND totp_enabled=1').get(userId);
  if (!row || !row.totp_secret_enc) return false;
  let counter;
  try { counter = matchingTotpCounter(base32Decode(decryptTotpSecret(row.totp_secret_enc)), code, Date.now(), row.totp_last_counter); }
  catch { return false; }
  if (counter == null) return false;
  const result = db.prepare('UPDATE users SET totp_last_counter=? WHERE id=? AND totp_enabled=1 AND totp_last_counter<?')
    .run(counter, userId, counter);
  return result.changes === 1;
}
function normalizeRecoveryCode(code) {
  return String(code || '').toUpperCase().replace(/[\s-]/g, '');
}
function consumeRecoveryCode(userId, code) {
  const normalized = normalizeRecoveryCode(code);
  if (!/^[A-F0-9]{20}$/.test(normalized)) return false;
  const result = db.prepare('DELETE FROM totp_recovery_codes WHERE user_id=? AND code_hash=?')
    .run(userId, hashToken(normalized));
  return result.changes === 1;
}
function consumeTotpOrRecoveryCode(userId, code) {
  if (consumeTotpCode(userId, code)) return 'totp';
  if (consumeRecoveryCode(userId, code)) return 'recovery';
  return '';
}

// Create or repair the configured owner account exactly once per database.
// The password is immediately converted to a scrypt hash; it is never stored in SQLite as plaintext.
function bootstrapOwnerAccount() {
  const storedOwner = db.prepare('SELECT value FROM settings WHERE key=?').get('ownerUserId');
  let ownerId = Number(storedOwner?.value || 0);
  let owner = ownerId ? db.prepare('SELECT id,email FROM users WHERE id=?').get(ownerId) : null;

  // A configured owner ID must never silently point to a missing account or be replaced.
  if (ownerId && !owner) throw new Error('Сохранённый ID владельца не найден в таблице users. Требуется ручная проверка базы данных.');

  // First bootstrap only: find the configured owner by email or create that account.
  // After ownerUserId is saved, email and password may change without changing account identity.
  if (!owner) {
    if (!OWNER_EMAIL) return;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(OWNER_EMAIL)) {
      throw new Error('OWNER_EMAIL в .env имеет некорректный формат');
    }
    owner = db.prepare('SELECT id,email FROM users WHERE email=?').get(OWNER_EMAIL);
    if (owner) {
      ownerId = Number(owner.id);
    } else {
      if (OWNER_PASSWORD.length < 10 || OWNER_PASSWORD.length > 200) {
        throw new Error('Для первоначального создания владельца OWNER_PASSWORD должен содержать от 10 до 200 символов');
      }
      const result = db.prepare('INSERT INTO users(email,password_hash,role,created_at) VALUES(?,?,?,?)')
        .run(OWNER_EMAIL, hashPassword(OWNER_PASSWORD), 'admin', Date.now());
      ownerId = Number(result.lastInsertRowid);
    }
  }

  if (!Number.isSafeInteger(ownerId) || ownerId < 1) throw new Error('Не удалось определить постоянный ID владельца');
  OWNER_USER_ID = ownerId;
  db.prepare("UPDATE users SET role='admin' WHERE id=?").run(OWNER_USER_ID);
  db.prepare("UPDATE users SET role='customer' WHERE role='admin' AND id<>?").run(OWNER_USER_ID);
  db.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value')
    .run('ownerUserId', String(OWNER_USER_ID));
  db.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value')
    .run('ownerBootstrapCompleted', '1');
  console.log(`Аккаунт владельца проверен: ID ${OWNER_USER_ID}`);
}
bootstrapOwnerAccount();
function cookieValue(req, name) {
  const cookies = String(req.headers.cookie || '').split(';');
  for (const item of cookies) {
    const index = item.indexOf('=');
    if (index < 0) continue;
    if (item.slice(0, index).trim() === name) {
      try { return decodeURIComponent(item.slice(index + 1).trim()); }
      catch { return ''; }
    }
  }
  return '';
}
function sessionCookie(token, maxAge) {
  const secure = process.env.NODE_ENV === 'production' || process.env.COOKIE_SECURE === 'true';
  return `bm_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
}

// BERSERK_BROWSER_CLIENTS_V1: a browser marker is for connection recognition only,
// never an authentication credential or a replacement for bm_session.
function browserClientCookie(token, maxAge = 365 * 86400) {
  const secure = process.env.NODE_ENV === 'production' || process.env.COOKIE_SECURE === 'true';
  return `bm_client=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
}
function guestCookie(token, maxAge = 365 * 86400) {
  const secure = process.env.NODE_ENV === 'production' || process.env.COOKIE_SECURE === 'true';
  return `bm_guest=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
}
function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

// BERSERK_REQUEST_INTEGRITY_HTTPS_XSS_V1: request transport and raw-body helpers.
function bmNormalizeProxyIp(value) {
  const ip = String(value || '').trim().toLowerCase();
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}
function bmIsTrustedProxy(req) {
  const remoteIp = bmNormalizeProxyIp(req.socket?.remoteAddress || '');
  const trusted = String(process.env.TRUSTED_PROXY_IPS || '').split(',').map(bmNormalizeProxyIp).filter(Boolean);
  return Boolean(remoteIp && trusted.includes(remoteIp));
}
function bmIsLocalLoopbackRequest(req) {
  const remoteIp = bmNormalizeProxyIp(req.socket?.remoteAddress || '');
  let hostName = '';
  try { hostName = new URL('http://' + String(req.headers.host || 'localhost')).hostname.replace(/^\[|\]$/g, '').toLowerCase(); } catch {}
  return ['127.0.0.1', '::1'].includes(remoteIp) && ['localhost', '127.0.0.1', '::1'].includes(hostName);
}
function bmRequestProtocol(req) {
  if (req.socket?.encrypted) return 'https';
  if (bmIsTrustedProxy(req)) {
    const forwarded = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    if (forwarded === 'https') return 'https';
  }
  return 'http';
}
function bmCaptureRawRequestBody(req, maxBytes = API_MAX_BODY_BYTES) {
  try { validateIncomingBodyHeaders(req, maxBytes); }
  catch (error) { return Promise.reject(error); }
  if (Buffer.isBuffer(req.__bmRawBody)) return req.__bmRawBody.length <= maxBytes ? Promise.resolve(req.__bmRawBody) : Promise.reject(Object.assign(new Error('Слишком большой запрос'), { status: 413 }));
  const contentEncoding = String(req.headers['content-encoding'] || 'identity').trim().toLowerCase();
  if (contentEncoding && contentEncoding !== 'identity') return Promise.reject(Object.assign(new Error('Сжатое тело запроса не поддерживается.'), { status: 415 }));
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', chunk => {
      if (tooLarge) return;
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        reject(Object.assign(new Error('Слишком большой запрос'), { status: 413 }));
        return;
      }
      chunks.push(bytes);
    });
    req.on('end', () => {
      if (tooLarge) return;
      req.__bmRawBody = Buffer.concat(chunks);
      resolve(req.__bmRawBody);
    });
    req.on('aborted', () => reject(Object.assign(new Error('Запрос был прерван'), { status: 400 })));
    req.on('error', reject);
  });
}
// BERSERK_DEVICE_KEY_BINDING_V1: validate browser-generated ECDSA P-256 public keys.
function validateBrowserDevicePublicKey(value) {
  const encoded = String(value || '');
  if (!/^[A-Za-z0-9_-]{80,512}$/.test(encoded)) throw Object.assign(new Error('Некорректный ключ привязки браузера.'), { status: 400 });
  let keyObject;
  try { keyObject = crypto.createPublicKey({ key: Buffer.from(encoded, 'base64url'), format: 'der', type: 'spki' }); }
  catch { throw Object.assign(new Error('Не удалось проверить ключ браузера.'), { status: 400 }); }
  const curve = keyObject.asymmetricKeyDetails?.namedCurve;
  if (keyObject.asymmetricKeyType !== 'ec' || !['prime256v1', 'secp256r1'].includes(curve)) throw Object.assign(new Error('Нужен ключ ECDSA P-256.'), { status: 400 });
  return encoded;
}
function recordAdminAudit(actorUserId, action, targetType, targetId = '', beforeData = {}, afterData = {}) {
  db.prepare('INSERT INTO admin_audit_events(actor_user_id,action,target_type,target_id,before_data,after_data,created_at) VALUES(?,?,?,?,?,?,?)')
    .run(Number(actorUserId), String(action).slice(0, 64), String(targetType).slice(0, 64), String(targetId).slice(0, 128),
      JSON.stringify(beforeData).slice(0, 8000), JSON.stringify(afterData).slice(0, 8000), Date.now());
}
function logSecurityEvent(req, userId, eventType, details = {}) {
  try {
    const ip = String(req.socket?.remoteAddress || '').slice(0, 128);
    const ipHash = ip ? hashToken(ip) : '';
    const userAgent = String(req.headers['user-agent'] || '').slice(0, 256);
    const safeDetails = JSON.stringify(details).slice(0, 2000);
    db.prepare('INSERT INTO security_events(user_id,event_type,details,ip_hash,user_agent,created_at) VALUES(?,?,?,?,?,?)')
      .run(Number.isSafeInteger(Number(userId)) && Number(userId) > 0 ? Number(userId) : null, String(eventType).slice(0, 64), safeDetails, ipHash, userAgent, Date.now());
  } catch (error) { console.error('security event logging failed:', error.message); }
}

// BERSERK_TRANSACTIONAL_EMAIL_V1: SMTP secrets stay in the local environment, never in source control.
function getMailTransport() {
  const host = String(process.env.SMTP_HOST || '').trim();
  const port = Number(process.env.SMTP_PORT || 587);
  const user = String(process.env.SMTP_USER || '').trim();
  const pass = String(process.env.SMTP_PASS || '');
  const from = String(process.env.MAIL_FROM || user).trim();
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535 || !user || !pass || !from) return null;
  const secure = String(process.env.SMTP_SECURE || '').toLowerCase() === 'true' || port === 465;
  return { transporter: nodemailer.createTransport({
    host, port, secure, auth: { user, pass },
    requireTLS: !secure,
    connectionTimeout: 10_000, greetingTimeout: 10_000, socketTimeout: 15_000,
    tls: { minVersion: 'TLSv1.2' }
  }), from };
}
async function sendTransactionalEmail({ to, subject, text }) {
  const config = getMailTransport();
  if (!config) throw Object.assign(new Error('Почтовый сервис ещё не настроен.'), { code: 'MAIL_NOT_CONFIGURED' });
  await config.transporter.sendMail({ from: config.from, to, subject, text, headers: { 'X-Auto-Response-Suppress': 'All' } });
}
function emailVerificationPage(res, status, title, message) {
  const safeTitle = String(title).replace(/[&<>"]/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[ch]));
  const safeMessage = String(message).replace(/[&<>"]/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[ch]));
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store, max-age=0',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end('<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + safeTitle + '</title><body style="font:16px system-ui;max-width:560px;margin:12vh auto;padding:24px;background:#111827;color:#f9fafb"><h1>' + safeTitle + '</h1><p>' + safeMessage + '</p><p><a style="color:#93c5fd" href="/">Вернуться в Berserk Market</a></p></body></html>');
}
function mailConfigAvailable() {
  const port = Number(process.env.SMTP_PORT || 587);
  return Boolean(String(process.env.SMTP_HOST || '').trim() && Number.isInteger(port) && port > 0 && port <= 65535 && String(process.env.SMTP_USER || '').trim() && process.env.SMTP_PASS && String(process.env.MAIL_FROM || process.env.SMTP_USER || '').trim());
}
function validAppBaseUrl() {
  try {
    const base = new URL(String(process.env.APP_BASE_URL || '').trim());
    if (base.protocol !== 'https:' && !(base.protocol === 'http:' && ['localhost','127.0.0.1'].includes(base.hostname))) return null;
    return base;
  } catch { return null; }
}

function createSecurityNotification(userId, type, title, message, details = {}) {
  try {
    db.prepare('INSERT INTO security_notifications(user_id,notification_type,title,message,details,created_at) VALUES(?,?,?,?,?,?)')
      .run(userId, String(type).slice(0, 64), String(title).slice(0, 160), String(message).slice(0, 500), JSON.stringify(details).slice(0, 2000), Date.now());
  } catch (error) { console.error('security notification failed:', error.message); }
}
function inspectSuccessfulLogin(req, userId) {
  const ip = String(req.socket?.remoteAddress || '').slice(0, 128);
  const ipHash = ip ? hashToken(ip) : '';
  const userAgent = String(req.headers['user-agent'] || '').slice(0, 256);
  const previous = db.prepare("SELECT ip_hash,user_agent FROM security_events WHERE user_id=? AND event_type IN ('login_succeeded','login_succeeded_2fa') ORDER BY created_at DESC LIMIT 1").get(userId);
  if (!previous) return;
  const clientToken = cookieValue(req, 'bm_client');
  const validClientToken = /^[A-Za-z0-9_-]{43}$/.test(clientToken);
  const knownClient = validClientToken ? db.prepare('SELECT id FROM session_clients WHERE user_id=? AND client_hash=? LIMIT 1').get(userId, hashToken(clientToken)) : null;
  const newDevice = !knownClient;
  const newNetwork = Boolean(previous.ip_hash && ipHash && previous.ip_hash !== ipHash);
  if (!newDevice && !newNetwork) return;
  const reasons = [];
  if (newDevice) reasons.push('браузер не встречался в сессиях этого аккаунта');
  if (newNetwork) reasons.push('изменился сетевой IP-отпечаток');
  const details = { newDevice, newNetwork, ipFingerprint: ipHash ? ipHash.slice(0, 12) : '', deviceName: String(userAgent || 'Неизвестный браузер').slice(0, 160) };
  logSecurityEvent(req, userId, 'suspicious_login', details);
  createSecurityNotification(userId, 'suspicious_login', 'Новый вход в аккаунт',
    'Вход выполнен с нового браузера или из новой сети. Если это были не вы, завершите неизвестные сессии и смените пароль.', details);
}
function guestTokenHash(req) {
  const token = cookieValue(req, 'bm_guest');
  return token ? hashToken(token) : '';
}
function createGuestToken() {
  return crypto.randomBytes(32).toString('base64url');
}
function linkGuestOrdersToUser(req, userId) {
  const hash = guestTokenHash(req);
  if (!hash) return;
  db.prepare('UPDATE orders SET user_id=?, guest_token_hash=NULL WHERE guest_token_hash=?').run(userId, hash);
}
function publicUser(user) {
  return user ? {
    id: user.id,
    accountId: `BM-${String(user.id).padStart(8, '0')}`,
    email: user.email,
    role: user.role,
    isAdmin: user.role === 'admin',
    isRootSession: Boolean(user.root_session_id && user.session_id && user.root_session_id === user.session_id),
    sessionId: user.session_id || null
  } : null;
}
function sessionDetails(req) {
  const userAgent = String(req.headers['user-agent'] || 'Unknown browser').slice(0, 512);
  const ipAddress = String(req.socket?.remoteAddress || 'unknown').slice(0, 64);
  return {
    id: crypto.randomUUID(),
    deviceName: userAgent.slice(0, 160) || 'Unknown device',
    userAgent,
    ipAddress
  };
}
function assignRootSessionIfMissing(userId) {
  const account = db.prepare('SELECT root_session_id FROM users WHERE id=?').get(userId);
  if (account?.root_session_id) return account.root_session_id;
  const activeSessions = db.prepare('SELECT id FROM sessions WHERE user_id=? AND revoked_at IS NULL AND expires_at>? ORDER BY created_at ASC,id ASC')
    .all(userId, Date.now());
  // Never guess which legacy device should inherit root privileges. Only a sole active
  // session can become root automatically; otherwise all existing sessions remain limited.
  if (activeSessions.length !== 1) return '';
  db.prepare('UPDATE users SET root_session_id=? WHERE id=? AND root_session_id IS NULL').run(activeSessions[0].id, userId);
  return db.prepare('SELECT root_session_id FROM users WHERE id=?').get(userId)?.root_session_id || '';
}

function getUser(req) {
  const token = cookieValue(req, 'bm_session');
  if (!token) return null;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const row = db.prepare(`SELECT u.id, u.email, u.role, u.root_session_id, s.id AS session_id, s.created_at AS session_created_at, s.device_public_key FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND s.revoked_at IS NULL`).get(tokenHash, Date.now());
  if (!row) return null;
  // Only the configured owner email can retain the administrator role.
  // Matching email alone must never silently elevate an existing customer account.
  const validAdminRole = row.role === 'admin' && Number(row.id) === OWNER_USER_ID;
  const effectiveRole = validAdminRole ? 'admin' : 'customer';
  if (row.role !== effectiveRole) db.prepare('UPDATE users SET role=? WHERE id=?').run(effectiveRole, row.id);
  row.role = effectiveRole;
  const now = Date.now();
  db.prepare('UPDATE sessions SET last_seen_at=? WHERE id=? AND (last_seen_at IS NULL OR last_seen_at<?)')
    .run(now, row.session_id, now - 60_000);
  return row;
}
function requireAuth(user) {
  if (!user) throw Object.assign(new Error('Войдите в аккаунт'), { status: 401 });
}
function requireAdmin(user) {
  requireAuth(user);
  if (user.role !== 'admin') throw Object.assign(new Error('Доступ разрешён только владельцу сайта'), { status: 403 });
}

// Enforce restrictions using the session creation timestamp stored by the server.
// Client-provided timestamps and 2FA state never shorten these waiting periods.
function requireSessionAge(user, minimumAgeMs, message) {
  requireAuth(user);
  if (user.root_session_id && user.session_id === user.root_session_id) return;
  const createdAt = Number(user.session_created_at);
  if (!Number.isFinite(createdAt) || createdAt <= 0) {
    throw Object.assign(new Error('Не удалось проверить возраст сессии. Повторите вход.'), { status: 403 });
  }
  const remainingMs = minimumAgeMs - (Date.now() - createdAt);
  if (remainingMs > 0) {
    const remainingMinutes = Math.ceil(remainingMs / 60000);
    throw Object.assign(new Error(`${message} Осталось примерно ${remainingMinutes} мин.`), { status: 403 });
  }
}
function normalizeRateLimitIp(value) {
  const ip = String(value || '').trim();
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}
const TRUSTED_PROXY_IPS = new Set(
  String(process.env.TRUSTED_PROXY_IPS || '')
    .split(',')
    .map(normalizeRateLimitIp)
    .filter(Boolean)
);
function getRateLimitClientIp(req) {
  const remoteIp = normalizeRateLimitIp(req.socket?.remoteAddress || 'unknown');
  if (!TRUSTED_PROXY_IPS.has(remoteIp)) return remoteIp;

  // Only trust forwarded addresses when the direct TCP peer is explicitly trusted.
  // Walk the proxy chain from right to left until the first untrusted address.
  const forwarded = String(req.headers['x-forwarded-for'] || '')
    .split(',')
    .map(normalizeRateLimitIp)
    .filter(Boolean);
  let clientIp = remoteIp;
  for (let i = forwarded.length - 1; i >= 0 && TRUSTED_PROXY_IPS.has(clientIp); i--) {
    clientIp = forwarded[i];
  }
  return clientIp || remoteIp;
}
function checkRateLimit(req, key, max = 12, windowMs = 10 * 60 * 1000) {
  const ip = getRateLimitClientIp(req);
  rateLimiter.consume(`${key}:${ip}`, max, windowMs);
}
function validateWallet(value, network) {
  const wallet = String(value || '').trim();
  if (!wallet || wallet.length > 128) return false;
  if (network === 'ETH' || network === 'BNB' || network === 'BASE') return /^0x[a-fA-F0-9]{40}$/.test(wallet);
  if (network === 'TRX') return /^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(wallet);
  if (network === 'TON') return /^(?:[UE]Q[A-Za-z0-9_-]{46}|0:[a-fA-F0-9]{64})$/.test(wallet);
  if (network === 'SOL') {
    if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(wallet)) return false;
    const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
    let n = 0n;
    for (const ch of wallet) { const d = alphabet.indexOf(ch); if (d < 0) return false; n = n * 58n + BigInt(d); }
    let bytes = 0; while (n > 0n) { n >>= 8n; bytes++; }
    for (const ch of wallet) { if (ch !== '1') break; bytes++; }
    return bytes === 32;
  }
  return false;
}
function cleanProduct(raw, id) {
  if (!raw || typeof raw !== 'object') throw Object.assign(new Error('Некорректное объявление'), { status: 400 });
  const title = String(raw.title || '').trim().slice(0, 120);
  const category = String(raw.category || 'other');
  const price = Number(raw.price);
  if (!title || !Number.isFinite(price) || price < 0 || !['games', 'accounts', 'keys', 'telegram', 'crypto', 'other'].includes(category)) {
    throw Object.assign(new Error('Проверьте название, категорию и цену'), { status: 400 });
  }
  const networks = [...new Set((Array.isArray(raw.networks) ? raw.networks : []).filter(n => NETWORKS.includes(n)))];
  const priceTon = raw.priceTon == null || raw.priceTon === '' ? null : Number(raw.priceTon);
  if (raw.special === 'usdt' && category !== 'crypto') throw Object.assign(new Error('Объявление обмена USDT должно оставаться в категории «Крипто»'), { status: 400 });
  if (category === 'crypto' && networks.length === 0) throw Object.assign(new Error('Для крипто-объявления выберите хотя бы одну сеть'), { status: 400 });
  if (category === 'crypto' && raw.special !== 'usdt' && !(priceTon > 0)) throw Object.assign(new Error('Укажите цену в GRAM больше нуля'), { status: 400 });
  let exchangeConfig = {};
  if (raw.special === 'usdt') {
    const exchangeMinUsd = Number(raw.exchangeMinUsd ?? 500), exchangeBaseTon = Number(raw.exchangeBaseTon ?? 2.5), exchangeRateTon = Number(raw.exchangeRateTon ?? 0.005);
    const minimumGram = Math.round((exchangeBaseTon + exchangeRateTon * exchangeMinUsd) * 100) / 100;
    if (!Number.isSafeInteger(exchangeMinUsd) || exchangeMinUsd < 1 || exchangeMinUsd > 1_000_000 || !Number.isFinite(exchangeBaseTon) || exchangeBaseTon < 0 || exchangeBaseTon > 1_000_000 || Math.round(exchangeBaseTon * 100) !== exchangeBaseTon * 100 || !Number.isFinite(exchangeRateTon) || exchangeRateTon < 0.000001 || exchangeRateTon > 1000 || Math.round(exchangeRateTon * 1_000_000) !== exchangeRateTon * 1_000_000 || !Number.isFinite(minimumGram) || minimumGram <= 0) throw Object.assign(new Error('Проверьте параметры обмена: минимум USDT — целое число, базовая оплата GRAM — до 2 знаков, курс — до 6 знаков; минимальная оплата должна быть больше нуля.'), { status: 400 });
    exchangeConfig = { exchangeEnabled: raw.exchangeEnabled !== false, exchangeMinUsd, exchangeBaseTon, exchangeRateTon };
  }
  const image = normalizeImageSource(raw.image);
  return { ...raw, ...exchangeConfig, id, title, price, priceTon, category, networks: category === 'crypto' ? networks : [], active: raw.active !== false, description: String(raw.description || '').slice(0, 4000), image };
}
function getProduct(id) {
  const row = db.prepare('SELECT data FROM products WHERE id=?').get(Number(id));
  return row ? JSON.parse(row.data) : null;
}
function saveProduct(product) {
  db.prepare('INSERT INTO products(id,data,updated_at) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at')
    .run(product.id, JSON.stringify(product), Date.now());
}
function listProducts(includeHidden = false) {
  const rows = db.prepare('SELECT data FROM products ORDER BY id ASC').all();
  return rows.map(r => JSON.parse(r.data)).filter(p => includeHidden || p.active);
}
function getTonAddress() {
  return db.prepare('SELECT value FROM settings WHERE key=?').get('tonAddress')?.value || DEFAULT_TON_ADDRESS;
}
const DEPOSIT_NETWORKS = ['SOL', 'ETH', 'BNB', 'TRX', 'TON', 'BASE'];
const DEPOSIT_ASSETS = ['USDT', 'USDC', 'GRAM', 'TON', 'SOL', 'ETH', 'BNB', 'TRX'];
const OFFICIAL_TOKEN_CONTRACTS = Object.freeze({
  'TON:USDT': { address: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs', decimals: 6 },
  'SOL:USDT': { address: 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', decimals: 6 },
  'SOL:USDC': { address: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', decimals: 6 },
  'TRX:USDT': { address: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', decimals: 6 },
  'ETH:USDT': { address: '0xdac17f958d2ee523a2206206994597c13d831ec7', decimals: 6 },
  'ETH:USDC': { address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', decimals: 6 },
  'BASE:USDC': { address: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', decimals: 6 }
});
function officialTokenConfigMatches(network, asset, address, decimals) {
  const expected = OFFICIAL_TOKEN_CONTRACTS[network + ':' + asset];
  if (!expected || Number(decimals) !== expected.decimals) return false;
  const actual = String(address || '').trim();
  if (network === 'TON') return canonicalTonAddress(actual) === canonicalTonAddress(expected.address);
  if (network === 'TRX') return tronBase58ToHex(actual) === tronBase58ToHex(expected.address);
  if (network === 'SOL') return actual === expected.address;
  return actual.toLowerCase() === expected.address.toLowerCase();
}
function depositAssetDecimals(network, asset) {
  if ((network === 'TON' && (asset === 'GRAM' || asset === 'TON')) || asset === 'SOL') return 9;
  if (asset === 'ETH' || asset === 'BNB') return 18;
  if (asset === 'TRX') return 6;
  if (asset === 'USDT' || asset === 'USDC') return OFFICIAL_TOKEN_CONTRACTS[network + ':' + asset]?.decimals ?? (() => { throw Object.assign(new Error('Этот токен официально не поддерживается в выбранной сети'), { status: 400 }); })();
  throw Object.assign(new Error('Точность этого актива пока не настроена'), { status: 400 });
}
function decimalAmountToAtomic(value, decimals) {
  const match = normalizeDecimalInput(value).match(/^(0|[1-9][0-9]{0,11})(?:\.([0-9]{1,18}))?$/);
  if (!match || (match[2] || '').length > decimals) throw Object.assign(new Error('Сумма содержит слишком много знаков после запятой для этого актива'), { status: 400 });
  const scale = 10n ** BigInt(decimals);
  const fraction = (match[2] || '').padEnd(decimals, '0');
  return BigInt(match[1]) * scale + BigInt(fraction || '0');
}
function atomicToDecimal(value, decimals) {
  const scale = 10n ** BigInt(decimals);
  const whole = value / scale;
  const fraction = (value % scale).toString().padStart(decimals, '0').replace(/0+$/, '');
  return fraction ? whole.toString() + '.' + fraction : whole.toString();
}
function createUniqueDepositPaymentAmount(network, asset, walletAddress, requestedAmount, decimalsOverride = null) {
  const decimals = Number.isInteger(decimalsOverride) && decimalsOverride >= 0 && decimalsOverride <= 18 ? decimalsOverride : depositAssetDecimals(network, asset);
  const baseAtomic = decimalAmountToAtomic(requestedAmount, decimals);
  // TON and Solana use a per-request memo; only networks without memo receive a random amount suffix.
  if (network === 'TON' || network === 'SOL') return atomicToDecimal(baseAtomic, decimals);
  // The random increment is strictly below 0.001 units at every supported precision.
  if (decimals < 4) throw Object.assign(new Error('Для сети без memo у токена должно быть не менее 4 знаков после запятой.'), { status: 400 });
  for (let attempt = 0; attempt < 64; attempt++) {
    const increment = randomIncrementAtomic(decimals);
    const paymentAmount = atomicToDecimal(baseAtomic + increment, decimals);
    const exists = db.prepare('SELECT 1 FROM deposit_requests WHERE network=? AND asset=? AND wallet_address=? AND payment_amount=? LIMIT 1')
      .get(network, asset, walletAddress, paymentAmount);
    if (!exists) return paymentAmount;
  }
  throw Object.assign(new Error('Не удалось подобрать свободную уникальную сумму. Попробуйте создать заявку ещё раз.'), { status: 409 });
}
function normalizeDepositTxHash(network, rawValue) {
  const raw = String(rawValue || '').trim();
  if (network === 'TON') {
    if (/^[a-f0-9]{64}$/i.test(raw)) return raw.toLowerCase();
    if (!/^[A-Za-z0-9_+/-]{43}=?$/.test(raw)) throw Object.assign(new Error('Укажите корректный TON transaction hash'), { status: 400 });
    const base64 = raw.replace(/-/g, '+').replace(/_/g, '/') + (raw.endsWith('=') ? '' : '=');
    const bytes = Buffer.from(base64, 'base64');
    if (bytes.length !== 32) throw Object.assign(new Error('Укажите корректный TON transaction hash'), { status: 400 });
    return bytes.toString('hex');
  }
  if (['ETH','BNB','BASE','TRX'].includes(network)) {
    if (!/^(?:0x)?[a-f0-9]{64}$/i.test(raw)) throw Object.assign(new Error('Укажите корректный хэш транзакции для выбранной сети'), { status: 400 });
    return raw.replace(/^0x/i, '').toLowerCase();
  }
  if (network === 'SOL') {
    if (!/^[1-9A-HJ-NP-Za-km-z]{80,100}$/.test(raw)) throw Object.assign(new Error('Укажите корректную подпись транзакции Solana'), { status: 400 });
    return raw;
  }
  if (raw.length < 32 || raw.length > 160 || !/^[A-Za-z0-9_+\/-]+={0,2}$/.test(raw)) {
    throw Object.assign(new Error('Проверьте хэш транзакции'), { status: 400 });
  }
  return raw;
}
function getDepositWallets() {
  const raw = db.prepare('SELECT value FROM settings WHERE key=?').get('depositWallets')?.value;
  if (!raw) return [{ network: 'TON', asset: 'GRAM', address: getTonAddress(), enabled: true }];
  try {
    const wallets = JSON.parse(raw);
    return Array.isArray(wallets) ? wallets : [];
  } catch { return []; }
}
function canonicalTonAddress(value) {
  const raw = String(value || '').trim();
  const rawMatch = raw.match(/^(-?\d+):([a-f0-9]{64})$/i);
  if (rawMatch) return Number(rawMatch[1]) + ':' + rawMatch[2].toLowerCase();
  const encoded = raw.replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]{48}$/.test(encoded)) return null;
  let bytes;
  try { bytes = Buffer.from(encoded, 'base64'); } catch { return null; }
  if (bytes.length !== 36) return null;
  let crc = 0;
  for (const byte of bytes.subarray(0, 34)) {
    crc ^= byte << 8;
    for (let bit = 0; bit < 8; bit++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  if (bytes[34] !== (crc >> 8) || bytes[35] !== (crc & 0xff)) return null;
  const workchain = bytes[1] > 127 ? bytes[1] - 256 : bytes[1];
  return workchain + ':' + bytes.subarray(2, 34).toString('hex');
}
async function tronRpcCall(method, body) {
  const endpoint = String(process.env.TRON_RPC_URL || 'https://api.trongrid.io').trim().replace(/\/+$/, '');
  if (!/^https:\/\//i.test(endpoint)) throw Object.assign(new Error('TRON_RPC_URL должен использовать HTTPS'), { status: 503 });
  const headers = { Accept: 'application/json', 'Content-Type': 'application/json' };
  if (process.env.TRON_API_KEY) headers['TRON-PRO-API-KEY'] = process.env.TRON_API_KEY;
  const response = await fetch(endpoint + '/wallet/' + method, {
    method: 'POST',
    headers,
    body: JSON.stringify(body || {}),
    signal: AbortSignal.timeout(12000)
  });
  if (!response.ok) throw Object.assign(new Error(`TRON RPC вернул HTTP ${response.status}`), { status: 502 });
  const payload = await response.json();
  if (payload?.Error || payload?.error) throw Object.assign(new Error('TRON RPC: ' + String(payload.Error || payload.error.message || 'ошибка провайдера')), { status: 502 });
  return payload;
}

async function verifyTronDeposit(depositId, userId) {
  const deposit = db.prepare(`SELECT id,user_id,network,asset,wallet_address,amount,payment_amount,memo,status,tx_hash,created_at,token_address,asset_decimals
    FROM deposit_requests WHERE id=? AND user_id=?`).get(depositId, userId);
  if (!deposit) throw Object.assign(new Error('Заявка не найдена'), { status: 404 });
  if (deposit.status === 'verified') return { verified: true, credited: true, status: 'verified' };
  if (deposit.status !== 'pending_verification' || !deposit.tx_hash) {
    throw Object.assign(new Error('Заявка ещё не ожидает проверки транзакции'), { status: 409 });
  }
  if (deposit.network !== 'TRX' || !['TRX','USDT','USDC'].includes(deposit.asset)) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Автопроверка этой сети и актива ещё не подключена.' };
  }
  if (!tronBase58ToHex(deposit.wallet_address)
      || (deposit.asset !== 'TRX' && (!tronBase58ToHex(deposit.token_address)
        || !Number.isInteger(Number(deposit.asset_decimals))
        || Number(deposit.asset_decimals) < 0 || Number(deposit.asset_decimals) > 18))) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Для TRON-заявки не настроены корректные адрес получателя, TRC-20 contract или decimals. Средства не зачислены.' };
  }

  const [transaction, info, currentBlock] = await Promise.all([
    tronRpcCall('gettransactionbyid', { value: deposit.tx_hash }),
    tronRpcCall('gettransactioninfobyid', { value: deposit.tx_hash }),
    tronRpcCall('getnowblock', {})
  ]);
  const latestBlock = currentBlock?.block_header?.raw_data?.number;
  if (!transaction?.txID || !info?.blockNumber || !Number.isSafeInteger(Number(latestBlock))) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Транзакция TRON ещё не найдена или не получила блок. Средства не зачислены.' };
  }
  const rawCheck = verifyTronTransaction(transaction, info, latestBlock, deposit);
  if (!rawCheck.verified) {
    return {
      verified: false,
      credited: false,
      status: 'pending_verification',
      message: rawCheck.reason === 'not_enough_confirmations'
        ? 'Платёж найден, ожидается подтверждение блоков TRON. Средства пока не зачислены.'
        : 'В TRON не подтверждены точный перевод, TRC-20 contract, получатель и сумма этой заявки. Средства не зачислены.'
    };
  }

  const decimals = deposit.asset === 'TRX' ? 6 : Number(deposit.asset_decimals);
  db.exec('BEGIN IMMEDIATE;');
  try {
    const current = db.prepare(`SELECT status,tx_hash,payment_amount,amount,wallet_address,created_at,token_address,asset_decimals
      FROM deposit_requests WHERE id=? AND user_id=?`).get(deposit.id, userId);
    if (!current) throw new Error('Deposit disappeared during verification');
    if (current.status === 'verified') {
      db.exec('COMMIT;');
      return { verified: true, credited: true, status: 'verified' };
    }
    if (current.status !== 'pending_verification' || current.tx_hash !== deposit.tx_hash
        || current.wallet_address !== deposit.wallet_address
        || Number(current.created_at) !== Number(deposit.created_at)
        || current.token_address !== deposit.token_address
        || Number(current.asset_decimals) !== Number(deposit.asset_decimals)
        || String(current.payment_amount || current.amount) !== String(deposit.payment_amount || deposit.amount)) {
      db.exec('ROLLBACK;');
      return { verified: false, credited: false, status: current.status, message: 'Данные заявки изменились во время проверки. Обновите историю.' };
    }
    const existingLedger = db.prepare("SELECT id FROM balance_ledger WHERE entry_type='deposit' AND reference_id=?").get(deposit.id);
    if (existingLedger) throw new Error('Deposit ledger exists before verified status');
    const amountAtomic = decimalAmountToAtomic(String(current.payment_amount || current.amount), decimals);
    const balanceAtomic = canonicalBalanceAtomic(amountAtomic, decimals);
    const balance = db.prepare('SELECT amount_atomic FROM account_balances WHERE user_id=? AND asset=?').get(userId, deposit.asset);
    const nextBalance = BigInt(balance?.amount_atomic || '0') + balanceAtomic;
    const now = Date.now();
    db.prepare(`INSERT INTO balance_ledger(user_id,asset,amount_atomic,entry_type,reference_id,amount_decimals,created_at)
      VALUES(?,?,?,?,?,?,?)`).run(userId, deposit.asset, amountAtomic.toString(), 'deposit', deposit.id, decimals, now);
    db.prepare(`INSERT INTO account_balances(user_id,asset,amount_atomic,updated_at) VALUES(?,?,?,?)
      ON CONFLICT(user_id,asset) DO UPDATE SET amount_atomic=excluded.amount_atomic,updated_at=excluded.updated_at`)
      .run(userId, deposit.asset, nextBalance.toString(), now);
    const changed = db.prepare("UPDATE deposit_requests SET status='verified',verified_at=? WHERE id=? AND user_id=? AND status='pending_verification' AND tx_hash=?")
      .run(now, deposit.id, userId, deposit.tx_hash);
    if (Number(changed.changes) !== 1) throw new Error('Deposit status transition conflict');
    db.exec('COMMIT;');
    return {
      verified: true,
      credited: true,
      status: 'verified',
      creditedAmount: atomicToDecimal(amountAtomic, decimals),
      asset: deposit.asset,
      transactionHash: deposit.tx_hash,
      confirmations: rawCheck.confirmations
    };
  } catch (error) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw error;
  }
}

const EVM_RPC_DEFAULTS = {
  ETH: 'https://cloudflare-eth.com',
  BNB: 'https://bsc-dataseed.binance.org',
  BASE: 'https://mainnet.base.org'
};
const EVM_RPC_ENV = { ETH: 'ETH_RPC_URL', BNB: 'BNB_RPC_URL', BASE: 'BASE_RPC_URL' };

async function evmRpcCall(network, method, params) {
  const endpoint = String(process.env[EVM_RPC_ENV[network]] || EVM_RPC_DEFAULTS[network] || '').trim();
  if (!/^https:\/\//i.test(endpoint)) throw Object.assign(new Error('Для EVM RPC требуется HTTPS URL'), { status: 503 });
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(12000)
  });
  if (!response.ok) throw Object.assign(new Error(`RPC ${network} вернул HTTP ${response.status}`), { status: 502 });
  const payload = await response.json();
  if (payload?.error) throw Object.assign(new Error(`RPC ${network}: ` + String(payload.error.message || 'ошибка провайдера')), { status: 502 });
  return payload?.result ?? null;
}

async function verifyEvmDeposit(depositId, userId) {
  const deposit = db.prepare(`SELECT id,user_id,network,asset,wallet_address,amount,payment_amount,memo,status,tx_hash,created_at,token_address,asset_decimals
    FROM deposit_requests WHERE id=? AND user_id=?`).get(depositId, userId);
  if (!deposit) throw Object.assign(new Error('Заявка не найдена'), { status: 404 });
  if (deposit.status === 'verified') return { verified: true, credited: true, status: 'verified' };
  if (deposit.status !== 'pending_verification' || !deposit.tx_hash) {
    throw Object.assign(new Error('Заявка ещё не ожидает проверки транзакции'), { status: 409 });
  }
  const nativeAsset = (deposit.network === 'ETH' && deposit.asset === 'ETH')
    || (deposit.network === 'BNB' && deposit.asset === 'BNB')
    || (deposit.network === 'BASE' && deposit.asset === 'ETH');
  const tokenAsset = ['USDT','USDC'].includes(deposit.asset);
  if (!EVM_RPC_DEFAULTS[deposit.network] || (!nativeAsset && !tokenAsset)) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Автопроверка этой сети и актива ещё не подключена.' };
  }
  if (!validateWallet(deposit.wallet_address, deposit.network)
      || (tokenAsset && (!validateWallet(deposit.token_address, deposit.network)
        || !Number.isInteger(Number(deposit.asset_decimals))
        || Number(deposit.asset_decimals) < 0 || Number(deposit.asset_decimals) > 18))) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Для EVM-заявки не настроены корректный адрес получателя, token contract или decimals. Средства не зачислены.' };
  }

  const rpcHash = '0x' + deposit.tx_hash;
  const [chainId, transaction, receipt] = await Promise.all([
    evmRpcCall(deposit.network, 'eth_chainId', []),
    evmRpcCall(deposit.network, 'eth_getTransactionByHash', [rpcHash]),
    evmRpcCall(deposit.network, 'eth_getTransactionReceipt', [rpcHash])
  ]);
  if (!transaction || !receipt || !receipt.blockNumber) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Транзакция EVM ещё не включена в блок. Средства не зачислены.' };
  }
  const [latestBlock, block] = await Promise.all([
    evmRpcCall(deposit.network, 'eth_blockNumber', []),
    evmRpcCall(deposit.network, 'eth_getBlockByNumber', [receipt.blockNumber, false])
  ]);
  if (!latestBlock || !block) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Провайдер пока не вернул данные блока. Средства не зачислены.' };
  }
  const rawCheck = verifyEvmTransaction({ chainId, transaction, receipt, latestBlock, block }, deposit);
  if (!rawCheck.verified) {
    return {
      verified: false,
      credited: false,
      status: 'pending_verification',
      message: rawCheck.reason === 'not_enough_confirmations'
        ? 'Платёж найден, ожидается необходимое число подтверждений сети. Средства пока не зачислены.'
        : 'В блокчейне не подтверждены точная сеть, контракт, адрес получателя и сумма этой заявки. Средства не зачислены.'
    };
  }

  const decimals = nativeAsset ? 18 : Number(deposit.asset_decimals);
  db.exec('BEGIN IMMEDIATE;');
  try {
    const current = db.prepare(`SELECT status,tx_hash,payment_amount,amount,wallet_address,created_at,token_address,asset_decimals
      FROM deposit_requests WHERE id=? AND user_id=?`).get(deposit.id, userId);
    if (!current) throw new Error('Deposit disappeared during verification');
    if (current.status === 'verified') {
      db.exec('COMMIT;');
      return { verified: true, credited: true, status: 'verified' };
    }
    if (current.status !== 'pending_verification' || current.tx_hash !== deposit.tx_hash
        || current.wallet_address !== deposit.wallet_address
        || Number(current.created_at) !== Number(deposit.created_at)
        || current.token_address !== deposit.token_address
        || Number(current.asset_decimals) !== Number(deposit.asset_decimals)
        || String(current.payment_amount || current.amount) !== String(deposit.payment_amount || deposit.amount)) {
      db.exec('ROLLBACK;');
      return { verified: false, credited: false, status: current.status, message: 'Данные заявки изменились во время проверки. Обновите историю.' };
    }
    const existingLedger = db.prepare("SELECT id FROM balance_ledger WHERE entry_type='deposit' AND reference_id=?").get(deposit.id);
    if (existingLedger) throw new Error('Deposit ledger exists before verified status');
    const amountAtomic = decimalAmountToAtomic(String(current.payment_amount || current.amount), decimals);
    const balanceAtomic = canonicalBalanceAtomic(amountAtomic, decimals);
    const balance = db.prepare('SELECT amount_atomic FROM account_balances WHERE user_id=? AND asset=?').get(userId, deposit.asset);
    const nextBalance = BigInt(balance?.amount_atomic || '0') + balanceAtomic;
    const now = Date.now();
    db.prepare(`INSERT INTO balance_ledger(user_id,asset,amount_atomic,entry_type,reference_id,amount_decimals,created_at)
      VALUES(?,?,?,?,?,?,?)`).run(userId, deposit.asset, amountAtomic.toString(), 'deposit', deposit.id, decimals, now);
    db.prepare(`INSERT INTO account_balances(user_id,asset,amount_atomic,updated_at) VALUES(?,?,?,?)
      ON CONFLICT(user_id,asset) DO UPDATE SET amount_atomic=excluded.amount_atomic,updated_at=excluded.updated_at`)
      .run(userId, deposit.asset, nextBalance.toString(), now);
    const changed = db.prepare("UPDATE deposit_requests SET status='verified',verified_at=? WHERE id=? AND user_id=? AND status='pending_verification' AND tx_hash=?")
      .run(now, deposit.id, userId, deposit.tx_hash);
    if (Number(changed.changes) !== 1) throw new Error('Deposit status transition conflict');
    db.exec('COMMIT;');
    return {
      verified: true,
      credited: true,
      status: 'verified',
      creditedAmount: atomicToDecimal(amountAtomic, decimals),
      asset: deposit.asset,
      transactionHash: deposit.tx_hash,
      confirmations: rawCheck.confirmations
    };
  } catch (error) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw error;
  }
}

async function solanaRpcCall(method, params) {
  const endpoint = String(process.env.SOLANA_RPC_URL || 'https://api.mainnet-beta.solana.com').trim();
  if (!/^https:\/\//i.test(endpoint)) throw Object.assign(new Error('SOLANA_RPC_URL должен использовать HTTPS'), { status: 503 });
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(12000)
  });
  if (!response.ok) throw Object.assign(new Error(`Solana RPC вернул HTTP ${response.status}`), { status: 502 });
  const payload = await response.json();
  if (payload?.error) throw Object.assign(new Error('Solana RPC: ' + String(payload.error.message || 'ошибка провайдера')), { status: 502 });
  return payload?.result ?? null;
}

async function verifySolanaDeposit(depositId, userId) {
  const deposit = db.prepare(`SELECT id,user_id,network,asset,wallet_address,amount,payment_amount,memo,status,tx_hash,created_at,token_address,asset_decimals
    FROM deposit_requests WHERE id=? AND user_id=?`).get(depositId, userId);
  if (!deposit) throw Object.assign(new Error('Заявка не найдена'), { status: 404 });
  if (deposit.status === 'verified') return { verified: true, credited: true, status: 'verified' };
  if (deposit.status !== 'pending_verification' || !deposit.tx_hash) {
    throw Object.assign(new Error('Заявка ещё не ожидает проверки транзакции'), { status: 409 });
  }
  if (deposit.network !== 'SOL' || !['SOL','USDT','USDC'].includes(deposit.asset)) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Автопроверка этой сети и актива ещё не подключена.' };
  }
  if (!validateWallet(deposit.wallet_address, 'SOL')) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'В заявке указан некорректный адрес кошелька Solana. Средства не зачислены.' };
  }
  if (deposit.asset !== 'SOL' && (!validateWallet(deposit.token_address, 'SOL')
      || !Number.isInteger(Number(deposit.asset_decimals))
      || Number(deposit.asset_decimals) < 0 || Number(deposit.asset_decimals) > 18)) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Для SPL-токена не настроены корректный mint и точность. Средства не зачислены.' };
  }

  const statusResult = await solanaRpcCall('getSignatureStatuses', [[deposit.tx_hash], { searchTransactionHistory: true }]);
  const transactionResult = await solanaRpcCall('getTransaction', [deposit.tx_hash, {
    encoding: 'jsonParsed',
    commitment: 'finalized',
    maxSupportedTransactionVersion: 0
  }]);
  if (!transactionResult) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Транзакция Solana ещё не найдена в финализированной истории. Средства не зачислены.' };
  }
  const rawCheck = verifySolanaTransaction(statusResult, transactionResult, deposit);
  if (!rawCheck.verified) {
    return {
      verified: false,
      credited: false,
      status: 'pending_verification',
      message: 'В финализированной транзакции Solana не подтверждены точный перевод на ваш адрес, mint токена и memo. Средства не зачислены.'
    };
  }

  const decimals = deposit.asset === 'SOL' ? 9 : Number(deposit.asset_decimals);
  db.exec('BEGIN IMMEDIATE;');
  try {
    const current = db.prepare(`SELECT status,tx_hash,payment_amount,amount,wallet_address,memo,created_at,token_address,asset_decimals
      FROM deposit_requests WHERE id=? AND user_id=?`).get(deposit.id, userId);
    if (!current) throw new Error('Deposit disappeared during verification');
    if (current.status === 'verified') {
      db.exec('COMMIT;');
      return { verified: true, credited: true, status: 'verified' };
    }
    if (current.status !== 'pending_verification' || current.tx_hash !== deposit.tx_hash
        || current.wallet_address !== deposit.wallet_address || current.memo !== deposit.memo
        || Number(current.created_at) !== Number(deposit.created_at)
        || current.token_address !== deposit.token_address
        || Number(current.asset_decimals) !== Number(deposit.asset_decimals)
        || String(current.payment_amount || current.amount) !== String(deposit.payment_amount || deposit.amount)) {
      db.exec('ROLLBACK;');
      return { verified: false, credited: false, status: current.status, message: 'Данные заявки изменились во время проверки. Обновите историю.' };
    }
    const existingLedger = db.prepare("SELECT id FROM balance_ledger WHERE entry_type='deposit' AND reference_id=?").get(deposit.id);
    if (existingLedger) throw new Error('Deposit ledger exists before verified status');
    const amountAtomic = decimalAmountToAtomic(String(current.payment_amount || current.amount), decimals);
    const balanceAtomic = canonicalBalanceAtomic(amountAtomic, decimals);
    const balance = db.prepare('SELECT amount_atomic FROM account_balances WHERE user_id=? AND asset=?').get(userId, deposit.asset);
    const nextBalance = BigInt(balance?.amount_atomic || '0') + balanceAtomic;
    const now = Date.now();
    db.prepare(`INSERT INTO balance_ledger(user_id,asset,amount_atomic,entry_type,reference_id,amount_decimals,created_at)
      VALUES(?,?,?,?,?,?,?)`).run(userId, deposit.asset, amountAtomic.toString(), 'deposit', deposit.id, decimals, now);
    db.prepare(`INSERT INTO account_balances(user_id,asset,amount_atomic,updated_at) VALUES(?,?,?,?)
      ON CONFLICT(user_id,asset) DO UPDATE SET amount_atomic=excluded.amount_atomic,updated_at=excluded.updated_at`)
      .run(userId, deposit.asset, nextBalance.toString(), now);
    const changed = db.prepare("UPDATE deposit_requests SET status='verified',verified_at=? WHERE id=? AND user_id=? AND status='pending_verification' AND tx_hash=?")
      .run(now, deposit.id, userId, deposit.tx_hash);
    if (Number(changed.changes) !== 1) throw new Error('Deposit status transition conflict');
    db.exec('COMMIT;');
    return {
      verified: true,
      credited: true,
      status: 'verified',
      creditedAmount: atomicToDecimal(amountAtomic, decimals),
      asset: deposit.asset,
      transactionSignature: deposit.tx_hash
    };
  } catch (error) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw error;
  }
}

async function verifyTonJettonDeposit(depositId, userId) {
  const deposit = db.prepare(`SELECT id,user_id,network,asset,wallet_address,amount,payment_amount,memo,status,tx_hash,created_at,token_address,asset_decimals
    FROM deposit_requests WHERE id=? AND user_id=?`).get(depositId, userId);
  if (!deposit) throw Object.assign(new Error('Заявка не найдена'), { status: 404 });
  if (deposit.status === 'verified') return { verified: true, credited: true, status: 'verified' };
  if (deposit.status !== 'pending_verification' || !deposit.tx_hash) {
    throw Object.assign(new Error('Заявка ещё не ожидает проверки транзакции'), { status: 409 });
  }
  if (deposit.network !== 'TON' || !['USDT','USDC'].includes(deposit.asset)) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Автопроверка для этой пары сети и актива ещё не подключена.' };
  }

  const masterAddress = canonicalTonAddress(deposit.token_address || '');
  const ownerAddress = canonicalTonAddress(deposit.wallet_address || '');
  const decimals = Number(deposit.asset_decimals);
  if (!masterAddress || !ownerAddress || !Number.isInteger(decimals) || decimals < 0 || decimals > 18) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Для Jetton-заявки не настроены проверяемые master-контракт, кошелёк получателя или точность токена. Средства не зачислены.' };
  }

  const headers = { Accept: 'application/json' };
  if (process.env.TONAPI_TOKEN) headers.Authorization = 'Bearer ' + process.env.TONAPI_TOKEN;
  const methodUrl = `https://tonapi.io/v2/blockchain/accounts/${encodeURIComponent(masterAddress)}/methods/get_wallet_address?args=${encodeURIComponent(ownerAddress)}`;
  const methodResponse = await fetch(methodUrl, { headers, signal: AbortSignal.timeout(12000) });
  if (methodResponse.status === 404) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Master-контракт пока не вернул Jetton-кошелёк получателя. Средства не зачислены.' };
  }
  if (!methodResponse.ok) throw Object.assign(new Error(`Провайдер GRAM вернул HTTP ${methodResponse.status} при проверке Jetton-кошелька`), { status: 502 });
  const methodResult = await methodResponse.json();
  if (methodResult?.success !== true || Number(methodResult.exit_code) !== 0 || !Array.isArray(methodResult.stack) || methodResult.stack.length !== 1) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Не удалось достоверно получить Jetton-кошелёк из master-контракта. Средства не зачислены.' };
  }
  const jettonWalletAddress = decodeTonStackAddress(methodResult.stack[0]);
  if (!jettonWalletAddress) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Ответ master-контракта не содержит проверяемый адрес Jetton-кошелька. Средства не зачислены.' };
  }

  const traceUrl = `https://tonapi.io/v2/traces/${encodeURIComponent(deposit.tx_hash)}`;
  const traceResponse = await fetch(traceUrl, { headers, signal: AbortSignal.timeout(12000) });
  if (traceResponse.status === 404) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Транзакция пока не найдена в GRAM. Средства не зачислены; повторите проверку позже.' };
  }
  if (!traceResponse.ok) throw Object.assign(new Error(`Провайдер GRAM вернул HTTP ${traceResponse.status} при проверке Jetton-перевода`), { status: 502 });
  const payload = await traceResponse.json();
  const trace = normalizeTonApiTrace(payload);
  const rawCheck = verifyJettonNotificationTrace(trace, deposit, jettonWalletAddress, canonicalTonAddress);
  if (!rawCheck.verified) {
    return {
      verified: false,
      credited: false,
      status: 'pending_verification',
      message: 'В исходных транзакциях GRAM не подтверждены перевод нужного Jetton, master-кошелёк, сумма и memo. Средства не зачислены.'
    };
  }

  db.exec('BEGIN IMMEDIATE;');
  try {
    const current = db.prepare(`SELECT status,tx_hash,payment_amount,amount,wallet_address,memo,created_at,token_address,asset_decimals
      FROM deposit_requests WHERE id=? AND user_id=?`).get(deposit.id, userId);
    if (!current) throw new Error('Deposit disappeared during verification');
    if (current.status === 'verified') {
      db.exec('COMMIT;');
      return { verified: true, credited: true, status: 'verified' };
    }
    if (current.status !== 'pending_verification' || current.tx_hash !== deposit.tx_hash
        || current.wallet_address !== deposit.wallet_address || current.memo !== deposit.memo
        || Number(current.created_at) !== Number(deposit.created_at)
        || current.token_address !== deposit.token_address
        || Number(current.asset_decimals) !== decimals
        || String(current.payment_amount || current.amount) !== String(deposit.payment_amount || deposit.amount)) {
      db.exec('ROLLBACK;');
      return { verified: false, credited: false, status: current.status, message: 'Данные заявки изменились во время проверки. Обновите историю.' };
    }
    const existingLedger = db.prepare("SELECT id FROM balance_ledger WHERE entry_type='deposit' AND reference_id=?").get(deposit.id);
    if (existingLedger) throw new Error('Deposit ledger exists before verified status');
    const amountAtomic = decimalAmountToAtomic(String(current.payment_amount || current.amount), decimals);
    const balanceAtomic = canonicalBalanceAtomic(amountAtomic, decimals);
    const balance = db.prepare('SELECT amount_atomic FROM account_balances WHERE user_id=? AND asset=?').get(userId, deposit.asset);
    const nextBalance = BigInt(balance?.amount_atomic || '0') + balanceAtomic;
    const now = Date.now();
    db.prepare(`INSERT INTO balance_ledger(user_id,asset,amount_atomic,entry_type,reference_id,amount_decimals,created_at)
      VALUES(?,?,?,?,?,?,?)`).run(userId, deposit.asset, amountAtomic.toString(), 'deposit', deposit.id, decimals, now);
    db.prepare(`INSERT INTO account_balances(user_id,asset,amount_atomic,updated_at) VALUES(?,?,?,?)
      ON CONFLICT(user_id,asset) DO UPDATE SET amount_atomic=excluded.amount_atomic,updated_at=excluded.updated_at`)
      .run(userId, deposit.asset, nextBalance.toString(), now);
    const changed = db.prepare("UPDATE deposit_requests SET status='verified',verified_at=? WHERE id=? AND user_id=? AND status='pending_verification' AND tx_hash=?")
      .run(now, deposit.id, userId, deposit.tx_hash);
    if (Number(changed.changes) !== 1) throw new Error('Deposit status transition conflict');
    db.exec('COMMIT;');
    return {
      verified: true,
      credited: true,
      status: 'verified',
      creditedAmount: atomicToDecimal(amountAtomic, decimals),
      asset: deposit.asset,
      senderTransactionHash: rawCheck.senderTransactionHash,
      recipientTransactionHash: rawCheck.recipientTransactionHash
    };
  } catch (error) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw error;
  }
}
async function verifyTonNativeDeposit(depositId, userId) {
  const deposit = db.prepare(`SELECT id,user_id,network,asset,wallet_address,amount,payment_amount,memo,status,tx_hash,created_at
    FROM deposit_requests WHERE id=? AND user_id=?`).get(depositId, userId);
  if (!deposit) throw Object.assign(new Error('Заявка не найдена'), { status: 404 });
  if (deposit.status === 'verified') return { verified: true, credited: true, status: 'verified' };
  if (deposit.status !== 'pending_verification' || !deposit.tx_hash) {
    throw Object.assign(new Error('Заявка ещё не ожидает проверки транзакции'), { status: 409 });
  }
  if (deposit.network !== 'TON' || !['GRAM','TON'].includes(deposit.asset)) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Автопроверка для этой пары сети и актива ещё не подключена.' };
  }

  const endpoint = `https://tonapi.io/v2/traces/${encodeURIComponent(deposit.tx_hash)}`;
  const headers = { Accept: 'application/json' };
  if (process.env.TONAPI_TOKEN) headers.Authorization = 'Bearer ' + process.env.TONAPI_TOKEN;
  const response = await fetch(endpoint, { headers, signal: AbortSignal.timeout(12000) });
  if (response.status === 404) {
    return { verified: false, credited: false, status: 'pending_verification', message: 'Транзакция пока не найдена в GRAM. Средства не зачислены; повторите проверку позже.' };
  }
  if (!response.ok) throw Object.assign(new Error(`Провайдер GRAM вернул HTTP ${response.status}`), { status: 502 });
  const payload = await response.json();
  const trace = normalizeTonApiTrace(payload);
  const rawCheck = verifyNativeGramTrace(trace, deposit, canonicalTonAddress);
  if (!rawCheck.verified) {
    return {
      verified: false,
      credited: false,
      status: 'pending_verification',
      message: 'В исходных транзакциях GRAM пока не подтверждены точный перевод, memo и успешное зачисление на кошелёк. Средства не зачислены.'
    };
  }

  db.exec('BEGIN IMMEDIATE;');
  try {
    const current = db.prepare(`SELECT status,tx_hash,payment_amount,amount,wallet_address,memo,created_at,asset,network
      FROM deposit_requests WHERE id=? AND user_id=?`).get(deposit.id, userId);
    if (!current) throw new Error('Deposit disappeared during verification');
    if (current.status === 'verified') {
      db.exec('COMMIT;');
      return { verified: true, credited: true, status: 'verified' };
    }
    if (current.status !== 'pending_verification' || current.tx_hash !== deposit.tx_hash
        || current.wallet_address !== deposit.wallet_address || current.memo !== deposit.memo
        || Number(current.created_at) !== Number(deposit.created_at)
        || current.asset !== deposit.asset || current.network !== deposit.network
        || String(current.payment_amount || current.amount) !== String(deposit.payment_amount || deposit.amount)) {
      db.exec('ROLLBACK;');
      return { verified: false, credited: false, status: current.status, message: 'Заявка изменилась во время проверки. Обновите историю.' };
    }
    const existingLedger = db.prepare("SELECT id FROM balance_ledger WHERE entry_type='deposit' AND reference_id=?").get(deposit.id);
    if (existingLedger) throw new Error('Deposit ledger exists before verified status');
    const amountAtomic = decimalAmountToAtomic(String(current.payment_amount || current.amount), 9);
    const balanceAtomic = canonicalBalanceAtomic(amountAtomic, 9);
    const creditedAsset = deposit.asset === 'GRAM' ? 'GRAM' : 'TON';
    const balance = db.prepare('SELECT amount_atomic FROM account_balances WHERE user_id=? AND asset=?').get(userId, creditedAsset);
    const nextBalance = BigInt(balance?.amount_atomic || '0') + balanceAtomic;
    const now = Date.now();
    db.prepare(`INSERT INTO balance_ledger(user_id,asset,amount_atomic,entry_type,reference_id,amount_decimals,created_at)
      VALUES(?,?,?,?,?,?,?)`).run(userId, creditedAsset, amountAtomic.toString(), 'deposit', deposit.id, 9, now);
    db.prepare(`INSERT INTO account_balances(user_id,asset,amount_atomic,updated_at) VALUES(?,?,?,?)
      ON CONFLICT(user_id,asset) DO UPDATE SET amount_atomic=excluded.amount_atomic,updated_at=excluded.updated_at`)
      .run(userId, creditedAsset, nextBalance.toString(), now);
    const changed = db.prepare("UPDATE deposit_requests SET status='verified',verified_at=? WHERE id=? AND user_id=? AND status='pending_verification' AND tx_hash=?")
      .run(now, deposit.id, userId, deposit.tx_hash);
    if (Number(changed.changes) !== 1) throw new Error('Deposit status transition conflict');
    db.exec('COMMIT;');
    return {
      verified: true,
      credited: true,
      status: 'verified',
      creditedAmount: atomicToDecimal(amountAtomic, 9),
      asset: creditedAsset,
      senderTransactionHash: rawCheck.senderTransactionHash,
      recipientTransactionHash: rawCheck.recipientTransactionHash
    };
  } catch (error) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw error;
  }
}
function isValidDepositWalletConfig(network, asset, wallet) {
  const nativeAsset = { TON: asset === 'GRAM' || asset === 'TON' ? asset : null, SOL: 'SOL', ETH: 'ETH', BNB: 'BNB', BASE: 'ETH', TRX: 'TRX' }[network];
  const recipientValid = network === 'TON'
    ? !!canonicalTonAddress(wallet?.address || '')
    : network === 'TRX' ? !!tronBase58ToHex(wallet?.address || '')
      : validateWallet(wallet?.address || '', network);
  if (!recipientValid) return false;
  if (asset === 'GRAM') return network === 'TON' && Number(wallet?.decimals ?? 9) === 9 && !wallet?.tokenAddress;
  if (['USDT','USDC'].includes(asset)) {
    const tokenAddressValid = network === 'TON'
      ? !!canonicalTonAddress(wallet?.tokenAddress || '')
      : network === 'TRX' ? !!tronBase58ToHex(wallet?.tokenAddress || '')
        : validateWallet(wallet?.tokenAddress || '', network);
    const decimals = wallet?.decimals;
    return tokenAddressValid && officialTokenConfigMatches(network, asset, wallet?.tokenAddress, decimals);
  }
  return nativeAsset === asset;
}

function cleanDepositWallets(raw) {
  if (!Array.isArray(raw) || raw.length > 30) throw Object.assign(new Error('Добавьте не более 30 адресов'), { status: 400 });
  const seen = new Set();
  return raw.map((item, index) => {
    const network = String(item?.network || '').trim().toUpperCase();
    const asset = String(item?.asset || '').trim().toUpperCase();
    const address = String(item?.address || '').trim();
    const tokenAddress = String(item?.tokenAddress || '').trim();
    const assetDecimals = item?.decimals === undefined || item?.decimals === null || item?.decimals === '' ? null : Number(item.decimals);
    if (!DEPOSIT_NETWORKS.includes(network)) throw Object.assign(new Error('Неизвестная сеть в адресе №' + (index + 1)), { status: 400 });
    if (!DEPOSIT_ASSETS.includes(asset)) throw Object.assign(new Error('Неизвестный актив в адресе №' + (index + 1)), { status: 400 });
    if (!validateWallet(address, network)) throw Object.assign(new Error('Некорректный адрес ' + network + ' в записи №' + (index + 1)), { status: 400 });
    if (['GRAM','USDT','USDC'].includes(asset) && !isValidDepositWalletConfig(network, asset, { address, tokenAddress, decimals: assetDecimals })) {
      throw Object.assign(new Error('Для ' + network + ' укажите корректный token contract / mint и точную decimals (0–18) в записи №' + (index + 1)), { status: 400 });
    }
    if (['USDT','USDC'].includes(asset) && !['TON','SOL'].includes(network) && Number(assetDecimals) < 4) throw Object.assign(new Error('Для сети ' + network + ' без memo требуется минимум 4 знака после запятой у токена.'), { status: 400 });
    if (!['GRAM','USDT','USDC'].includes(asset) && !isValidDepositWalletConfig(network, asset, { address, tokenAddress, decimals: assetDecimals })) {
      throw Object.assign(new Error('Актив ' + asset + ' не поддерживается в сети ' + network), { status: 400 });
    }
    const key = network + ':' + asset;
    if (seen.has(key)) throw Object.assign(new Error('Адрес для ' + asset + ' в сети ' + network + ' уже добавлен'), { status: 400 });
    seen.add(key);
    return { network, asset, address, ...(tokenAddress ? { tokenAddress } : {}), ...(assetDecimals !== null ? { decimals: assetDecimals } : {}), enabled: item?.enabled !== false };
  });
}
function randomOrderId() { return `ORD-${crypto.randomBytes(7).toString('hex').toUpperCase()}`; }
function randomMemo() { return crypto.randomBytes(8).toString('hex').toUpperCase(); }
function getOrder(id) {
  const row = db.prepare('SELECT o.data, u.email AS buyer_email FROM orders o LEFT JOIN users u ON u.id=o.user_id WHERE o.id=?').get(id);
  if (!row) return null;
  return { ...JSON.parse(row.data), buyerEmail: row.buyer_email || '' };
}
function appendOrderEvent(orderId, actorUserId, actorType, eventType, fromStatus, toStatus, details = {}, createdAt = Date.now()) {
  db.prepare(`INSERT INTO order_events(order_id,actor_user_id,actor_type,event_type,from_status,to_status,details,created_at)
    VALUES(?,?,?,?,?,?,?,?)`)
    .run(orderId, actorUserId || null, actorType, eventType, fromStatus || null, toStatus || null, JSON.stringify(details), createdAt);
}
function saveOrder(order, userId, guestHash = null) {
  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare('INSERT INTO orders(id,user_id,guest_token_hash,data,created_at) VALUES(?,?,?,?,?)')
      .run(order.id, userId || null, guestHash || null, JSON.stringify(order), order.createdAt);
    appendOrderEvent(order.id, userId, userId ? 'user' : 'guest', 'created', null, order.status,
      { type: order.type, productId: order.productId || null }, order.createdAt);
    db.exec('COMMIT;');
  } catch (error) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw error;
  }
}
function transitionOrder(order, expectedStatus, nextStatus, timestampField = '', actorUserId = null, actorType = 'system', details = {}) {
  const nextOrder = { ...order, status: nextStatus };
  if (timestampField) nextOrder[timestampField] = Date.now();
  db.exec('BEGIN IMMEDIATE;');
  try {
    const result = db.prepare(`UPDATE orders SET data=?
      WHERE id=? AND json_extract(data, '$.status')=?`)
      .run(JSON.stringify(nextOrder), order.id, expectedStatus);
    if (result.changes !== 1) {
      db.exec('ROLLBACK;');
      return null;
    }
    appendOrderEvent(order.id, actorUserId, actorType, nextStatus, expectedStatus, nextStatus, details);
    db.exec('COMMIT;');
    return nextOrder;
  } catch (error) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw error;
  }
}
function orderBelongsTo(orderId, user, guestHash = '') {
  const row = db.prepare('SELECT user_id, guest_token_hash FROM orders WHERE id=?').get(orderId);
  if (!row) return false;
  if (user?.role === 'admin') return true;
  if (user && row.user_id === user.id) return true;
  return !!guestHash && !!row.guest_token_hash && safeEqual(row.guest_token_hash, guestHash);
}
function getContactLinks() {
  const raw = db.prepare('SELECT value FROM settings WHERE key=?').get('contactLinks')?.value;
  try { return Array.isArray(JSON.parse(raw || '[]')) ? JSON.parse(raw || '[]') : []; }
  catch { return []; }
}
function cleanContactLinks(raw) {
  if (!Array.isArray(raw)) throw Object.assign(new Error('Список ссылок для связи должен быть массивом'), { status: 400 });
  if (raw.length > 12) throw Object.assign(new Error('Можно добавить не более 12 ссылок'), { status: 400 });
  const result = [];
  for (const item of raw) {
    const label = String(item?.label || '').trim().slice(0, 40);
    const urlValue = String(item?.url || '').trim().slice(0, 500);
    if (!label || !urlValue) continue;
    let parsed;
    try { parsed = new URL(urlValue); } catch { throw Object.assign(new Error(`Некорректная ссылка: ${label}`), { status: 400 }); }
    if (!['https:', 'http:', 'mailto:', 'tel:'].includes(parsed.protocol)) {
      throw Object.assign(new Error(`Недопустимый протокол ссылки: ${label}`), { status: 400 });
    }
    if (['https:', 'http:'].includes(parsed.protocol) && !parsed.hostname) {
      throw Object.assign(new Error(`В ссылке «${label}» отсутствует домен`), { status: 400 });
    }
    result.push({ label, url: urlValue });
  }
  return result;
}
function extractComment(inMsg) {
  const decoded = inMsg?.decoded_body || inMsg?.decodedBody || {};
  if (typeof decoded.comment === 'string') return decoded.comment.trim();
  if (typeof decoded.text === 'string') return decoded.text.trim();
  const mc = inMsg?.message_content || inMsg?.messageContent;
  if (mc?.decoded && typeof mc.decoded.comment === 'string') return mc.decoded.comment.trim();
  return '';
}
async function verifyTonOrder(order) {
  if (order.status === 'paid' || order.status === 'usdt_sent') return order;
  const tonAddress = getTonAddress();
  if (!validateWallet(tonAddress, 'TON')) throw Object.assign(new Error('В настройках сервера некорректный TON-адрес'), { status: 500 });
  const url = `https://tonapi.io/v2/blockchain/accounts/${encodeURIComponent(tonAddress)}/transactions?limit=100`;
  const response = await fetch(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(12000) });
  if (!response.ok) throw Object.assign(new Error(`TON API вернул ${response.status}`), { status: 502 });
  const data = await response.json();
  const txs = Array.isArray(data.transactions) ? data.transactions : (Array.isArray(data) ? data : []);
  const expectedNano = BigInt(Math.round(Number(order.tonAmount) * 1e9));
  const minTime = Math.floor(Number(order.createdAt) / 1000) - 30;
  for (const tx of txs) {
    const utime = Number(tx.utime || tx.now || 0);
    if (utime < minTime || tx.success !== true || tx.aborted === true || tx.emulated === true) continue;
    const inMsg = tx.in_msg || tx.inMsg;
    if (!inMsg || inMsg.bounced === true) continue;
    const ownerAddress = canonicalTonAddress(tonAddress), sourceAddress = canonicalTonAddress(inMsg.source || ''), destinationAddress = canonicalTonAddress(inMsg.destination || '');
    if (!ownerAddress || !sourceAddress || destinationAddress !== ownerAddress) continue;
    let value;
    try { value = BigInt(inMsg.value || inMsg.amount || 0); } catch { continue; }
    if (value !== expectedNano) continue;
    if (String(extractComment(inMsg)).trim().toUpperCase() !== String(order.memo).trim().toUpperCase()) continue;
    let hash;
    try { hash = normalizeDepositTxHash('TON', String(tx.hash || tx.transaction_id?.hash || '')); } catch { continue; }
    // Claim and order transition are one SQLite transaction. BEGIN IMMEDIATE serializes
    // concurrent verifiers; the unique hash prevents one chain transaction paying twice.
    db.exec('BEGIN IMMEDIATE;');
    try {
      const existingClaim = db.prepare('SELECT order_id FROM payment_transaction_claims WHERE tx_hash=?').get(hash);
      if (existingClaim) {
        db.exec('ROLLBACK;');
        if (existingClaim.order_id !== order.id) continue;
        return { ...(getOrder(order.id) || order), verifiedByServer: true };
      }
      const paidAt = Date.now();
      const nextOrder = { ...order, status: 'paid', paidAt, txHash: hash };
      const changed = db.prepare(`UPDATE orders SET data=?
        WHERE id=? AND json_extract(data, '$.status')='awaiting_payment'
          AND (json_extract(data, '$.txHash') IS NULL OR json_extract(data, '$.txHash')='')`)
        .run(JSON.stringify(nextOrder), order.id);
      if (changed.changes !== 1) {
        db.exec('ROLLBACK;');
        return { ...(getOrder(order.id) || order), verifiedByServer: true };
      }
      db.prepare('INSERT INTO payment_transaction_claims(tx_hash,order_id,created_at) VALUES(?,?,?)')
        .run(hash, order.id, paidAt);
      appendOrderEvent(order.id, null, 'system', 'paid', 'awaiting_payment', 'paid',
        { txHash: hash, verifiedBy: 'tonapi' }, paidAt);
      db.exec('COMMIT;');
      return { ...nextOrder, verifiedByServer: true };
    } catch (error) {
      try { db.exec('ROLLBACK;'); } catch {}
      if ((Number(error?.errcode) & 0xff) === 19) continue;
      throw error;
    }
  }
  return { ...order, verifiedByServer: true };
}

async function routeApi(req, res, url) {
  const method = req.method || 'GET';
  const pathname = url.pathname;
  checkRateLimit(req, 'api-global', 900, 60_000);
  validateIncomingBodyHeaders(req, API_MAX_BODY_BYTES);
  const user = getUser(req);

  // BERSERK_DEVICE_KEY_BINDING_V1: cookies alone are not sufficient to authenticate a browser.
  const deviceBindingBootstrapPaths = new Set(['/api/auth/login', '/api/auth/login/2fa', '/api/auth/register']);
  if (user && !deviceBindingBootstrapPaths.has(pathname)) {
    const rawRequestBody = await bmCaptureRawRequestBody(req);
    const actualBodyHash = crypto.createHash('sha256').update(rawRequestBody).digest('base64url');
    const actualContentType = String(req.headers['content-type'] || '').trim().toLowerCase();
    if (!user.device_public_key) return sendJson(res, 401, { error: 'Сессия не привязана к ключу исходного браузера. Выполните вход заново.' });
    let deviceProof = null;
    try { deviceProof = JSON.parse(String(req.headers['x-bm-device-proof'] || '')); } catch {}
    const proofTimestamp = Number(deviceProof?.timestamp);
    const proofNonce = String(deviceProof?.nonce || '');
    const proofSignature = String(deviceProof?.signature || '');
    const proofBodyHash = String(deviceProof?.bodyHash || '');
    const proofContentType = String(deviceProof?.contentType || '').trim().toLowerCase();
    if (deviceProof?.sessionId !== user.session_id || !Number.isSafeInteger(proofTimestamp) || Math.abs(Date.now() - proofTimestamp) > 90_000 || !/^[A-Za-z0-9_-]{20,64}$/.test(proofNonce) || !/^[A-Za-z0-9_-]{43}$/.test(proofBodyHash) || !/^[A-Za-z0-9_-]{80,100}$/.test(proofSignature) || proofBodyHash !== actualBodyHash || proofContentType !== actualContentType) {
      return sendJson(res, 401, { error: 'Этот браузер не подтвердил владение ключом сессии.' });
    }
    try {
      const publicKey = crypto.createPublicKey({ key: Buffer.from(user.device_public_key, 'base64url'), format: 'der', type: 'spki' });
      const signedData = Buffer.from([method, String(req.url || '/'), proofTimestamp, proofNonce, proofContentType, proofBodyHash].join(String.fromCharCode(10)), 'utf8');
      const signatureBytes = Buffer.from(proofSignature, 'base64url');
      const signatureValid = crypto.verify('sha256', signedData, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signatureBytes);
      if (!signatureValid) return sendJson(res, 401, { error: 'Подпись браузера недействительна. Выполните вход заново.' });
      const now = Date.now();
      db.prepare('DELETE FROM device_proof_nonces WHERE expires_at<=?').run(now);
      db.prepare('INSERT INTO device_proof_nonces(session_id,nonce,expires_at) VALUES(?,?,?)').run(user.session_id, proofNonce, now + 120_000);
    } catch (error) {
      if (String(error.message || '').includes('UNIQUE') || String(error.code || '').includes('CONSTRAINT')) return sendJson(res, 401, { error: 'Этот запрос уже использован. Повторите действие.' });
      return sendJson(res, 401, { error: 'Не удалось проверить ключ браузера. Выполните вход заново.' });
    }
  }

  // BERSERK_BROWSER_CLIENTS_V1: bm_client identifies a browser connection only.
  // Copying bm_session alone into another browser creates a separate connection record.
  if (user) {
    let browserClientToken = cookieValue(req, 'bm_client');
    if (!/^[A-Za-z0-9_-]{43}$/.test(browserClientToken)) {
      browserClientToken = crypto.randomBytes(32).toString('base64url');
      res.__bmSetCookies = [browserClientCookie(browserClientToken)];
    }
    const browserClientHash = hashToken(browserClientToken);
    const browserNow = Date.now();
    const details = sessionDetails(req);
    const knownClient = db.prepare('SELECT id FROM session_clients WHERE session_id=? AND client_hash=?')
      .get(user.session_id, browserClientHash);
    if (knownClient) {
      db.prepare('UPDATE session_clients SET last_seen_at=?, device_name=?, user_agent=?, ip_address=? WHERE id=? AND last_seen_at<?')
        .run(browserNow, details.deviceName, details.userAgent, details.ipAddress, knownClient.id, browserNow - 60_000);
    } else {
      db.prepare('INSERT INTO session_clients(id,session_id,user_id,client_hash,device_name,user_agent,ip_address,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?,?,?)')
        .run(details.id, user.session_id, user.id, browserClientHash, details.deviceName, details.userAgent, details.ipAddress, browserNow, browserNow);
    }
    req.bmClientHash = browserClientHash;
  }

  if (method !== 'GET' && req.headers.origin) {
    const proto = bmRequestProtocol(req);
    const expectedOrigin = `${proto}://${req.headers.host}`;
    if (req.headers.origin !== expectedOrigin) return sendJson(res, 403, { error: 'Запрос с другого источника запрещён' });
  }

  // A copied root-session cookie is not enough: every mutating request from any account's
  // root session must carry a fresh, path-bound WebAuthn assertion from its registered authenticator.
  const rootSession = Boolean(user && user.root_session_id && user.session_id === user.root_session_id);
  const mutatingMethod = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
  const passkeyBootstrapPaths = new Set(['/api/auth/logout', '/api/auth/passkeys/register-options', '/api/auth/passkeys/register-verify', '/api/auth/passkeys/recover', '/api/auth/security-notifications/read-all', '/api/auth/password-reset/request', '/api/auth/password-reset']);
  const rootPasskeyCount = rootSession && mutatingMethod && !passkeyBootstrapPaths.has(pathname)
    ? Number(db.prepare('SELECT COUNT(*) AS count FROM passkeys WHERE user_id=?').get(user.id).count) : 0;
  if (rootPasskeyCount > 0) {
    let proof;
    try { proof = JSON.parse(String(req.headers['x-bm-passkey-proof'] || '')); } catch { proof = null; }
    if (!proof || typeof proof.requestId !== 'string' || !proof.response) {
      return sendJson(res, 428, { error: 'Для этого действия требуется подтверждение Windows Hello или FIDO2.' });
    }
    const pending = db.prepare("SELECT request_id,user_id,session_id,purpose,challenge,method,path,expires_at FROM webauthn_challenges WHERE request_id=? AND user_id=? AND session_id=? AND purpose='root-proof'").get(proof.requestId, user.id, user.session_id);
    if (!pending || Number(pending.expires_at) <= Date.now() || pending.method !== method || pending.path !== pathname) {
      if (pending) db.prepare('DELETE FROM webauthn_challenges WHERE request_id=?').run(proof.requestId);
      return sendJson(res, 401, { error: 'Подтверждение устройства истекло или не соответствует действию. Повторите попытку.' });
    }
    const passkey = db.prepare('SELECT credential_id,public_key,counter,transports FROM passkeys WHERE user_id=? AND credential_id=?').get(user.id, String(proof.response.id || ''));
    if (!passkey) return sendJson(res, 401, { error: 'Ключ доступа не зарегистрирован для этого аккаунта.' });
    try {
      const verification = await verifyAuthenticationResponse({
        response: proof.response,
        expectedChallenge: pending.challenge,
        expectedOrigin: WEBAUTHN_ORIGIN,
        expectedRPID: WEBAUTHN_RP_ID,
        requireUserVerification: true,
        credential: { id: passkey.credential_id, publicKey: new Uint8Array(passkey.public_key), counter: Number(passkey.counter), transports: JSON.parse(passkey.transports || '[]') }
      });
      if (!verification.verified) throw new Error('Passkey assertion was not verified');
      const now = Date.now();
      db.exec('BEGIN IMMEDIATE');
      try {
        const consumed = db.prepare('DELETE FROM webauthn_challenges WHERE request_id=? AND expires_at>?').run(pending.request_id, now);
        if (!consumed.changes) throw new Error('WebAuthn challenge already used');
        db.prepare('UPDATE passkeys SET counter=?,last_used_at=? WHERE credential_id=? AND user_id=?')
          .run(verification.authenticationInfo.newCounter, now, passkey.credential_id, user.id);
        db.exec('COMMIT');
      } catch (error) { db.exec('ROLLBACK'); throw error; }
      logSecurityEvent(req, user.id, 'root_action_passkey_verified', { method, path: pathname, credentialId: passkey.credential_id.slice(0, 18) });
    } catch (error) {
      db.prepare('DELETE FROM webauthn_challenges WHERE request_id=?').run(pending.request_id);
      logSecurityEvent(req, user.id, 'root_action_passkey_failed', { method, path: pathname });
      return sendJson(res, 401, { error: 'Не удалось подтвердить ключ доступа. Повторите попытку.' });
    }
  }

  if (pathname === '/api/health' && method === 'GET') return sendJson(res, 200, { ok: true, database: 'sqlite' });

  if (pathname === '/api/auth/me' && method === 'GET') return sendJson(res, 200, { user: publicUser(user) });

  if (pathname === '/api/auth/deposit-instructions' && method === 'GET') {
    requireAuth(user);
    checkRateLimit(req, 'deposit-instructions-read', 30, 60_000);
    const row = db.prepare('SELECT deposit_instructions_dismissed_at FROM users WHERE id=?').get(user.id);
    return sendJson(res, 200, { dismissed: Boolean(row?.deposit_instructions_dismissed_at) });
  }
  if (pathname === '/api/auth/deposit-instructions/dismiss' && method === 'POST') {
    requireAuth(user);
    checkRateLimit(req, 'deposit-instructions-dismiss', 10, 60_000);
    db.prepare('UPDATE users SET deposit_instructions_dismissed_at=COALESCE(deposit_instructions_dismissed_at, ?) WHERE id=?')
      .run(Date.now(), user.id);
    return sendJson(res, 200, { ok: true, dismissed: true });
  }

  // BERSERK_DEPOSITS_V2: request creation, chain-specific verification, and atomic balance crediting.
  if (pathname === '/api/deposits' && method === 'GET') {
    requireAuth(user);
    checkRateLimit(req, 'deposits-list', 30, 60_000);
    const requestedLimit = Number(url.searchParams.get('limit') || 50);
    const limit = Number.isSafeInteger(requestedLimit) ? Math.min(100, Math.max(1, requestedLimit)) : 50;
    let cursor = null;
    try { cursor = url.searchParams.get('before') ? JSON.parse(url.searchParams.get('before')) : null; } catch {}
    const cursorValid = cursor && Number.isSafeInteger(Number(cursor.createdAt)) && typeof cursor.id === 'string';
    const clauses = ['user_id=?'];
    const params = [user.id];
    const from = Number(url.searchParams.get('from'));
    const to = Number(url.searchParams.get('to'));
    if (Number.isSafeInteger(from) && from > 0) { clauses.push('created_at>=?'); params.push(from); }
    if (Number.isSafeInteger(to) && to > 0) { clauses.push('created_at<?'); params.push(to); }
    const states = [...new Set(url.searchParams.getAll('state'))].filter(x => ['successful','processing','rejected'].includes(x));
    const statusValues = states.flatMap(x => x === 'successful' ? ['verified'] : x === 'processing' ? ['awaiting_payment','pending_verification'] : ['rejected']);
    if (states.length) { clauses.push('status IN (' + statusValues.map(() => '?').join(',') + ')'); params.push(...statusValues); }
    const networks = [...new Set(url.searchParams.getAll('network'))].filter(x => DEPOSIT_NETWORKS.includes(x));
    if (networks.length) { clauses.push('network IN (' + networks.map(() => '?').join(',') + ')'); params.push(...networks); }
    if (cursorValid) { clauses.push('(created_at<? OR (created_at=? AND id<?))'); params.push(Number(cursor.createdAt), Number(cursor.createdAt), cursor.id); }
    const rows = db.prepare(`SELECT id,network,asset,wallet_address AS address,amount,COALESCE(payment_amount,amount) AS paymentAmount,memo,status,tx_hash AS txHash,created_at AS createdAt,submitted_at AS submittedAt
      FROM deposit_requests WHERE ${clauses.join(' AND ')} ORDER BY created_at DESC,id DESC LIMIT ?`).all(...params, limit);
    const balances = db.prepare('SELECT asset,amount_atomic AS amountAtomic,updated_at AS updatedAt FROM account_balances WHERE user_id=? ORDER BY asset').all(user.id);
    const last = rows[rows.length - 1];
    return sendJson(res, 200, { deposits: rows, balances, nextBefore: rows.length === limit && last ? { createdAt: last.createdAt, id: last.id } : null });
  }
  if (pathname === '/api/deposits' && method === 'POST') {
    requireAuth(user);
    checkRateLimit(req, 'deposits-create', 8, 60_000);
    const body = await readBody(req, 4000);
    const network = String(body.network || '').trim().toUpperCase();
    const asset = String(body.asset || '').trim().toUpperCase();
    const amount = String(body.amount ?? '').trim();
    if (!DEPOSIT_NETWORKS.includes(network) || !DEPOSIT_ASSETS.includes(asset)) return sendJson(res, 400, { error: 'Выберите поддерживаемую сеть и актив' });
    if (!/^(?:0|[1-9][0-9]{0,11})(?:[.][0-9]{1,18})?$/.test(amount) || !/[1-9]/.test(amount)) return sendJson(res, 400, { error: 'Укажите корректную сумму' });
    const wallet = getDepositWallets().find(item => item.enabled && item.network === network && item.asset === asset);
    if (!wallet) return sendJson(res, 400, { error: 'Пополнение этим активом в выбранной сети сейчас недоступно' });
    if (!isValidDepositWalletConfig(network, asset, wallet)) {
      return sendJson(res, 400, { error: 'Для этой сети не настроены корректные адрес получателя, token contract / mint и decimals' });
    }
    let paymentAmount, id, memo, requestedAmount, createdAt;
    try {
      db.exec('BEGIN IMMEDIATE');
      paymentAmount = createUniqueDepositPaymentAmount(network, asset, wallet.address, amount, wallet.decimals ?? null);
      id = 'DEP-' + crypto.randomBytes(10).toString('hex').toUpperCase();
      memo = ['TON','SOL'].includes(network) ? 'BM-' + crypto.randomBytes(9).toString('hex').toUpperCase() : null;
      requestedAmount = memo ? paymentAmount : amount;
      createdAt = Date.now();
      db.prepare("INSERT INTO deposit_requests(id,user_id,network,asset,wallet_address,amount,payment_amount,memo,status,created_at,token_address,asset_decimals) VALUES(?,?,?,?,?,?,?,?,'awaiting_payment',?,?,?)").run(id, user.id, network, asset, wallet.address, requestedAmount, paymentAmount, memo, createdAt, wallet.tokenAddress || null, wallet.decimals ?? depositAssetDecimals(network, asset));
      db.exec('COMMIT');
    } catch (error) {
      try { db.exec('ROLLBACK'); } catch {}
      if ((Number(error?.errcode) & 0xff) === 19) return sendJson(res, 409, { error: 'Эта сумма уже занята другой заявкой. Повторите создание пополнения.' });
      return sendJson(res, error.status || 400, { error: error.message || 'Не удалось создать заявку на пополнение' });
    }
    logSecurityEvent(req, user.id, 'deposit_request_created', { depositId: id, network, asset });
    return sendJson(res, 201, { deposit: { id, network, asset, address: wallet.address, amount: requestedAmount, paymentAmount, memo, status: 'awaiting_payment', createdAt },
      verification: 'Транзакция не проверена. Баланс не пополнен.' });
  }
  const depositTxMatch = pathname.match(new RegExp('^/api/deposits/([A-Za-z0-9-]+)/transaction$'));
  if (depositTxMatch && method === 'POST') {
    requireAuth(user);
    checkRateLimit(req, 'deposit-submit-tx', 6, 60_000);
    const body = await readBody(req, 4000);
    const submittedHash = String(body.txHash || '').trim();
    const deposit = db.prepare('SELECT id,network,status,tx_hash FROM deposit_requests WHERE id=? AND user_id=?').get(depositTxMatch[1], user.id);
    if (!deposit) return sendJson(res, 404, { error: 'Заявка не найдена' });
    let txHash;
    try { txHash = normalizeDepositTxHash(deposit.network, submittedHash); }
    catch (error) { return sendJson(res, error.status || 400, { error: error.message || 'Проверьте хэш транзакции' }); }
    if (deposit.status !== 'awaiting_payment') return sendJson(res, 409, { error: 'Для этой заявки хэш уже отправлен или заявка закрыта' });
    try {
      const result = db.prepare(`UPDATE deposit_requests SET tx_hash=?,status='pending_verification',submitted_at=?
        WHERE id=? AND user_id=? AND status='awaiting_payment' AND tx_hash IS NULL`).run(txHash, Date.now(), deposit.id, user.id);
      if (Number(result.changes) !== 1) return sendJson(res, 409, { error: 'Заявка уже была обновлена' });
    } catch (error) {
      if ((Number(error?.errcode) & 0xff) === 19) return sendJson(res, 409, { error: 'Этот хэш уже использован в другой заявке' });
      throw error;
    }
    logSecurityEvent(req, user.id, 'deposit_tx_submitted', { depositId: deposit.id, network: deposit.network });
    if ((deposit.network === 'TON' && ['TON','GRAM','USDT','USDC'].includes(deposit.asset)) || (deposit.network === 'SOL' && ['SOL','USDT','USDC'].includes(deposit.asset)) || (['ETH','BNB','BASE'].includes(deposit.network) && ['ETH','BNB','USDT','USDC'].includes(deposit.asset)) || (deposit.network === 'TRX' && ['TRX','USDT','USDC'].includes(deposit.asset))) {
      try {
        const verification = deposit.network === 'TRX' ? await verifyTronDeposit(deposit.id, user.id)
          : ['ETH','BNB','BASE'].includes(deposit.network) ? await verifyEvmDeposit(deposit.id, user.id)
            : deposit.network === 'SOL' ? await verifySolanaDeposit(deposit.id, user.id)
              : ['GRAM','TON'].includes(deposit.asset) ? await verifyTonNativeDeposit(deposit.id, user.id) : await verifyTonJettonDeposit(deposit.id, user.id);
        return sendJson(res, verification.verified ? 200 : 202, { ok: true, ...verification });
      } catch (error) {
        return sendJson(res, 202, { ok: true, status: 'pending_verification', credited: false,
          message: 'Хэш сохранён, но проверить сеть сейчас не удалось. Зачисления пока нет; повторите проверку позже.' });
      }
    }
    return sendJson(res, 202, { ok: true, status: 'pending_verification', credited: false,
      message: 'Хэш сохранён. Автопроверка этой сети и актива ещё не подключена; баланс не изменён.' });
  }
  const depositVerifyMatch = pathname.match(/^\/api\/deposits\/([A-Za-z0-9-]+)\/verify$/);
  if (depositVerifyMatch && method === 'POST') {
    requireAuth(user);
    checkRateLimit(req, 'deposit-verify', 5, 60_000);
    try {
      const depositForVerify = db.prepare('SELECT network,asset FROM deposit_requests WHERE id=? AND user_id=?').get(depositVerifyMatch[1], user.id);
      if (!depositForVerify) return sendJson(res, 404, { error: 'Заявка не найдена' });
      const verification = depositForVerify.network === 'TON' && ['GRAM','TON'].includes(depositForVerify.asset)
        ? await verifyTonNativeDeposit(depositVerifyMatch[1], user.id)
        : depositForVerify.network === 'TON' && ['USDT','USDC'].includes(depositForVerify.asset)
          ? await verifyTonJettonDeposit(depositVerifyMatch[1], user.id)
          : depositForVerify.network === 'SOL' && ['SOL','USDT','USDC'].includes(depositForVerify.asset)
            ? await verifySolanaDeposit(depositVerifyMatch[1], user.id)
            : ['ETH','BNB','BASE'].includes(depositForVerify.network) && ['ETH','BNB','USDT','USDC'].includes(depositForVerify.asset)
              ? await verifyEvmDeposit(depositVerifyMatch[1], user.id)
              : depositForVerify.network === 'TRX' && ['TRX','USDT','USDC'].includes(depositForVerify.asset)
                ? await verifyTronDeposit(depositVerifyMatch[1], user.id)
                : { verified: false, credited: false, status: 'pending_verification', message: 'Автопроверка этой сети и актива ещё не подключена.' };
      return sendJson(res, verification.verified ? 200 : 202, { ok: true, ...verification });
    } catch (error) {
      return sendJson(res, error.status || 502, { error: error.message || 'Не удалось проверить транзакцию' });
    }
  }

  // BERSERK_EMAIL_CHANGE_V1: the current address remains active until the target mailbox proves ownership.
  if (pathname === '/api/auth/email-change' && method === 'POST') {
    requireAuth(user);
    checkRateLimit(req, 'email-change', 4, 15 * 60_000);
    const body = await readBody(req, 8_000);
    const purpose = String(body.purpose || 'primary');
    if (!['primary','backup'].includes(purpose)) return sendJson(res, 400, { error: 'Неизвестный тип адреса.' });
    const targetEmail = String(body.email || '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(targetEmail) || targetEmail.length > 254) {
      return sendJson(res, 400, { error: 'Введите корректный email.' });
    }
    const account = db.prepare('SELECT email,backup_email,password_hash,totp_enabled FROM users WHERE id=?').get(user.id);
    if (!account || !verifyPassword(String(body.password || ''), account.password_hash)) {
      return sendJson(res, 401, { error: 'Неверный текущий пароль.' });
    }
    const baseUrl = validAppBaseUrl();
    if (!baseUrl || !mailConfigAvailable()) {
      return sendJson(res, 503, { error: 'Подтверждение email пока недоступно: владелец сайта ещё не настроил почтовый сервис и APP_BASE_URL.' });
    }
    if (Number(account.totp_enabled) === 1 && !consumeTotpOrRecoveryCode(user.id, body.totpCode)) {
      return sendJson(res, 401, { error: 'Требуется актуальный код 2FA или резервный код.' });
    }
    if (purpose === 'primary' && targetEmail === account.email.toLowerCase()) {
      return sendJson(res, 409, { error: 'Этот адрес уже является основным.' });
    }
    if (purpose === 'primary' && targetEmail === String(account.backup_email || '').toLowerCase()) return sendJson(res, 409, { error: 'Основной и резервный email должны отличаться.' });
    if (purpose === 'backup' && targetEmail === String(account.backup_email || '').toLowerCase()) {
      return sendJson(res, 409, { error: 'Этот адрес уже указан как резервный.' });
    }
    const primaryOwner = db.prepare('SELECT id FROM users WHERE LOWER(email)=? AND id<>?').get(targetEmail, user.id);
    const backupOwner = db.prepare('SELECT id FROM users WHERE LOWER(backup_email)=? AND id<>?').get(targetEmail, user.id);
    if (primaryOwner || backupOwner || (purpose === 'backup' && targetEmail === account.email.toLowerCase())) {
      return sendJson(res, 409, { error: 'Этот адрес уже используется другим аккаунтом или основным адресом.' });
    }
    const token = crypto.randomBytes(32).toString('base64url');
    const tokenHash = hashToken(token);
    const now = Date.now();
    const expiresAt = now + 30 * 60_000;
    db.prepare('DELETE FROM pending_email_changes WHERE expires_at<=?').run(now);
    db.prepare(`INSERT INTO pending_email_changes(user_id,purpose,target_email,token_hash,expires_at,created_at)
      VALUES(?,?,?,?,?,?) ON CONFLICT(user_id,purpose) DO UPDATE SET
      target_email=excluded.target_email,token_hash=excluded.token_hash,expires_at=excluded.expires_at,created_at=excluded.created_at`)
      .run(user.id, purpose, targetEmail, tokenHash, expiresAt, now);
    const verifyUrl = new URL('/api/auth/email/verify', baseUrl);
    verifyUrl.searchParams.set('token', token);
    const subject = purpose === 'primary' ? 'Подтверждение нового email — Berserk Market' : 'Подтверждение резервного email — Berserk Market';
    const message = [
      'Здравствуйте!',
      '',
      purpose === 'primary' ? 'Вы запросили смену основного адреса Berserk Market.' : 'Вы запросили добавление или смену резервного адреса Berserk Market.',
      'Чтобы подтвердить владение этим адресом, откройте ссылку:',
      verifyUrl.toString(),
      '',
      'Ссылка действует 30 минут и может быть использована один раз.',
      'Если вы не запрашивали это действие, просто проигнорируйте письмо.'
    ].join('\n');
    try {
      await sendTransactionalEmail({ to: targetEmail, subject, text: message });
    } catch (error) {
      db.prepare('DELETE FROM pending_email_changes WHERE user_id=? AND purpose=? AND token_hash=?').run(user.id, purpose, tokenHash);
      console.error('email verification delivery failed:', error.code || error.message);
      return sendJson(res, 503, { error: error.code === 'MAIL_NOT_CONFIGURED' ? 'Почтовый сервис не настроен.' : 'Не удалось отправить письмо подтверждения. Адрес не изменён.' });
    }
    logSecurityEvent(req, user.id, 'email_change_requested', { purpose });
    createSecurityNotification(user.id, 'email_change_requested', 'Запрошено изменение email', 'На новый адрес отправлена ссылка подтверждения. Текущий адрес пока не изменён.', { purpose });
    return sendJson(res, 200, { ok: true, expiresAt, message: 'Письмо подтверждения отправлено. Текущий адрес останется активным до подтверждения.' });
  }

  if (pathname === '/api/auth/email/verify' && (method === 'GET' || method === 'POST')) {
    const body = method === 'POST' ? await readFormBody(req, 8_000) : {};
    const token = String(method === 'POST' ? body.token || '' : url.searchParams.get('token') || '');
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return emailVerificationPage(res, 400, 'Ссылка некорректна', 'Проверьте ссылку из письма или запросите новую.');
    const now = Date.now();
    const pending = db.prepare('SELECT p.user_id,p.purpose,p.target_email,p.token_hash,p.expires_at,u.email AS old_email,u.backup_email AS old_backup_email FROM pending_email_changes p JOIN users u ON u.id=p.user_id WHERE p.token_hash=? AND p.expires_at>?')
      .get(hashToken(token), now);
    if (!pending) return emailVerificationPage(res, 410, 'Ссылка недействительна', 'Ссылка уже использована, истекла или была заменена новым запросом.');
    // Mail security scanners often prefetch links. A GET only displays a confirmation form;
    // the one-time token is consumed only after the user explicitly submits the form.
    if (method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store, max-age=0', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff' });
      return res.end('<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Подтверждение email</title><body style="font:16px system-ui;max-width:560px;margin:12vh auto;padding:24px;background:#111827;color:#f9fafb"><h1>Подтвердить email?</h1><p>Нажмите кнопку, чтобы подтвердить новый адрес Berserk Market. Если вы не запрашивали изменение, просто закройте страницу.</p><form method="post" action="/api/auth/email/verify"><input type="hidden" name="token" value="' + token + '"><button style="padding:12px 18px;border:0;border-radius:8px;background:#60a5fa;color:#111827;font-weight:700;cursor:pointer">Подтвердить адрес</button></form></body></html>');
    }
    try {
      db.exec('BEGIN IMMEDIATE');
      const consumed = db.prepare('DELETE FROM pending_email_changes WHERE token_hash=? AND expires_at>?').run(pending.token_hash, now);
      if (!consumed.changes) throw new Error('EMAIL_TOKEN_ALREADY_USED');
      if (pending.purpose === 'primary') {
        db.prepare('UPDATE users SET email=?,email_verified_at=?,email_changed_at=? WHERE id=?')
          .run(pending.target_email, now, now, pending.user_id);
      } else {
        db.prepare('UPDATE users SET backup_email=?,backup_email_verified_at=?,backup_email_changed_at=? WHERE id=?')
          .run(pending.target_email, now, now, pending.user_id);
      }
      db.exec('COMMIT');
    } catch (error) {
      try { db.exec('ROLLBACK'); } catch {}
      if (String(error.message).includes('UNIQUE') || String(error.code || '').includes('CONSTRAINT')) {
        return emailVerificationPage(res, 409, 'Адрес уже занят', 'Этот email уже используется другим аккаунтом. Текущий адрес не изменён.');
      }
      return emailVerificationPage(res, 409, 'Не удалось подтвердить адрес', 'Запрос уже обработан или больше не действителен. Попробуйте запросить новую ссылку.');
    }
    logSecurityEvent(req, pending.user_id, pending.purpose === 'primary' ? 'email_changed' : 'backup_email_verified', { purpose: pending.purpose });
    createSecurityNotification(pending.user_id, 'email_changed', 'Адрес электронной почты подтверждён', pending.purpose === 'primary' ? 'Основной email аккаунта изменён после подтверждения нового адреса.' : 'Резервный email подтверждён.', { purpose: pending.purpose });
    if (pending.purpose === 'primary' && pending.old_email) {
      try {
        await sendTransactionalEmail({
          to: pending.old_email,
          subject: 'Изменён основной email Berserk Market',
          text: 'Основной адрес вашего аккаунта Berserk Market был изменён после подтверждения нового адреса. Если это сделали не вы, немедленно войдите в аккаунт, завершите неизвестные сессии и смените пароль.'
        });
      } catch (error) { console.error('old email change alert failed:', error.code || error.message); }
    } else if (pending.purpose === 'backup' && pending.old_backup_email) {
      try {
        await sendTransactionalEmail({
          to: pending.old_backup_email,
          subject: 'Изменён резервный email Berserk Market',
          text: 'Резервный адрес вашего аккаунта Berserk Market был изменён после подтверждения нового адреса. Если это сделали не вы, войдите в аккаунт и проверьте настройки безопасности.'
        });
      } catch (error) { console.error('old backup email change alert failed:', error.code || error.message); }
    }
    return emailVerificationPage(res, 200, 'Email подтверждён', pending.purpose === 'primary' ? 'Новый основной адрес успешно установлен. Постоянный ID аккаунта, заказы и история сохранены.' : 'Резервный адрес успешно подтверждён.');
  }

  // BERSERK_PASSWORD_RECOVERY_V1: reset only a verified mailbox; keep 2FA enabled.
  if (pathname === '/api/auth/password-reset/request' && method === 'POST') {
    checkRateLimit(req, 'password-reset-request', 5, 15 * 60_000);
    const body = await readBody(req, 4_000);
    const email = String(body.email || '').trim().toLowerCase();
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254) {
      const account = db.prepare('SELECT id,email,email_verified_at FROM users WHERE email=?').get(email);
      const baseUrl = validAppBaseUrl();
      if (account && account.email_verified_at && baseUrl && mailConfigAvailable()) {
        const token = crypto.randomBytes(32).toString('base64url');
        const tokenHash = hashToken(token);
        const now = Date.now();
        db.prepare('DELETE FROM password_reset_tokens WHERE user_id=? OR expires_at<=?').run(account.id, now);
        db.prepare('INSERT INTO password_reset_tokens(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)')
          .run(tokenHash, account.id, now + 30 * 60_000, now);
        const resetUrl = new URL('/api/auth/password-reset', baseUrl);
        resetUrl.searchParams.set('token', token);
        void sendTransactionalEmail({
          to: account.email,
          subject: 'Восстановление доступа — Berserk Market',
          text: [
            'Вы запросили сброс пароля Berserk Market.',
            '',
            'Чтобы задать новый пароль, откройте ссылку:',
            resetUrl.toString(),
            '',
            'Ссылка действует 30 минут и используется один раз.',
            'После сброса все активные сессии будут завершены. Если включена 2FA, она останется включённой.',
            'Если вы не запрашивали сброс, проигнорируйте это письмо.'
          ].join('\n')
        }).then(() => {
          logSecurityEvent(req, account.id, 'password_reset_requested');
        }).catch(error => {
          db.prepare('DELETE FROM password_reset_tokens WHERE token_hash=?').run(tokenHash);
          console.error('password reset email delivery failed:', error.code || error.message);
        });
      }
    }
    // Always return the same response to avoid disclosing whether an account exists.
    return sendJson(res, 200, { ok: true, message: 'Если аккаунт с таким подтверждённым email существует и почта настроена, инструкция будет отправлена.' });
  }

  if (pathname === '/api/auth/password-reset' && (method === 'GET' || method === 'POST')) {
    const body = method === 'POST' ? await readFormBody(req, 8_000) : {};
    const token = String(method === 'POST' ? body.token || '' : url.searchParams.get('token') || '');
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return emailVerificationPage(res, 400, 'Ссылка некорректна', 'Проверьте ссылку из письма или запросите восстановление заново.');
    const tokenHash = hashToken(token);
    const now = Date.now();
    const pending = db.prepare('SELECT user_id FROM password_reset_tokens WHERE token_hash=? AND expires_at>?').get(tokenHash, now);
    if (!pending) return emailVerificationPage(res, 410, 'Ссылка недействительна', 'Ссылка уже использована, истекла или была заменена новым запросом.');
    if (method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store, max-age=0', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff' });
      return res.end('<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Новый пароль</title><body style="font:16px system-ui;max-width:560px;margin:12vh auto;padding:24px;background:#111827;color:#f9fafb"><h1>Задайте новый пароль</h1><p>Ссылка одноразовая. После сброса все активные сессии завершатся, а 2FA останется включённой.</p><form method="post" action="/api/auth/password-reset"><input type="hidden" name="token" value="' + token + '"><label>Новый пароль (12–200 символов)<br><input required minlength="12" maxlength="200" type="password" name="password" autocomplete="new-password" style="box-sizing:border-box;width:100%;padding:12px;margin:8px 0 14px"></label><label>Повторите пароль<br><input required minlength="12" maxlength="200" type="password" name="passwordConfirm" autocomplete="new-password" style="box-sizing:border-box;width:100%;padding:12px;margin:8px 0 14px"></label><button style="padding:12px 18px;border:0;border-radius:8px;background:#60a5fa;color:#111827;font-weight:700;cursor:pointer">Сменить пароль</button></form></body></html>');
    }
    const password = String(body.password || '');
    if (password.length < 12 || password.length > 200) return emailVerificationPage(res, 400, 'Пароль не подходит', 'Новый пароль должен содержать от 12 до 200 символов. Вернитесь назад и исправьте его.');
    if (password !== String(body.passwordConfirm || '')) return emailVerificationPage(res, 400, 'Пароли не совпадают', 'Повторите ввод нового пароля.');
    let account;
    try {
      db.exec('BEGIN IMMEDIATE');
      const current = db.prepare('SELECT t.user_id,u.email FROM password_reset_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.expires_at>?')
        .get(tokenHash, Date.now());
      if (!current) throw new Error('PASSWORD_RESET_TOKEN_INVALID');
      const consumed = db.prepare('DELETE FROM password_reset_tokens WHERE token_hash=? AND expires_at>?').run(tokenHash, Date.now());
      if (!consumed.changes) throw new Error('PASSWORD_RESET_TOKEN_INVALID');
      const updated = db.prepare('UPDATE users SET password_hash=?,password_changed_at=?,root_session_id=NULL WHERE id=?')
        .run(hashPassword(password), Date.now(), current.user_id);
      if (!updated.changes) throw new Error('PASSWORD_RESET_ACCOUNT_MISSING');
      db.prepare('UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL').run(Date.now(), current.user_id);
      db.prepare('DELETE FROM auth_challenges WHERE user_id=?').run(current.user_id);
      db.prepare('DELETE FROM webauthn_challenges WHERE user_id=?').run(current.user_id);
      db.prepare('DELETE FROM password_reset_tokens WHERE user_id=?').run(current.user_id);
      db.prepare('DELETE FROM pending_email_changes WHERE user_id=?').run(current.user_id);
      account = { id: current.user_id, email: current.email };
      db.exec('COMMIT');
    } catch (error) {
      try { db.exec('ROLLBACK'); } catch {}
      if (error.message === 'PASSWORD_RESET_TOKEN_INVALID') return emailVerificationPage(res, 410, 'Ссылка недействительна', 'Ссылка уже использована или истекла. Запросите новую.');
      return emailVerificationPage(res, 409, 'Не удалось сменить пароль', 'Аккаунт не изменён. Запросите новую ссылку и попробуйте ещё раз.');
    }
    logSecurityEvent(req, account.id, 'password_reset_completed', { sessionsRevoked: true, twoFactorPreserved: true });
    createSecurityNotification(account.id, 'password_reset_completed', 'Пароль восстановлен', 'Пароль изменён через подтверждённый email. Все прежние сессии завершены; 2FA не отключена.');
    try {
      await sendTransactionalEmail({
        to: account.email,
        subject: 'Пароль Berserk Market изменён',
        text: 'Пароль вашего аккаунта Berserk Market был изменён через процедуру восстановления. Все прежние сессии завершены, 2FA сохранена. Если это сделали не вы, немедленно обратитесь к владельцу сайта.'
      });
    } catch (error) { console.error('password reset alert failed:', error.code || error.message); }
    return emailVerificationPage(res, 200, 'Пароль изменён', 'Пароль успешно обновлён. Все прежние сессии завершены. Теперь можно войти с новым паролем; если была включена 2FA, она по-прежнему потребуется.');
  }

  // BERSERK_ACCOUNT_PROFILE_V1: profile fields are separate from immutable account identity.
  // BERSERK_ACCOUNT_DATA_EXPORT_V1: export only user-owned data; never expose credentials or token hashes.
  if (pathname === '/api/auth/export' && method === 'GET') {
    requireAuth(user);
    checkRateLimit(req, 'account-data-export', 3, 60 * 60_000);
    const account = db.prepare(`
      SELECT id,email,role,created_at,backup_email,backup_email_verified_at,
             display_name,bio,email_verified_at,password_changed_at,email_changed_at,
             backup_email_changed_at,login_locked,totp_enabled
      FROM users WHERE id=?
    `).get(user.id);
    if (!account) return sendJson(res, 404, { error: 'Аккаунт не найден.' });
    const orders = db.prepare('SELECT id,data,created_at FROM orders WHERE user_id=? ORDER BY created_at DESC').all(user.id)
      .map(row => {
        let orderData;
        try { orderData = JSON.parse(row.data); } catch { orderData = { rawDataUnavailable: true }; }
        return { id: row.id, createdAt: row.created_at, data: orderData };
      });
    const orderEvents = db.prepare(`
      SELECT e.order_id,e.actor_type,e.event_type,e.from_status,e.to_status,e.details,e.created_at
      FROM order_events e JOIN orders o ON o.id=e.order_id
      WHERE o.user_id=? ORDER BY e.created_at DESC,e.id DESC LIMIT 2000
    `).all(user.id).map(event => {
      let details = {};
      try { details = JSON.parse(event.details || '{}'); } catch {}
      return { orderId: event.order_id, actorType: event.actor_type, type: event.event_type,
        fromStatus: event.from_status, toStatus: event.to_status, details, createdAt: event.created_at };
    });
    const sessions = db.prepare(`
      SELECT id,device_name,user_agent,ip_address,created_at,last_seen_at,expires_at,revoked_at
      FROM sessions WHERE user_id=? ORDER BY created_at DESC
    `).all(user.id);
    const browserClients = db.prepare(`
      SELECT id,session_id,device_name,user_agent,ip_address,created_at,last_seen_at
      FROM session_clients WHERE user_id=? ORDER BY created_at DESC
    `).all(user.id);
    const securityEvents = db.prepare(`
      SELECT event_type,details,ip_hash,user_agent,created_at
      FROM security_events WHERE user_id=? ORDER BY created_at DESC LIMIT 500
    `).all(user.id).map(event => {
      let details = {};
      try { details = JSON.parse(event.details || '{}'); } catch {}
      return { type: event.event_type, details, ipFingerprint: event.ip_hash ? event.ip_hash.slice(0, 12) : '', userAgent: event.user_agent, createdAt: event.created_at };
    });
    const notifications = db.prepare(`
      SELECT notification_type,title,message,details,read_at,created_at
      FROM security_notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 500
    `).all(user.id).map(item => {
      let details = {};
      try { details = JSON.parse(item.details || '{}'); } catch {}
      return { type: item.notification_type, title: item.title, message: item.message, details, readAt: item.read_at, createdAt: item.created_at };
    });
    const passkeys = db.prepare('SELECT created_at,last_used_at,device_type,backed_up,transports FROM passkeys WHERE user_id=? ORDER BY created_at').all(user.id)
      .map(item => ({ createdAt: item.created_at, lastUsedAt: item.last_used_at, deviceType: item.device_type, backedUp: Boolean(item.backed_up), transports: (() => { try { return JSON.parse(item.transports || '[]'); } catch { return []; } })() }));
    const pendingEmailChanges = db.prepare('SELECT purpose,target_email,expires_at,created_at FROM pending_email_changes WHERE user_id=? ORDER BY created_at DESC').all(user.id);
    return sendJson(res, 200, {
      format: 'berserk-market-account-export',
      version: 1,
      generatedAt: Date.now(),
      account: {
        id: account.id, email: account.email, role: account.role, createdAt: account.created_at,
        backupEmail: account.backup_email || '', backupEmailVerifiedAt: account.backup_email_verified_at,
        displayName: account.display_name || '', bio: account.bio || '',
        emailVerifiedAt: account.email_verified_at, passwordChangedAt: account.password_changed_at,
        emailChangedAt: account.email_changed_at, backupEmailChangedAt: account.backup_email_changed_at,
        newLoginsLocked: Boolean(account.login_locked), twoFactorEnabled: Boolean(account.totp_enabled)
      },
      orders, orderEvents, sessions, browserClients, securityEvents, securityNotifications: notifications,
      passkeys, pendingEmailChanges,
      excludedForSecurity: ['password hashes', 'TOTP secrets', 'recovery-code hashes', 'passkey public keys', 'session and browser tokens', 'email-verification and password-reset tokens']
    });
  }

  if (pathname === '/api/auth/profile' && method === 'GET') {
    requireAuth(user);
    const profile = db.prepare('SELECT email,email_verified_at,backup_email,backup_email_verified_at,display_name,bio FROM users WHERE id=?').get(user.id);
    return sendJson(res, 200, {
      email: profile.email,
      backupEmail: profile.backup_email || '',
      backupEmailVerified: Boolean(profile.backup_email_verified_at),
      emailVerified: Boolean(profile.email_verified_at),
      pendingEmailChange: db.prepare('SELECT purpose,target_email,expires_at FROM pending_email_changes WHERE user_id=? AND expires_at>? ORDER BY created_at DESC LIMIT 2').all(user.id, Date.now()).map(item => ({ purpose: item.purpose, targetEmail: item.target_email, expiresAt: item.expires_at })),
      displayName: profile.display_name || '',
      bio: profile.bio || ''
    });
  }
  if (pathname === '/api/auth/profile' && method === 'PUT') {
    requireAuth(user);
    checkRateLimit(req, 'profile-update', 10, 60_000);
    const body = await readBody(req, 8_000);
    const displayName = String(body.displayName ?? '').normalize('NFC').replace(/[\x00-\x1f\x7f]/g, '').trim();
    const bio = String(body.bio ?? '').normalize('NFC').replace(/[\x00-\x1f\x7f]/g, '').trim();
    if (displayName.length > 32 || (displayName && displayName.length < 2)) {
      return sendJson(res, 400, { error: 'Имя профиля должно содержать от 2 до 32 символов или быть пустым.' });
    }
    if (bio.length > 240) return sendJson(res, 400, { error: 'Описание профиля не должно превышать 240 символов.' });
    const now = Date.now();
    const result = db.prepare('UPDATE users SET display_name=?,bio=? WHERE id=?')
      .run(displayName || null, bio || null, user.id);
    if (!result.changes) return sendJson(res, 404, { error: 'Аккаунт не найден.' });
    logSecurityEvent(req, user.id, 'profile_updated', { displayNameChanged: true, bioLength: bio.length });
    return sendJson(res, 200, { ok: true, displayName, bio, updatedAt: now });
  }

  if (pathname === '/api/auth/passkeys/status' && method === 'GET') {
    requireAuth(user);
    const row = db.prepare('SELECT totp_enabled FROM users WHERE id=?').get(user.id);
    const passkeys = db.prepare('SELECT credential_id,created_at,last_used_at,device_type,backed_up,transports FROM passkeys WHERE user_id=? ORDER BY created_at ASC').all(user.id);
    return sendJson(res, 200, { enabled: passkeys.length > 0, count: passkeys.length, totpEnabled: Number(row?.totp_enabled || 0) === 1, passkeys: passkeys.map((item, index) => ({ id: item.credential_id, label: `Ключ доступа ${index + 1}`, createdAt: item.created_at, lastUsedAt: item.last_used_at, deviceType: item.device_type, backedUp: Boolean(item.backed_up), transports: JSON.parse(item.transports || '[]') })), rootSession: Boolean(user.root_session_id && user.root_session_id === user.session_id) });
  }

  const passkeyRevokeMatch = pathname.match(/^\/api\/auth\/passkeys\/([^/]+)$/);
  if (passkeyRevokeMatch && method === 'DELETE') {
    requireAuth(user);
    if (!user.root_session_id || user.root_session_id !== user.session_id) return sendJson(res, 403, { error: 'Удалять ключи доступа можно только из исходной корневой сессии.' });
    let credentialId;
    try { credentialId = decodeURIComponent(passkeyRevokeMatch[1]); }
    catch { return sendJson(res, 400, { error: 'Некорректный идентификатор ключа доступа.' }); }
    if (!credentialId || credentialId.length > 2048) return sendJson(res, 400, { error: 'Некорректный идентификатор ключа доступа.' });
    db.exec('BEGIN IMMEDIATE');
    try {
      const owned = db.prepare('SELECT credential_id FROM passkeys WHERE user_id=? AND credential_id=?').get(user.id, credentialId);
      if (!owned) { db.exec('ROLLBACK'); return sendJson(res, 404, { error: 'Ключ доступа не найден.' }); }
      const count = Number(db.prepare('SELECT COUNT(*) AS count FROM passkeys WHERE user_id=?').get(user.id).count);
      if (count <= 1) { db.exec('ROLLBACK'); return sendJson(res, 409, { error: 'Нельзя удалить последний ключ. Для полной очистки используйте восстановление с паролем и 2FA.' }); }
      db.prepare('DELETE FROM passkeys WHERE user_id=? AND credential_id=?').run(user.id, credentialId);
      db.prepare('DELETE FROM webauthn_challenges WHERE user_id=?').run(user.id);
      db.exec('COMMIT');
    } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; }
    logSecurityEvent(req, user.id, 'passkey_revoked', { credentialId: credentialId.slice(0, 18) });
    createSecurityNotification(user.id, 'passkey_revoked', 'Ключ доступа удалён', 'Один из ключей Windows Hello / FIDO2 был удалён из аккаунта.', { credentialIdPrefix: credentialId.slice(0, 18) });
    return sendJson(res, 200, { ok: true, message: 'Ключ доступа удалён.' });
  }

  if (pathname === '/api/auth/passkeys/register-options' && method === 'POST') {
    requireAuth(user);
    if (!user.root_session_id || user.root_session_id !== user.session_id) return sendJson(res, 403, { error: 'Добавлять ключи доступа можно только из исходной корневой сессии.' });
    checkRateLimit(req, 'passkey-register', 5);
    const body = await readBody(req, 12_000);
    const account = db.prepare('SELECT email,password_hash,totp_enabled FROM users WHERE id=?').get(user.id);
    if (!account || !verifyPassword(String(body.password || ''), account.password_hash)) return sendJson(res, 401, { error: 'Введите правильный текущий пароль.' });
    if (Number(account.totp_enabled) === 1 && !consumeTotpOrRecoveryCode(user.id, body.totpCode)) return sendJson(res, 401, { error: 'Введите действующий код 2FA или резервный код.' });
    const existing = db.prepare('SELECT credential_id,transports FROM passkeys WHERE user_id=?').all(user.id);
    const options = await generateRegistrationOptions({
      rpName: 'Berserk Market', rpID: WEBAUTHN_RP_ID,
      userID: Buffer.from(String(user.id)), userName: account.email, userDisplayName: account.email,
      attestationType: 'none',
      excludeCredentials: existing.map(item => ({ id: item.credential_id, transports: JSON.parse(item.transports || '[]') })),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      supportedAlgorithmIDs: [-7, -257]
    });
    const requestId = crypto.randomUUID();
    const now = Date.now();
    db.prepare('DELETE FROM webauthn_challenges WHERE expires_at<=?').run(now);
    db.prepare('INSERT INTO webauthn_challenges(request_id,user_id,session_id,purpose,challenge,expires_at,created_at) VALUES(?,?,?,?,?,?,?)')
      .run(requestId, user.id, user.session_id, 'register', options.challenge, now + 5 * 60_000, now);
    return sendJson(res, 200, { requestId, options });
  }

  if (pathname === '/api/auth/passkeys/register-verify' && method === 'POST') {
    requireAuth(user);
    if (!user.root_session_id || user.root_session_id !== user.session_id) return sendJson(res, 403, { error: 'Завершить регистрацию ключа можно только из исходной корневой сессии.' });
    const body = await readBody(req, 32_000);
    const pending = db.prepare("SELECT * FROM webauthn_challenges WHERE request_id=? AND user_id=? AND session_id=? AND purpose='register'").get(String(body.requestId || ''), user.id, user.session_id);
    if (!pending || Number(pending.expires_at) <= Date.now()) return sendJson(res, 401, { error: 'Запрос регистрации ключа истёк. Начните заново.' });
    let verification;
    try {
      verification = await verifyRegistrationResponse({ response: body.response, expectedChallenge: pending.challenge, expectedOrigin: WEBAUTHN_ORIGIN, expectedRPID: WEBAUTHN_RP_ID, requireUserVerification: true, supportedAlgorithmIDs: [-7, -257] });
    } catch (error) {
      db.prepare('DELETE FROM webauthn_challenges WHERE request_id=?').run(pending.request_id);
      return sendJson(res, 400, { error: 'Не удалось проверить регистрацию ключа доступа.' });
    }
    if (!verification.verified || !verification.registrationInfo) return sendJson(res, 400, { error: 'Регистрация ключа не подтверждена.' });
    const info = verification.registrationInfo;
    const credential = info.credential;
    try {
      db.exec('BEGIN IMMEDIATE');
      db.prepare('INSERT INTO passkeys(credential_id,user_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES(?,?,?,?,?,?,?,?)')
        .run(credential.id, user.id, Buffer.from(credential.publicKey), Number(credential.counter || 0), JSON.stringify(credential.transports || []), info.credentialDeviceType || 'singleDevice', info.credentialBackedUp ? 1 : 0, Date.now());
      db.prepare('DELETE FROM webauthn_challenges WHERE request_id=?').run(pending.request_id);
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      if (String(error.message).includes('UNIQUE')) return sendJson(res, 409, { error: 'Этот ключ доступа уже зарегистрирован.' });
      throw error;
    }
    logSecurityEvent(req, user.id, 'passkey_registered', { deviceType: info.credentialDeviceType || 'singleDevice', backedUp: Boolean(info.credentialBackedUp) });
    createSecurityNotification(user.id, 'passkey_registered', 'Добавлен ключ доступа', 'В аккаунте зарегистрирован новый ключ Windows Hello / FIDO2.', { deviceType: info.credentialDeviceType || 'singleDevice', backedUp: Boolean(info.credentialBackedUp) });
    return sendJson(res, 201, { ok: true });
  }

  if (pathname === '/api/auth/passkeys/recover' && method === 'POST') {
    requireAuth(user);
    checkRateLimit(req, 'passkey-recovery', 3);
    if (!user.root_session_id || user.root_session_id !== user.session_id) {
      return sendJson(res, 403, { error: 'Восстановление ключа доступно только из исходной корневой сессии. Если она потеряна, потребуется восстановление владельцем базы данных.' });
    }
    const body = await readBody(req, 12_000);
    const password = String(body.password || '');
    const totpCode = String(body.totpCode || '');
    let recoveryResult = '';
    try {
      db.exec('BEGIN IMMEDIATE');
      const account = db.prepare('SELECT password_hash,totp_enabled FROM users WHERE id=?').get(user.id);
      if (!account || !verifyPassword(password, account.password_hash)) {
        db.exec('ROLLBACK');
        return sendJson(res, 401, { error: 'Неверный текущий пароль. Ключи доступа не изменены.' });
      }
      const existingPasskeyCount = Number(db.prepare('SELECT COUNT(*) AS count FROM passkeys WHERE user_id=?').get(user.id).count);
      if (existingPasskeyCount === 0) {
        db.exec('ROLLBACK');
        return sendJson(res, 409, { error: 'В аккаунте нет зарегистрированных ключей доступа для восстановления.' });
      }
      if (Number(account.totp_enabled) === 1) {
        recoveryResult = consumeTotpOrRecoveryCode(user.id, totpCode);
        if (!recoveryResult) {
          db.exec('ROLLBACK');
          return sendJson(res, 401, { error: 'Неверный код 2FA или резервный код. Ключи доступа не изменены.' });
        }
      } else {
        recoveryResult = 'password';
      }
      const now = Date.now();
      db.prepare('UPDATE sessions SET revoked_at=? WHERE user_id=? AND id<>? AND revoked_at IS NULL')
        .run(now, user.id, user.session_id);
      db.prepare('UPDATE users SET root_session_id=? WHERE id=?').run(user.session_id, user.id);
      const removed = db.prepare('DELETE FROM passkeys WHERE user_id=?').run(user.id);
      db.prepare('DELETE FROM webauthn_challenges WHERE user_id=?').run(user.id);
      db.exec('COMMIT');
      logSecurityEvent(req, user.id, 'passkeys_recovered', {
        removedPasskeys: Number(removed.changes || 0),
        revokedOtherSessions: true,
        proof: recoveryResult
      });
      createSecurityNotification(user.id, 'passkeys_recovered', 'Ключи доступа восстановлены', 'Все прежние ключи доступа удалены, остальные активные сессии завершены. Зарегистрируйте новый ключ.', { removedPasskeys: Number(removed.changes || 0), revokedOtherSessions: true });
      return sendJson(res, 200, {
        ok: true,
        removedPasskeys: Number(removed.changes || 0),
        message: 'Старые ключи удалены, остальные сессии завершены. Зарегистрируйте новый ключ доступа.'
      });
    } catch (error) {
      try { db.exec('ROLLBACK'); } catch {}
      throw error;
    }
  }

  if (pathname === '/api/auth/root-proof/options' && method === 'GET') {
    requireAuth(user);
    if (!user.root_session_id || user.root_session_id !== user.session_id) return sendJson(res, 403, { error: 'Подтверждение корневой сессии недоступно для этого устройства.' });
    const targetMethod = String(url.searchParams.get('method') || '').toUpperCase();
    const targetPath = String(url.searchParams.get('path') || '');
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(targetMethod) || !targetPath.startsWith('/api/') || targetPath === '/api/auth/root-proof/options' || passkeyBootstrapPaths.has(targetPath)) return sendJson(res, 400, { error: 'Некорректное защищённое действие.' });
    const passkeys = db.prepare('SELECT credential_id,transports FROM passkeys WHERE user_id=?').all(user.id);
    if (!passkeys.length) return sendJson(res, 200, { required: false });
    const options = await generateAuthenticationOptions({ rpID: WEBAUTHN_RP_ID, allowCredentials: passkeys.map(item => ({ id: item.credential_id, transports: JSON.parse(item.transports || '[]') })), userVerification: 'required' });
    const requestId = crypto.randomUUID(); const now = Date.now();
    db.prepare('DELETE FROM webauthn_challenges WHERE expires_at<=?').run(now);
    db.prepare('INSERT INTO webauthn_challenges(request_id,user_id,session_id,purpose,challenge,method,path,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)')
      .run(requestId, user.id, user.session_id, 'root-proof', options.challenge, targetMethod, targetPath, now + 90_000, now);
    return sendJson(res, 200, { requestId, options });
  }

    // BERSERK_SESSION_RENEWAL_V1: extend the same active session without resetting its security age.
  if (pathname === '/api/auth/session-renewal' && method === 'GET') {
    requireAuth(user);
    const row = db.prepare('SELECT created_at, expires_at FROM sessions WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?')
      .get(user.session_id, user.id, Date.now());
    if (!row) return sendJson(res, 401, { error: 'Текущая сессия завершена или истекла. Войдите заново.' });
    const now = Date.now();
    return sendJson(res, 200, {
      sessionCreatedAt: row.created_at,
      expiresAt: row.expires_at,
      remainingMs: Math.max(0, Number(row.expires_at) - now)
    });
  }
  if (pathname === '/api/auth/session-renewal' && method === 'POST') {
    requireAuth(user);
    checkRateLimit(req, 'session-renewal', 5);
    const body = await readBody(req, 16_000);
    const password = String(body.password || '');
    const credential = db.prepare('SELECT password_hash, totp_enabled FROM users WHERE id=?').get(user.id);
    if (!credential || !verifyPassword(password, credential.password_hash)) {
      return sendJson(res, 401, { error: 'Неверный текущий пароль. Сессия не продлена.' });
    }
    if (Number(credential.totp_enabled) === 1 && !consumeTotpOrRecoveryCode(user.id, body.totpCode)) {
      return sendJson(res, 401, { error: 'Для продления сессии требуется актуальный код 2FA или резервный код.' });
    }

    const oldToken = cookieValue(req, 'bm_session');
    if (!oldToken) return sendJson(res, 401, { error: 'Токен текущей сессии не найден. Войдите заново.' });
    const oldTokenHash = hashToken(oldToken);
    const newToken = crypto.randomBytes(32).toString('base64url');
    const newTokenHash = hashToken(newToken);
    const now = Date.now();
    const expiresAt = now + SESSION_DAYS * 86400000;

    // Rotate the bearer token in the existing row. Deliberately do NOT change created_at:
    // the two-hour and seven-day security restrictions continue from the original login.
    const result = db.prepare('UPDATE sessions SET token_hash=?, expires_at=?, last_seen_at=? WHERE id=? AND user_id=? AND token_hash=? AND revoked_at IS NULL AND expires_at>?')
      .run(newTokenHash, expiresAt, now, user.session_id, user.id, oldTokenHash, now);
    if (!result.changes) return sendJson(res, 409, { error: 'Сессия уже изменилась или истекла. Войдите заново.' });

    return sendJson(res, 200, { ok: true, expiresAt, sessionId: user.session_id }, {
      'Set-Cookie': sessionCookie(newToken, SESSION_DAYS * 86400)
    });
  }
  // BERSERK_TOTP_V1: setup is initiated from an already authenticated session; the secret is shown only once.
  if (pathname === '/api/auth/2fa/status' && method === 'GET') {
    requireAuth(user);
    const row = db.prepare('SELECT totp_enabled FROM users WHERE id=?').get(user.id);
    const remaining = db.prepare('SELECT COUNT(*) AS count FROM totp_recovery_codes WHERE user_id=?').get(user.id).count;
    return sendJson(res, 200, { enabled: Number(row?.totp_enabled || 0) === 1, recoveryCodesRemaining: Number(remaining) });
  }
  if (pathname === '/api/auth/2fa/setup' && method === 'POST') {
    requireAuth(user);
    checkRateLimit(req, 'totp-setup', 5);
    const body = await readBody(req, 16_000);
    const account = db.prepare('SELECT password_hash, totp_enabled FROM users WHERE id=?').get(user.id);
    if (!account || !verifyPassword(String(body.password || ''), account.password_hash)) {
      return sendJson(res, 401, { error: 'Неверный текущий пароль' });
    }
    if (Number(account.totp_enabled) === 1) return sendJson(res, 409, { error: '2FA уже включена. Сначала отключите её с подтверждением.' });
    const secret = base32Encode(crypto.randomBytes(20));
    const expiresAt = Date.now() + 10 * 60 * 1000;
    db.prepare('UPDATE users SET totp_pending_secret_enc=?, totp_pending_expires_at=? WHERE id=? AND totp_enabled=0')
      .run(encryptTotpSecret(secret), expiresAt, user.id);
    const label = encodeURIComponent(`Berserk Market:${user.email}`);
    const issuer = encodeURIComponent('Berserk Market');
    const otpauthUri = `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
    return sendJson(res, 200, { secret, otpauthUri, expiresAt, digits: 6, period: 30 });
  }
  if (pathname === '/api/auth/2fa/confirm' && method === 'POST') {
    requireAuth(user);
    checkRateLimit(req, 'totp-confirm', 8);
    const body = await readBody(req, 8_000);
    const pending = db.prepare('SELECT totp_pending_secret_enc, totp_pending_expires_at, totp_enabled FROM users WHERE id=?').get(user.id);
    if (!pending || Number(pending.totp_enabled) === 1 || !pending.totp_pending_secret_enc || Number(pending.totp_pending_expires_at) < Date.now()) {
      return sendJson(res, 409, { error: 'Настройка 2FA отсутствует или истекла. Начните её заново.' });
    }
    let secret;
    let counter;
    try {
      secret = decryptTotpSecret(pending.totp_pending_secret_enc);
      counter = matchingTotpCounter(base32Decode(secret), body.code, Date.now(), -1);
    } catch { counter = null; }
    if (counter == null) return sendJson(res, 400, { error: 'Неверный код. Проверьте время на телефоне и попробуйте снова.' });
    const recoveryCodes = Array.from({ length: 10 }, () => crypto.randomBytes(10).toString('hex').toUpperCase());
    db.exec('BEGIN IMMEDIATE');
    try {
      const update = db.prepare('UPDATE users SET totp_secret_enc=totp_pending_secret_enc, totp_pending_secret_enc=NULL, totp_pending_expires_at=NULL, totp_enabled=1, totp_last_counter=? WHERE id=? AND totp_enabled=0 AND totp_pending_secret_enc=?')
        .run(counter, user.id, pending.totp_pending_secret_enc);
      if (!update.changes) throw new Error('TOTP setup state changed; retry setup');
      db.prepare('DELETE FROM totp_recovery_codes WHERE user_id=?').run(user.id);
      const insert = db.prepare('INSERT INTO totp_recovery_codes(user_id,code_hash,created_at) VALUES(?,?,?)');
      for (const code of recoveryCodes) insert.run(user.id, hashToken(code), Date.now());
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
    logSecurityEvent(req, user.id, 'totp_enabled');
    createSecurityNotification(user.id, 'totp_enabled', 'Двухфакторная защита включена', 'Для входа и важных изменений теперь требуется дополнительный код 2FA. Сохраните резервные коды.');
    return sendJson(res, 200, { ok: true, enabled: true, recoveryCodes });
  }
  if (pathname === '/api/auth/2fa/disable' && method === 'POST') {
    requireAuth(user);
    requireSessionAge(user, 7 * 24 * 60 * 60 * 1000, 'Отключать 2FA можно через 7 дней после входа с этого устройства.');
    checkRateLimit(req, 'totp-disable', 5);
    const body = await readBody(req, 8_000);
    const account = db.prepare('SELECT password_hash, totp_enabled FROM users WHERE id=?').get(user.id);
    if (!account || Number(account.totp_enabled) !== 1) return sendJson(res, 409, { error: 'Двухфакторная аутентификация не включена.' });
    if (!verifyPassword(String(body.password || ''), account.password_hash)) return sendJson(res, 401, { error: 'Неверный текущий пароль' });
    if (!consumeTotpOrRecoveryCode(user.id, body.code)) return sendJson(res, 401, { error: 'Неверный код 2FA или резервный код' });
    db.prepare('UPDATE users SET totp_secret_enc=NULL, totp_pending_secret_enc=NULL, totp_pending_expires_at=NULL, totp_enabled=0, totp_last_counter=-1 WHERE id=?').run(user.id);
    db.prepare('DELETE FROM totp_recovery_codes WHERE user_id=?').run(user.id);
    logSecurityEvent(req, user.id, 'totp_disabled');
    createSecurityNotification(user.id, 'totp_disabled', 'Двухфакторная защита отключена', '2FA отключена. Если это сделали не вы, немедленно защитите аккаунт и завершите неизвестные сессии.');
    return sendJson(res, 200, { ok: true, enabled: false });
  }
  // BERSERK_LOGIN_LOCK_V1: block only future logins for this account; existing sessions remain active.
  if (pathname === '/api/auth/login-lock' && method === 'GET') {
    requireAuth(user);
    const row = db.prepare('SELECT login_locked FROM users WHERE id=?').get(user.id);
    return sendJson(res, 200, { loginLocked: Number(row?.login_locked || 0) === 1 });
  }
  if (pathname === '/api/auth/login-lock' && method === 'POST') {
    requireAuth(user);
    checkRateLimit(req, 'login-lock', 8);
    const body = await readBody(req, 16_000);
    if (typeof body.enabled !== 'boolean') return sendJson(res, 400, { error: 'Некорректное значение настройки входа' });
    const password = String(body.password || '');
    const row = db.prepare('SELECT password_hash, totp_enabled FROM users WHERE id=?').get(user.id);
    if (!row || !verifyPassword(password, row.password_hash)) {
      return sendJson(res, 401, { error: 'Неверный текущий пароль' });
    }
    if (Number(row.totp_enabled) === 1 && !consumeTotpOrRecoveryCode(user.id, body.totpCode)) {
      return sendJson(res, 401, { error: 'Для изменения настройки требуется актуальный код 2FA или резервный код.' });
    }
    db.prepare('UPDATE users SET login_locked=? WHERE id=?').run(body.enabled ? 1 : 0, user.id);
    const lockType = body.enabled ? 'login_lock_enabled' : 'login_lock_disabled';
    logSecurityEvent(req, user.id, lockType);
    createSecurityNotification(user.id, lockType, body.enabled ? 'Новые входы запрещены' : 'Новые входы разрешены', body.enabled ? 'Для аккаунта включён запрет новых входов. Уже открытые сессии продолжают работать.' : 'Для аккаунта снова разрешены новые входы.');
    return sendJson(res, 200, { ok: true, loginLocked: body.enabled });
  }
// BERSERK_SESSION_MANAGEMENT_V1: authenticated device/session management.
  // BERSERK_PASSWORD_CHANGE_V1: verify current credentials before changing the password.
  if (pathname === '/api/auth/password' && method === 'POST') {
    requireAuth(user);
    checkRateLimit(req, 'password-change', 5);
    const body = await readBody(req, 16_000);
    const currentPassword = String(body.currentPassword || '');
    const newPassword = String(body.newPassword || '');
    if (newPassword.length < 12 || newPassword.length > 200) {
      return sendJson(res, 400, { error: 'Новый пароль должен содержать от 12 до 200 символов.' });
    }
    if (newPassword === currentPassword) return sendJson(res, 400, { error: 'Новый пароль должен отличаться от текущего.' });
    if (typeof body.revokeOtherSessions !== 'boolean') return sendJson(res, 400, { error: 'Укажите, нужно ли завершить остальные сессии.' });
    const account = db.prepare('SELECT password_hash,totp_enabled,root_session_id FROM users WHERE id=?').get(user.id);
    if (!account || !verifyPassword(currentPassword, account.password_hash)) {
      logSecurityEvent(req, user.id, 'password_change_failed', { reason: 'current_password' });
      return sendJson(res, 401, { error: 'Неверный текущий пароль.' });
    }
    if (Number(account.totp_enabled) === 1 && !consumeTotpOrRecoveryCode(user.id, body.totpCode)) {
      logSecurityEvent(req, user.id, 'password_change_failed', { reason: 'two_factor' });
      return sendJson(res, 401, { error: 'Для смены пароля требуется действующий код 2FA или резервный код.' });
    }
    const now = Date.now();
    const nextHash = hashPassword(newPassword);
    db.exec('BEGIN IMMEDIATE');
    let revoked = 0;
    try {
      const updated = db.prepare('UPDATE users SET password_hash=?,password_changed_at=? WHERE id=? AND password_hash=?')
        .run(nextHash, now, user.id, account.password_hash);
      if (!updated.changes) throw new Error('PASSWORD_CHANGED_CONCURRENTLY');
      if (body.revokeOtherSessions) {
        db.prepare('UPDATE users SET root_session_id=NULL WHERE id=?').run(user.id);
        const result = db.prepare('UPDATE sessions SET revoked_at=? WHERE user_id=? AND id<>? AND revoked_at IS NULL AND expires_at>?')
          .run(now, user.id, user.session_id, now);
        revoked = result.changes;
        assignRootSessionIfMissing(user.id);
      }
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      if (error.message === 'PASSWORD_CHANGED_CONCURRENTLY') return sendJson(res, 409, { error: 'Пароль уже изменился в другой сессии. Обновите страницу и повторите попытку.' });
      throw error;
    }
    logSecurityEvent(req, user.id, 'password_changed', { otherSessionsRevoked: body.revokeOtherSessions, revokedSessionCount: revoked });
    createSecurityNotification(user.id, 'password_changed', 'Пароль аккаунта изменён',
      body.revokeOtherSessions
        ? 'Пароль изменён. Остальные активные сессии завершены; текущая сессия сохранена.'
        : 'Пароль изменён. Остальные активные сессии не затронуты.',
      { otherSessionsRevoked: body.revokeOtherSessions, revokedSessionCount: revoked });
    const root = db.prepare('SELECT root_session_id FROM users WHERE id=?').get(user.id);
    return sendJson(res, 200, { ok: true, revokedSessions: revoked, isRootSession: Boolean(root?.root_session_id && root.root_session_id === user.session_id) });
  }

  if (pathname === '/api/auth/security-notifications' && method === 'GET') {
    requireAuth(user);
    const notifications = db.prepare('SELECT id,notification_type,title,message,details,read_at,created_at FROM security_notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 30')
      .all(user.id).map(item => ({ id: item.id, type: item.notification_type, title: item.title, message: item.message,
        details: (() => { try { return JSON.parse(item.details); } catch { return {}; } })(), readAt: item.read_at, createdAt: item.created_at }));
    return sendJson(res, 200, { notifications, unreadCount: notifications.filter(item => !item.readAt).length });
  }
  const notificationReadMatch = pathname.match(/^\/api\/auth\/security-notifications\/(\d+)\/read$/);
  if (notificationReadMatch && method === 'POST') {
    requireAuth(user);
    const notificationId = Number(notificationReadMatch[1]);
    if (!Number.isSafeInteger(notificationId) || notificationId <= 0) return sendJson(res, 400, { error: 'Некорректный идентификатор предупреждения.' });
    const result = db.prepare('UPDATE security_notifications SET read_at=COALESCE(read_at,?) WHERE id=? AND user_id=?').run(Date.now(), notificationId, user.id);
    if (!result.changes) return sendJson(res, 404, { error: 'Предупреждение не найдено.' });
    return sendJson(res, 200, { ok: true });
  }
  if (pathname === '/api/auth/security-notifications/read-all' && method === 'POST') {
    requireAuth(user);
    const result = db.prepare('UPDATE security_notifications SET read_at=? WHERE user_id=? AND read_at IS NULL').run(Date.now(), user.id);
    return sendJson(res, 200, { ok: true, markedRead: result.changes });
  }
  if (pathname === '/api/auth/security-events' && method === 'GET') {
    requireAuth(user);
    const events = db.prepare('SELECT id,event_type,details,ip_hash,user_agent,created_at FROM security_events WHERE user_id=? ORDER BY created_at DESC LIMIT 50')
      .all(user.id).map(event => ({
        id: event.id,
        type: event.event_type,
        details: (() => { try { return JSON.parse(event.details); } catch { return {}; } })(),
        ipFingerprint: event.ip_hash ? event.ip_hash.slice(0, 12) : '',
        userAgent: event.user_agent,
        createdAt: event.created_at
      }));
    return sendJson(res, 200, { events });
  }
  if (pathname === '/api/auth/sessions' && method === 'GET') {
    requireAuth(user);
    const now = Date.now();
    const rows = db.prepare('SELECT id, device_name, user_agent, ip_address, created_at, last_seen_at, expires_at FROM sessions WHERE user_id=? AND revoked_at IS NULL AND expires_at>? ORDER BY COALESCE(last_seen_at, created_at) DESC')
      .all(user.id, now);
    const clientRows = db.prepare(`
      SELECT sc.id, sc.session_id, sc.device_name, sc.user_agent, sc.ip_address,
             sc.created_at, sc.last_seen_at, sc.client_hash
      FROM session_clients sc
      JOIN sessions s ON s.id=sc.session_id
      WHERE sc.user_id=? AND s.revoked_at IS NULL AND s.expires_at>?
      ORDER BY COALESCE(sc.last_seen_at, sc.created_at) DESC
    `).all(user.id, now);
    const clientsBySession = new Map();
    for (const client of clientRows) {
      if (!clientsBySession.has(client.session_id)) clientsBySession.set(client.session_id, []);
      clientsBySession.get(client.session_id).push({
        id: client.id,
        deviceName: client.device_name,
        userAgent: client.user_agent,
        ipAddress: client.ip_address,
        createdAt: client.created_at,
        lastSeenAt: client.last_seen_at,
        current: client.client_hash === req.bmClientHash
      });
    }
    const sessions = rows.map(row => ({
      id: row.id,
      deviceName: row.device_name,
      userAgent: row.user_agent,
      ipAddress: row.ip_address,
      createdAt: row.created_at,
      lastSeenAt: row.last_seen_at,
      expiresAt: row.expires_at,
      current: row.id === user.session_id,
      root: Boolean(user.root_session_id && row.id === user.root_session_id),
      clients: clientsBySession.get(row.id) || []
    }));
    return sendJson(res, 200, { currentSessionId: user.session_id, sessions });
  }

  if (pathname === '/api/auth/sessions/revoke-others' && method === 'POST') {
    requireSessionAge(user, 7 * 24 * 60 * 60 * 1000, 'Завершать остальные сессии можно через 7 дней после входа с этого устройства.');
    const result = db.prepare('UPDATE sessions SET revoked_at=? WHERE user_id=? AND id<>? AND revoked_at IS NULL')
      .run(Date.now(), user.id, user.session_id);
    return sendJson(res, 200, { ok: true, revoked: result.changes });
  }

  const sessionRevokeMatch = pathname.match(/^\/api\/auth\/sessions\/([0-9a-f-]{36})$/i);
  if (sessionRevokeMatch && method === 'DELETE') {
    requireAuth(user);
    const sessionId = sessionRevokeMatch[1];
    if (sessionId !== user.session_id) {
      requireSessionAge(user, 7 * 24 * 60 * 60 * 1000, 'Завершать другие сессии можно через 7 дней после входа с этого устройства.');
    } else if (Number(user.id) === OWNER_USER_ID) {
      const activeCount = db.prepare('SELECT COUNT(*) AS count FROM sessions WHERE user_id=? AND revoked_at IS NULL AND expires_at>?')
        .get(user.id, Date.now()).count;
      if (Number(activeCount) <= 1) {
        return sendJson(res, 409, { error: 'Нельзя завершить последнюю активную сессию владельца через список устройств. Сначала войдите на другом устройстве. Обычный выход из аккаунта остаётся доступен.' });
      }
    }
    const result = db.prepare('UPDATE sessions SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL')
      .run(Date.now(), sessionId, user.id);
    if (!result.changes) return sendJson(res, 404, { error: 'Сессия не найдена или уже завершена' });
    logSecurityEvent(req, user.id, 'session_revoked', { targetSessionId: sessionId, current: sessionId === user.session_id });
    const headers = sessionId === user.session_id ? { 'Set-Cookie': sessionCookie('', 0) } : {};
    return sendJson(res, 200, { ok: true }, headers);
  }

  if (pathname === '/api/auth/register' && method === 'POST') {
    checkRateLimit(req, 'register', 6);
    const body = await readBody(req, 16_000);
    const devicePublicKey = validateBrowserDevicePublicKey(body.devicePublicKey);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return sendJson(res, 400, { error: 'Введите корректный email' });
    if (password.length < 10 || password.length > 200) return sendJson(res, 400, { error: 'Пароль должен содержать минимум 10 символов' });
    if (!OWNER_USER_ID && OWNER_EMAIL && email === OWNER_EMAIL) {
      return sendJson(res, 403, { error: 'Аккаунт владельца уже создаётся сервером. Войдите с настроенными данными.' });
    }
    if (db.prepare('SELECT 1 FROM users WHERE LOWER(backup_email)=?').get(email)) return sendJson(res, 409, { error: 'Этот email уже указан как резервный адрес другого аккаунта.' });
    const role = 'customer';
    try {
      const result = db.prepare('INSERT INTO users(email,password_hash,role,created_at) VALUES(?,?,?,?)').run(email, hashPassword(password), role, Date.now());
      const token = crypto.randomBytes(32).toString('base64url');
      const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
      const expiresAt = Date.now() + SESSION_DAYS * 86400000;
      const details = sessionDetails(req);
      db.prepare('INSERT INTO sessions(id,token_hash,user_id,expires_at,created_at,device_name,user_agent,ip_address,last_seen_at,device_public_key,device_key_created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
        .run(details.id, tokenHash, Number(result.lastInsertRowid), expiresAt, Date.now(), details.deviceName, details.userAgent, details.ipAddress, Date.now(), devicePublicKey, Date.now());
      db.prepare('UPDATE users SET root_session_id=? WHERE id=? AND root_session_id IS NULL').run(details.id, Number(result.lastInsertRowid));
      const created = db.prepare('SELECT id,email,role,root_session_id FROM users WHERE id=?').get(Number(result.lastInsertRowid));
      created.session_id = details.id;
      linkGuestOrdersToUser(req, created.id);
      logSecurityEvent(req, created.id, 'account_registered');
      let emailVerificationSent = false;
      const verificationBaseUrl = validAppBaseUrl();
      if (verificationBaseUrl && mailConfigAvailable()) {
        const verificationToken = crypto.randomBytes(32).toString('base64url');
        const verificationHash = hashToken(verificationToken);
        const verificationNow = Date.now();
        db.prepare('INSERT INTO pending_email_changes(user_id,purpose,target_email,token_hash,expires_at,created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(user_id,purpose) DO UPDATE SET target_email=excluded.target_email,token_hash=excluded.token_hash,expires_at=excluded.expires_at,created_at=excluded.created_at')
          .run(created.id, 'primary', email, verificationHash, verificationNow + 30 * 60_000, verificationNow);
        const verificationUrl = new URL('/api/auth/email/verify', verificationBaseUrl);
        verificationUrl.searchParams.set('token', verificationToken);
        try {
          await sendTransactionalEmail({
            to: email,
            subject: 'Подтвердите email — Berserk Market',
            text: ['Добро пожаловать в Berserk Market!', '', 'Подтвердите адрес электронной почты, открыв ссылку:', verificationUrl.toString(), '', 'Ссылка действует 30 минут и используется один раз.'].join('\n')
          });
          emailVerificationSent = true;
        } catch (error) {
          db.prepare('DELETE FROM pending_email_changes WHERE user_id=? AND purpose=? AND token_hash=?').run(created.id, 'primary', verificationHash);
          console.error('registration email verification delivery failed:', error.code || error.message);
        }
      }
      return sendJson(res, 201, { user: publicUser(created), emailVerificationSent }, { 'Set-Cookie': sessionCookie(token, SESSION_DAYS * 86400) });
    } catch (e) {
      if (String(e.message).includes('UNIQUE')) return sendJson(res, 409, { error: 'Аккаунт с таким email уже существует' });
      throw e;
    }
  }
  if (pathname === '/api/auth/login' && method === 'POST') {
    checkRateLimit(req, 'login', 12);
    const body = await readBody(req, 16_000);
    const devicePublicKey = validateBrowserDevicePublicKey(body.devicePublicKey);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const row = db.prepare('SELECT id,email,password_hash,role,login_locked,totp_enabled,root_session_id FROM users WHERE email=?').get(email);
    if (!row || !verifyPassword(password, row.password_hash)) { logSecurityEvent(req, row?.id || null, 'login_failed', { stage: 'password' }); return sendJson(res, 401, { error: 'Неверный email или пароль' }); }
    if (Number(row.login_locked) === 1) { logSecurityEvent(req, row.id, 'login_blocked'); return sendJson(res, 403, { error: 'Новые входы в этот аккаунт запрещены. Используйте уже открытую сессию, чтобы изменить настройку.' }); }
    if (Number(row.totp_enabled) === 1) {
      db.prepare('DELETE FROM auth_challenges WHERE expires_at<=?').run(Date.now());
      const challengeToken = crypto.randomBytes(32).toString('base64url');
      db.prepare('INSERT INTO auth_challenges(token_hash,user_id,expires_at,attempts,created_at) VALUES(?,?,?,?,?)')
        .run(hashToken(challengeToken), row.id, Date.now() + 5 * 60 * 1000, 0, Date.now());
      return sendJson(res, 200, { twoFactorRequired: true, challengeToken, expiresIn: 300 });
    }
    const role = Number(row.id) === OWNER_USER_ID ? 'admin' : 'customer';
    if (row.role !== role) db.prepare('UPDATE users SET role=? WHERE id=?').run(role, row.id);
    const token = crypto.randomBytes(32).toString('base64url');
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const expiresAt = Date.now() + SESSION_DAYS * 86400000;
    const details = sessionDetails(req);
    db.prepare('INSERT INTO sessions(id,token_hash,user_id,expires_at,created_at,device_name,user_agent,ip_address,last_seen_at,device_public_key,device_key_created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
      .run(details.id, tokenHash, row.id, expiresAt, Date.now(), details.deviceName, details.userAgent, details.ipAddress, Date.now(), devicePublicKey, Date.now());
    row.root_session_id = assignRootSessionIfMissing(row.id);
    linkGuestOrdersToUser(req, row.id);
    inspectSuccessfulLogin(req, row.id);
    logSecurityEvent(req, row.id, 'login_succeeded');
    return sendJson(res, 200, { user: publicUser({ ...row, role, session_id: details.id }) }, { 'Set-Cookie': sessionCookie(token, SESSION_DAYS * 86400) });
  }
  if (pathname === '/api/auth/login/2fa' && method === 'POST') {
    checkRateLimit(req, 'login-2fa', 12);
    const body = await readBody(req, 8_000);
    const devicePublicKey = validateBrowserDevicePublicKey(body.devicePublicKey);
    const challengeToken = String(body.challengeToken || '');
    if (!/^[A-Za-z0-9_-]{40,64}$/.test(challengeToken)) return sendJson(res, 400, { error: 'Некорректный запрос подтверждения 2FA' });
    const challengeHash = hashToken(challengeToken);
    const challenge = db.prepare('SELECT user_id, expires_at, attempts FROM auth_challenges WHERE token_hash=?').get(challengeHash);
    if (!challenge || Number(challenge.expires_at) <= Date.now() || Number(challenge.attempts) >= 5) {
      db.prepare('DELETE FROM auth_challenges WHERE token_hash=?').run(challengeHash);
      return sendJson(res, 401, { error: 'Запрос подтверждения истёк. Войдите заново.' });
    }
    const attemptUpdate = db.prepare('UPDATE auth_challenges SET attempts=attempts+1 WHERE token_hash=? AND attempts<5 AND expires_at>?')
      .run(challengeHash, Date.now());
    if (!attemptUpdate.changes) return sendJson(res, 429, { error: 'Слишком много попыток. Войдите заново.' });
    const account = db.prepare('SELECT id,email,role,login_locked,totp_enabled,root_session_id FROM users WHERE id=?').get(challenge.user_id);
    if (!account || Number(account.totp_enabled) !== 1) {
      db.prepare('DELETE FROM auth_challenges WHERE token_hash=?').run(challengeHash);
      return sendJson(res, 401, { error: 'Подтверждение 2FA больше недоступно. Войдите заново.' });
    }
    if (Number(account.login_locked) === 1) {
      db.prepare('DELETE FROM auth_challenges WHERE token_hash=?').run(challengeHash);
      return sendJson(res, 403, { error: 'Новые входы в этот аккаунт запрещены.' });
    }
    if (!consumeTotpOrRecoveryCode(account.id, body.code)) {
      logSecurityEvent(req, account.id, 'login_failed_2fa', { stage: 'totp' });
      const current = db.prepare('SELECT attempts FROM auth_challenges WHERE token_hash=?').get(challengeHash);
      if (!current || Number(current.attempts) >= 5) db.prepare('DELETE FROM auth_challenges WHERE token_hash=?').run(challengeHash);
      return sendJson(res, 401, { error: 'Неверный код 2FA или резервный код.' });
    }
    db.prepare('DELETE FROM auth_challenges WHERE token_hash=?').run(challengeHash);
    const role = Number(account.id) === OWNER_USER_ID ? 'admin' : 'customer';
    if (account.role !== role) db.prepare('UPDATE users SET role=? WHERE id=?').run(role, account.id);
    const token = crypto.randomBytes(32).toString('base64url');
    const expiresAt = Date.now() + SESSION_DAYS * 86400000;
    const details = sessionDetails(req);
    db.prepare('INSERT INTO sessions(id,token_hash,user_id,expires_at,created_at,device_name,user_agent,ip_address,last_seen_at,device_public_key,device_key_created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
      .run(details.id, hashToken(token), account.id, expiresAt, Date.now(), details.deviceName, details.userAgent, details.ipAddress, Date.now(), devicePublicKey, Date.now());
    account.root_session_id = assignRootSessionIfMissing(account.id);
    linkGuestOrdersToUser(req, account.id);
    inspectSuccessfulLogin(req, account.id);
    logSecurityEvent(req, account.id, 'login_succeeded_2fa');
    return sendJson(res, 200, { user: publicUser({ ...account, role, session_id: details.id }) }, { 'Set-Cookie': sessionCookie(token, SESSION_DAYS * 86400) });
  }
  if (pathname === '/api/auth/logout' && method === 'POST') {
    const token = cookieValue(req, 'bm_session');
    if (token) db.prepare('UPDATE sessions SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL').run(Date.now(), hashToken(token));
    if (token) { const row = db.prepare('SELECT user_id FROM sessions WHERE token_hash=?').get(hashToken(token)); if (row) logSecurityEvent(req, row.user_id, 'logout'); }
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', 0) });
  }

  if (pathname === '/api/admin/deposits' && method === 'GET') {
    requireAdmin(user);
    checkRateLimit(req, 'admin-deposits-read', 30, 60_000);
    const requestedLimit = Number(url.searchParams.get('limit') || 50);
    const limit = Number.isSafeInteger(requestedLimit) ? Math.min(100, Math.max(1, requestedLimit)) : 50;
    let cursor = null;
    try { cursor = url.searchParams.get('before') ? JSON.parse(url.searchParams.get('before')) : null; } catch {}
    const cursorValid = cursor && Number.isSafeInteger(Number(cursor.createdAt)) && typeof cursor.id === 'string';
    const clauses = [];
    const params = [];
    const from = Number(url.searchParams.get('from'));
    const to = Number(url.searchParams.get('to'));
    if (Number.isSafeInteger(from) && from > 0) { clauses.push('d.created_at>=?'); params.push(from); }
    if (Number.isSafeInteger(to) && to > 0) { clauses.push('d.created_at<?'); params.push(to); }
    const states = [...new Set(url.searchParams.getAll('state'))].filter(x => ['successful','processing','rejected'].includes(x));
    const statusValues = states.flatMap(x => x === 'successful' ? ['verified'] : x === 'processing' ? ['awaiting_payment','pending_verification'] : ['rejected']);
    if (states.length) { clauses.push('d.status IN (' + statusValues.map(() => '?').join(',') + ')'); params.push(...statusValues); }
    const networks = [...new Set(url.searchParams.getAll('network'))].filter(x => DEPOSIT_NETWORKS.includes(x));
    if (networks.length) { clauses.push('d.network IN (' + networks.map(() => '?').join(',') + ')'); params.push(...networks); }
    if (cursorValid) { clauses.push('(d.created_at<? OR (d.created_at=? AND d.id<?))'); params.push(Number(cursor.createdAt), Number(cursor.createdAt), cursor.id); }
    const where = clauses.length ? ' WHERE ' + clauses.join(' AND ') : '';
    const rows = db.prepare(`SELECT d.id,d.user_id AS userId,u.email,d.network,d.asset,d.amount,d.payment_amount AS paymentAmount,
        d.wallet_address AS address,d.memo,d.status,d.tx_hash AS txHash,d.created_at AS createdAt,d.submitted_at AS submittedAt
      FROM deposit_requests d JOIN users u ON u.id=d.user_id${where}
      ORDER BY d.created_at DESC,d.id DESC LIMIT ?`).all(...params, limit);
    const last = rows[rows.length - 1];
    return sendJson(res, 200, { deposits: rows, nextBefore: rows.length === limit && last ? { createdAt: last.createdAt, id: last.id } : null });
  }

  if (pathname === '/api/admin/audit' && method === 'GET') {
    requireAdmin(user);
    checkRateLimit(req, 'admin-audit-read', 30, 60_000);
    const requestedLimit = Number(url.searchParams.get('limit') || 100);
    const limit = Number.isSafeInteger(requestedLimit) ? Math.min(200, Math.max(1, requestedLimit)) : 100;
    const beforeId = Number(url.searchParams.get('before') || 0);
    const rows = beforeId > 0
      ? db.prepare('SELECT id,actor_user_id,action,target_type,target_id,before_data,after_data,created_at FROM admin_audit_events WHERE id<? ORDER BY id DESC LIMIT ?').all(beforeId, limit)
      : db.prepare('SELECT id,actor_user_id,action,target_type,target_id,before_data,after_data,created_at FROM admin_audit_events ORDER BY id DESC LIMIT ?').all(limit);
    const events = rows.map(row => ({ ...row, before: JSON.parse(row.before_data), after: JSON.parse(row.after_data), before_data: undefined, after_data: undefined }));
    return sendJson(res, 200, { events, nextBefore: rows.length === limit ? rows[rows.length - 1].id : null });
  }

  if (pathname === '/api/admin/users' && method === 'GET') {
    requireAdmin(user);
    checkRateLimit(req, 'admin-users-read', 30, 60_000);
    const rows = db.prepare(`
      SELECT id,email,role,created_at,login_locked,totp_enabled,email_verified_at
      FROM users ORDER BY id DESC LIMIT 500
    `).all();
    return sendJson(res, 200, { users: rows.map(row => ({
      id: row.id, email: row.email, role: row.role, createdAt: row.created_at,
      loginLocked: Number(row.login_locked || 0) === 1,
      twoFactorEnabled: Number(row.totp_enabled || 0) === 1,
      emailVerified: Boolean(row.email_verified_at),
      protectedOwner: Number(row.id) === OWNER_USER_ID
    })) });
  }

  const adminUserMatch = pathname.match(/^\/api\/admin\/users\/(\d+)$/);
  if (adminUserMatch && method === 'PATCH') {
    requireAdmin(user);
    checkRateLimit(req, 'admin-user-update', 20, 60_000);
    const targetId = Number(adminUserMatch[1]);
    if (!Number.isSafeInteger(targetId) || targetId < 1) return sendJson(res, 400, { error: 'Некорректный ID аккаунта' });
    if (targetId === OWNER_USER_ID) return sendJson(res, 403, { error: 'Главный аккаунт владельца защищён от изменений через панель' });
    if (targetId === Number(user.id)) return sendJson(res, 403, { error: 'Нельзя менять собственную роль или блокировать свой аккаунт отсюда' });
    const body = await readBody(req);
    if (Object.keys(body).length !== 1 || !Object.hasOwn(body, 'loginLocked')) {
      return sendJson(res, 400, { error: 'Через панель разрешено изменять только loginLocked. Роль владельца назначается при первоначальной настройке.' });
    }
    if (typeof body.loginLocked !== 'boolean') {
      return sendJson(res, 400, { error: 'loginLocked должен быть логическим значением' });
    }
    db.exec('BEGIN IMMEDIATE');
    try {
      const current = db.prepare('SELECT id,email,login_locked FROM users WHERE id=?').get(targetId);
      if (!current) { db.exec('ROLLBACK'); return sendJson(res, 404, { error: 'Аккаунт не найден' }); }
      const next = { loginLocked: body.loginLocked };
      db.prepare('UPDATE users SET login_locked=? WHERE id=?').run(next.loginLocked ? 1 : 0, targetId);
      recordAdminAudit(user.id, 'user_login_lock_updated', 'user', targetId,
        { loginLocked: Number(current.login_locked || 0) === 1 }, next);
      logSecurityEvent(req, targetId, 'admin_login_lock_updated', { actorUserId: user.id, loginLocked: next.loginLocked });
      db.exec('COMMIT');
      return sendJson(res, 200, { ok: true, user: { id: targetId, email: current.email, ...next } });
    } catch (error) {
      try { db.exec('ROLLBACK'); } catch {}
      throw error;
    }
  }

  if (pathname === '/api/products' && method === 'GET') return sendJson(res, 200, { products: listProducts(user?.role === 'admin') });
  if (pathname === '/api/products' && method === 'POST') {
    requireAdmin(user);
    const body = await readBody(req);
    const maxId = db.prepare('SELECT COALESCE(MAX(id),0) AS id FROM products').get().id;
    const product = cleanProduct(body.product, maxId + 1);
    db.exec('BEGIN IMMEDIATE');
    try {
      saveProduct(product);
      recordAdminAudit(user.id, 'product_created', 'product', product.id, {}, product);
      db.exec('COMMIT');
    } catch (error) { db.exec('ROLLBACK'); throw error; }
    return sendJson(res, 201, { product });
  }
  if (pathname === '/api/products/import' && method === 'PUT') {
    requireAdmin(user);
    const body = await readBody(req);
    if (!Array.isArray(body.products) || body.products.length > 500) return sendJson(res, 400, { error: 'Неверный список товаров' });
    const tx = db.prepare('INSERT INTO products(id,data,updated_at) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data,updated_at=excluded.updated_at');
    const now = Date.now();
    const changedIds = [];
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const raw of body.products) {
        const id = Number(raw.id);
        if (!Number.isSafeInteger(id) || id < 1) continue;
        const p = cleanProduct(raw, id);
        tx.run(id, JSON.stringify(p), now);
        changedIds.push(id);
      }
      recordAdminAudit(user.id, 'products_imported', 'product_batch', '', {}, { count: changedIds.length, productIds: changedIds.slice(0, 500) });
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    return sendJson(res, 200, { products: listProducts(true) });
  }
  const productMatch = pathname.match(/^\/api\/products\/(\d+)$/);
  if (productMatch && method === 'PUT') {
    requireAdmin(user);
    const id = Number(productMatch[1]);
    const previousProduct = getProduct(id);
    if (!previousProduct) return sendJson(res, 404, { error: 'Объявление не найдено' });
    const body = await readBody(req);
    const product = cleanProduct(body.product, id);
    db.exec('BEGIN IMMEDIATE');
    try {
      saveProduct(product);
      recordAdminAudit(user.id, 'product_updated', 'product', id, previousProduct, product);
      db.exec('COMMIT');
    } catch (error) { db.exec('ROLLBACK'); throw error; }
    return sendJson(res, 200, { product });
  }
  if (productMatch && method === 'DELETE') {
    requireAdmin(user);
    const id = Number(productMatch[1]);
    const previousProduct = getProduct(id);
    if (!previousProduct) return sendJson(res, 404, { error: 'Объявление не найдено' });
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('DELETE FROM products WHERE id=?').run(id);
      recordAdminAudit(user.id, 'product_deleted', 'product', id, previousProduct, {});
      db.exec('COMMIT');
    } catch (error) { db.exec('ROLLBACK'); throw error; }
    return sendJson(res, 200, { ok: true });
  }

  if (pathname === '/api/settings' && method === 'GET') return sendJson(res, 200, { tonAddress: getTonAddress(), contactLinks: getContactLinks(), depositWallets: user?.role === 'admin' ? getDepositWallets() : getDepositWallets().filter(wallet => wallet.enabled) });
  if (pathname === '/api/settings' && method === 'PUT') {
    requireAdmin(user);
    const body = await readBody(req, 32_000);
    const tonAddress = String(body.tonAddress || getTonAddress()).trim();
    if (!validateWallet(tonAddress, 'TON')) return sendJson(res, 400, { error: 'Некорректный TON-адрес' });
    const saveSetting = db.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value');
    const previousSettings = { tonAddress: getTonAddress(), contactLinks: getContactLinks() };
    let contactLinks = previousSettings.contactLinks;
    if (Object.hasOwn(body, 'contactLinks')) {
      try { contactLinks = cleanContactLinks(body.contactLinks); }
      catch (error) { return sendJson(res, error.status || 400, { error: error.message }); }
    }
    let depositWallets = getDepositWallets();
    if (Object.hasOwn(body, 'depositWallets')) {
      try { depositWallets = cleanDepositWallets(body.depositWallets); }
      catch (error) { return sendJson(res, error.status || 400, { error: error.message }); }
    }
    const updatedSettings = { tonAddress, contactLinks, depositWallets };
    const previousAuditSettings = { ...previousSettings, depositWallets: getDepositWallets() };
    db.exec('BEGIN IMMEDIATE');
    try {
      saveSetting.run('tonAddress', tonAddress);
      if (Object.hasOwn(body, 'contactLinks')) saveSetting.run('contactLinks', JSON.stringify(contactLinks));
      if (Object.hasOwn(body, 'depositWallets')) saveSetting.run('depositWallets', JSON.stringify(depositWallets));
      recordAdminAudit(user.id, 'settings_updated', 'site_settings', 'global', previousAuditSettings, updatedSettings);
      db.exec('COMMIT');
    } catch (error) { db.exec('ROLLBACK'); throw error; }
    return sendJson(res, 200, updatedSettings);
  }

  if (pathname === '/api/orders' && method === 'GET') {
    const guestHash = guestTokenHash(req);
    let rows;
    if (user?.role === 'admin') {
      rows = db.prepare('SELECT o.id,o.data,o.user_id,u.email AS buyer_email FROM orders o LEFT JOIN users u ON u.id=o.user_id ORDER BY o.created_at DESC').all();
    } else if (user) {
      rows = guestHash
        ? db.prepare('SELECT o.id,o.data,o.user_id,u.email AS buyer_email FROM orders o LEFT JOIN users u ON u.id=o.user_id WHERE o.user_id=? OR o.guest_token_hash=? ORDER BY o.created_at DESC').all(user.id, guestHash)
        : db.prepare('SELECT o.id,o.data,o.user_id,u.email AS buyer_email FROM orders o LEFT JOIN users u ON u.id=o.user_id WHERE o.user_id=? ORDER BY o.created_at DESC').all(user.id);
    } else if (guestHash) {
      rows = db.prepare('SELECT o.id,o.data,o.user_id,u.email AS buyer_email FROM orders o LEFT JOIN users u ON u.id=o.user_id WHERE o.guest_token_hash=? ORDER BY o.created_at DESC').all(guestHash);
    } else rows = [];
    const result = rows.map(r => ({ ...JSON.parse(r.data), buyerEmail: r.buyer_email || '' }));
    return sendJson(res, 200, { orders: result });
  }
  if (pathname === '/api/orders' && method === 'POST') {
    // New authenticated sessions cannot create account-linked purchases for two hours.
    // Guest checkout is intentionally unaffected after logout.
    if (user) requireSessionAge(user, 2 * 60 * 60 * 1000, 'Покупки из аккаунта будут доступны через 2 часа после входа с этого устройства.');
    const body = await readBody(req, 16_000);
    const type = String(body.type || '');
    const network = String(body.network || '');
    const wallet = String(body.wallet || '').trim();
    const buyerContact = String(body.buyerContact || '').trim().slice(0, 120);
    if (buyerContact.length < 3) return sendJson(res, 400, { error: 'Укажите контакт для связи (Telegram, email или телефон)' });
    let guestHash = null;
    let guestSetCookie = '';
    if (!user) {
      let guestToken = cookieValue(req, 'bm_guest');
      if (!guestToken || guestToken.length < 32) {
        guestToken = createGuestToken();
        guestSetCookie = guestCookie(guestToken);
      }
      guestHash = hashToken(guestToken);
    }
    const orderHeaders = guestSetCookie ? { 'Set-Cookie': guestSetCookie } : {};
    if (type === 'usdt' || type === 'crypto_product') {
      if (!NETWORKS.includes(network)) return sendJson(res, 400, { error: 'Неизвестная сеть' });
      if (!validateWallet(wallet, network)) return sendJson(res, 400, { error: `Некорректный адрес сети ${network}` });
    }
    let tonAmount; let extra = {};
    if (type === 'usdt') {
      const usdtProduct = db.prepare("SELECT data FROM products WHERE json_extract(data,'$.special')='usdt'").get();
      const usdtListing = usdtProduct ? JSON.parse(usdtProduct.data) : null;
      if (!usdtListing || !usdtListing.active || usdtListing.exchangeEnabled === false) return sendJson(res, 409, { error: 'Обмен GRAM → USDT временно отключён владельцем сайта.' });
      const minimumUsd = Number(usdtListing.exchangeMinUsd ?? 500), baseGram = Number(usdtListing.exchangeBaseTon ?? 2.5), gramPerUsd = Number(usdtListing.exchangeRateTon ?? 0.005);
      const usd = Number(body.usd);
      if (!Number.isSafeInteger(usd) || usd < minimumUsd || usd > 1_000_000) return sendJson(res, 400, { error: 'Минимальная сумма USDT — $' + minimumUsd + ', максимум — $1 000 000.' });
      const allowed = Array.isArray(usdtListing.networks) ? usdtListing.networks : [];
      if (!allowed.includes(network)) return sendJson(res, 400, { error: 'Эта сеть недоступна для объявления USDT' });
      tonAmount = Math.round((baseGram + gramPerUsd * usd) * 100) / 100;
      if (!Number.isFinite(tonAmount) || tonAmount <= 0) return sendJson(res, 409, { error: 'Для этой суммы не настроена положительная оплата в GRAM.' });
      extra = { usd, exchangeConfig: { minimumUsd, baseGram, gramPerUsd } };
    } else if (type === 'crypto_product') {
      const product = getProduct(Number(body.productId));
      if (!product || !product.active || product.category !== 'crypto' || product.special === 'usdt') return sendJson(res, 404, { error: 'Крипто-объявление не найдено' });
      if (!Array.isArray(product.networks) || !product.networks.includes(network)) return sendJson(res, 400, { error: 'Эта сеть не разрешена для объявления' });
      if (!(Number(product.priceTon) > 0)) return sendJson(res, 400, { error: 'Для объявления не задана цена в GRAM' });
      tonAmount = Number(product.priceTon);
      extra = { productId: product.id, productTitle: product.title };
    } else if (type === 'service') {
      const product = getProduct(Number(body.productId));
      if (!product || !product.active || product.category === 'crypto') return sendJson(res, 404, { error: 'Товар или услуга не найдены' });
      const username = String(body.username || '').trim().replace(/^@/, '').slice(0, 32);
      if (product.special === 'stars') {
        const quantity = Number(body.quantity);
        if (!Number.isInteger(quantity) || quantity < 50 || quantity > 10000) return sendJson(res, 400, { error: 'Количество Stars должно быть от 50 до 10 000' });
        if (!/^[a-zA-Z][a-zA-Z0-9_]{4,31}$/.test(username)) return sendJson(res, 400, { error: 'Некорректный Telegram username' });
        extra = { productId: product.id, productTitle: product.title, username, quantity, details: `${quantity} Stars → @${username}`, rubAmount: Math.round(quantity * 1.5) };
      } else if (product.special === 'premium') {
        const months = Number(body.months);
        const premiumPrices = { 3: 1290, 6: 1790, 12: 2990, 24: 5500 };
        if (!Object.hasOwn(premiumPrices, months)) return sendJson(res, 400, { error: 'Выберите срок Premium: 3, 6, 12 или 24 месяца' });
        if (!/^[a-zA-Z][a-zA-Z0-9_]{4,31}$/.test(username)) return sendJson(res, 400, { error: 'Некорректный Telegram username' });
        extra = { productId: product.id, productTitle: product.title, username, months, details: `Telegram Premium ${months} мес. → @${username}`, rubAmount: premiumPrices[months] };
      } else {
        const details = String(body.details || 'Покупатель просит связаться для оформления заказа').trim().slice(0, 1000);
        extra = { productId: product.id, productTitle: product.title, details, rubAmount: Number(product.price) || null };
      }
      const serviceOrder = {
        id: randomOrderId(), type: 'service', ...extra, buyerContact, network: '—', wallet: username ? `@${username}` : '—',
        tonAmount: null, memo: null, status: 'new', createdAt: Date.now(), paidAt: null, txHash: null, note: ''
      };
      saveOrder(serviceOrder, user?.id || null, guestHash);
      return sendJson(res, 201, { order: { ...serviceOrder, buyerEmail: user?.email || '' } }, orderHeaders);
    } else {
      return sendJson(res, 400, { error: 'Этот тип заказа пока не поддерживается' });
    }
    const order = {
      id: randomOrderId(), type, ...extra, buyerContact, network, wallet, tonAmount, memo: randomMemo(),
      status: 'awaiting_payment', createdAt: Date.now(), paidAt: null, txHash: null, note: ''
    };
    saveOrder(order, user?.id || null, guestHash);
    return sendJson(res, 201, { order: { ...order, buyerEmail: user?.email || '' }, tonAddress: getTonAddress(), contactLinks: getContactLinks() }, orderHeaders);
  }
  const orderMatch = pathname.match(/^\/api\/orders\/([A-Z0-9-]+)(?:\/(check-payment|fulfill|complete|history))?$/i);
  if (orderMatch) {
    const orderId = orderMatch[1];
    const action = orderMatch[2] || '';
    const order = getOrder(orderId);
    if (!order) return sendJson(res, 404, { error: 'Заказ не найден' });
    if (!orderBelongsTo(orderId, user, guestTokenHash(req))) return sendJson(res, 403, { error: 'Нет доступа к этому заказу' });
    if (method === 'GET' && !action) return sendJson(res, 200, { order });
    if (method === 'GET' && action === 'history') {
      const events = db.prepare(`SELECT id, actor_user_id AS actorUserId, actor_type AS actorType,
        event_type AS eventType, from_status AS fromStatus, to_status AS toStatus, details, created_at AS createdAt
        FROM order_events WHERE order_id=? ORDER BY id ASC LIMIT 500`).all(orderId)
        .map(event => ({ ...event, details: (() => { try { return JSON.parse(event.details); } catch { return {}; } })() }));
      return sendJson(res, 200, { events });
    }
    if (method === 'POST' && action === 'check-payment') {
      if (!['usdt', 'crypto_product'].includes(order.type) || !['awaiting_payment', 'paid', 'usdt_sent'].includes(order.status)) return sendJson(res, 409, { error: 'Для этого заказа проверка TON не применяется' });
      checkRateLimit(req, `toncheck-${orderId}`, 12, 60_000);
      try {
        const verified = await verifyTonOrder(order);
        return sendJson(res, 200, { order: verified });
      } catch (e) {
        return sendJson(res, e.status || 502, { error: e.message || 'Не удалось проверить платёж' });
      }
    }
    if (method === 'POST' && action === 'complete') {
      requireAdmin(user);
      if (order.type !== 'service' || order.status !== 'new') return sendJson(res, 409, { error: 'Эту заявку нельзя завершить в текущем статусе' });
      const completedOrder = transitionOrder(order, 'new', 'completed', 'fulfilledAt', user.id, 'admin');
      if (!completedOrder) return sendJson(res, 409, { error: 'Статус заявки уже изменился' });
      return sendJson(res, 200, { order: completedOrder });
    }
    if (method === 'POST' && action === 'fulfill') {
      requireAdmin(user);
      if (order.status !== 'paid') return sendJson(res, 409, { error: 'Сначала необходимо подтвердить оплату' });
      const fulfilledOrder = transitionOrder(order, 'paid', 'usdt_sent', 'fulfilledAt', user.id, 'admin');
      if (!fulfilledOrder) return sendJson(res, 409, { error: 'Статус заказа уже изменился' });
      return sendJson(res, 200, { order: fulfilledOrder });
    }
    if (method === 'PATCH' && !action) {
      const body = await readBody(req, 16_000);
      if (body.status === 'cancelled' && order.status === 'awaiting_payment') {
        const cancelledOrder = transitionOrder(order, 'awaiting_payment', 'cancelled', '', user?.id || null, user ? 'user' : 'guest');
        if (!cancelledOrder) return sendJson(res, 409, { error: 'Статус заказа уже изменился; обновите страницу' });
        return sendJson(res, 200, { order: cancelledOrder });
      }
      if (body.status === 'usdt_sent') {
        requireAdmin(user);
        if (order.status !== 'paid') return sendJson(res, 409, { error: 'Нельзя выдать токен до подтверждения оплаты' });
        const fulfilledOrder = transitionOrder(order, 'paid', 'usdt_sent', 'fulfilledAt', user.id, 'admin');
        if (!fulfilledOrder) return sendJson(res, 409, { error: 'Статус заказа уже изменился' });
        return sendJson(res, 200, { order: fulfilledOrder });
      }
      return sendJson(res, 403, { error: 'Недопустимое изменение заказа' });
    }
  }

  return sendJson(res, 404, { error: 'API маршрут не найден' });
}

function serveStatic(req, res, url) {
  let pathname;
  try { pathname = decodeURIComponent(url.pathname); }
  catch {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Bad request');
  }

  // Reject Windows path separators and NUL bytes before resolving a file path.
  // Encoded backslashes can otherwise bypass a slash-based allow-list on Windows.
  if (pathname.includes('\\') || pathname.includes('\0')) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    return res.end('Not found');
  }
  if (pathname === '/') pathname = '/index.html';

  const segments = pathname.split('/').slice(1);
  if (segments.some(part => part === '.' || part === '..' || part.startsWith('.'))) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    return res.end('Not found');
  }

  // Only public frontend files may be served.
  const isPublicRootFile = ['/index.html', '/app.js', '/style.css'].includes(pathname);
  const isPublicAsset = pathname.startsWith('/assets/') && segments.length > 1;
  if (!isPublicRootFile && !isPublicAsset) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    return res.end('Not found');
  }

  const fullPath = path.resolve(ROOT, `.${pathname}`);
  const relativePath = path.relative(ROOT, fullPath);
  if (!relativePath || relativePath === '..' || relativePath.startsWith(`..${path.sep}`) || path.isAbsolute(relativePath)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    return res.end('Not found');
  }

  fs.readFile(fullPath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
      return res.end('Not found');
    }
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(fullPath).toLowerCase()] || 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'X-Frame-Options': 'DENY',
      'Cache-Control': path.extname(fullPath).toLowerCase() === '.html' ? 'no-cache' : 'public, max-age=3600'
    });
    res.end(data);
  });
}
const MAX_IN_FLIGHT_REQUESTS = 200;
let inFlightRequests = 0;
const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy-Report-Only', "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; connect-src 'self' https: wss:; font-src 'self' data: https:; require-trusted-types-for 'script'");

  if (inFlightRequests >= MAX_IN_FLIGHT_REQUESTS) {
    res.writeHead(503, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Retry-After': '1',
      'Connection': 'close'
    });
    res.end(JSON.stringify({ error: 'Сервер временно занят. Повторите запрос.' }));
    return;
  }
  inFlightRequests++;
  let released = false;
  const releaseRequestSlot = () => {
    if (released) return;
    released = true;
    inFlightRequests = Math.max(0, inFlightRequests - 1);
  };
  res.once('finish', releaseRequestSlot);
  res.once('close', releaseRequestSlot);

  const productionMode = process.env.NODE_ENV === 'production';
  const secureRequest = bmRequestProtocol(req) === 'https';
  const localLoopbackRequest = bmIsLocalLoopbackRequest(req);
  if (productionMode && !secureRequest && !localLoopbackRequest) {
    res.writeHead(426, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Connection': 'close' });
    res.end('HTTPS is required. Configure TLS or set TRUSTED_PROXY_IPS for the HTTPS reverse proxy.');
    return;
  }
  if (productionMode && secureRequest) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  try {
    if (String(req.url || '').length > 4096) throw Object.assign(new Error('Слишком длинный URL запроса'), { status: 414 });
    checkRateLimit(req, 'http-global', 3_000, 60_000);
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (url.pathname.startsWith('/api/')) await routeApi(req, res, url);
    else serveStatic(req, res, url);
  } catch (error) {
    if (!res.headersSent) {
      const headers = error.status === 429 ? { 'Retry-After': String(error.retryAfterSeconds || 60) } : {};
      sendJson(res, error.status || 500, { error: error.status ? error.message : 'Внутренняя ошибка сервера' }, headers);
    } else res.end();
    if (!error.status) console.error(error);
  }
});
server.headersTimeout = 10_000;
server.requestTimeout = 30_000;
server.timeout = 60_000;
server.keepAliveTimeout = 5_000;
server.maxHeadersCount = 50;

server.listen(PORT, HOST, () => {
  console.log(`Berserk Market работает: http://localhost:${PORT}`);
  if (!OWNER_EMAIL) console.warn('ВНИМАНИЕ: OWNER_EMAIL не задан. Админ-аккаунт не будет назначен. Заполните .env / переменные окружения.');
  if (!OWNER_PASSWORD) console.warn('ВНИМАНИЕ: OWNER_PASSWORD не задан. Аккаунт владельца не будет автоматически создан. Заполните .env.');
});

process.on('SIGINT', () => { db.close(); process.exit(0); });
process.on('SIGTERM', () => { db.close(); process.exit(0); });
