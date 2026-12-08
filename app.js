// ===================== DATA =====================
const DEFAULT_TON_ADDRESS = 'UQAk6xAouiQGBkqE1t5roCbOQ8rMsomlhl9ekKQiTkpjn2Oy';
const USDT_NETWORKS = ['SOL', 'ETH', 'BNB', 'TRX', 'TON', 'BASE'];
const USDT_MIN_USD = 500;
const DEFAULT_USDT_EXCHANGE = Object.freeze({ minUsd: 500, baseGram: 2.5, rateGram: 0.005 });
function getUsdtExchangeConfig(product) {
  const minUsd = Number(product?.exchangeMinUsd ?? DEFAULT_USDT_EXCHANGE.minUsd), baseGram = Number(product?.exchangeBaseTon ?? DEFAULT_USDT_EXCHANGE.baseGram), rateGram = Number(product?.exchangeRateTon ?? DEFAULT_USDT_EXCHANGE.rateGram);
  return { enabled: product?.exchangeEnabled !== false, minUsd: Number.isSafeInteger(minUsd) && minUsd >= 1 && minUsd <= 1_000_000 ? minUsd : DEFAULT_USDT_EXCHANGE.minUsd, baseGram: Number.isFinite(baseGram) && baseGram >= 0 && baseGram <= 1_000_000 ? baseGram : DEFAULT_USDT_EXCHANGE.baseGram, rateGram: Number.isFinite(rateGram) && rateGram >= 0.000001 && rateGram <= 1000 ? rateGram : DEFAULT_USDT_EXCHANGE.rateGram };
}
function usdtToTon(usd, config = DEFAULT_USDT_EXCHANGE) {
  const amount = Number(usd);
  if (!Number.isFinite(amount) || amount <= 0) return 0;
  return Math.round((config.baseGram + config.rateGram * amount) * 100) / 100;
}
function tonToUsdt(ton, config = DEFAULT_USDT_EXCHANGE) {
  const amount = Number(ton), minimumGram = usdtToTon(config.minUsd, config);
  if (!Number.isFinite(amount) || amount < minimumGram) return 0;
  return Math.max(config.minUsd, Math.round((amount - config.baseGram) / config.rateGram));
}

function getProductNetworks(product) {
  if (!product) return [];
  const networks = Array.isArray(product.networks) ? product.networks : [];
  return [...new Set(networks.filter(n => USDT_NETWORKS.includes(n)))];
}

let products = [];
let currentCategory = 'all';
let searchQuery = '';
let isAdmin = false;
let editingId = null;
let settings = { tonAddress: DEFAULT_TON_ADDRESS, contactLinks: [], depositWallets: [] };
function getTonAddress() { return settings.tonAddress || DEFAULT_TON_ADDRESS; }
let orders = [];
let activePaymentPoll = null;
let currentUser = null;

// BERSERK_DEVICE_KEY_BINDING_V1: private keys are stored in this browser's IndexedDB.
const BM_DEVICE_KEY_DB_NAME = 'berserk-market-device-keys-v1';
const BM_DEVICE_KEY_STORE = 'sessionKeys';
const BM_DEVICE_SESSION_STORAGE_KEY = 'bm_device_session_id';

function bmBytesToBase64Url(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/g, '');
}

function bmOpenDeviceKeyDatabase() {
  return new Promise((resolve, reject) => {
    if (!window.indexedDB) return reject(new Error('Этот браузер не поддерживает IndexedDB.'));
    const request = indexedDB.open(BM_DEVICE_KEY_DB_NAME, 1);
    request.onupgradeneeded = () => {
      const database = request.result;
      if (!database.objectStoreNames.contains(BM_DEVICE_KEY_STORE)) database.createObjectStore(BM_DEVICE_KEY_STORE, { keyPath: 'sessionId' });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Не удалось открыть хранилище ключа устройства.'));
    request.onblocked = () => reject(new Error('Хранилище ключей занято другой вкладкой. Закройте лишние вкладки и повторите вход.'));
  });
}

async function bmReadDeviceKeyRecord(sessionId) {
  const database = await bmOpenDeviceKeyDatabase();
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(BM_DEVICE_KEY_STORE, 'readonly');
    const request = transaction.objectStore(BM_DEVICE_KEY_STORE).get(String(sessionId));
    request.onsuccess = () => resolve(request.result || null);
    request.onerror = () => reject(request.error || new Error('Не удалось прочитать ключ устройства.'));
    transaction.oncomplete = () => database.close();
    transaction.onerror = () => { database.close(); reject(transaction.error || new Error('Ошибка чтения ключа устройства.')); };
  });
}

async function bmWriteDeviceKeyRecord(record) {
  const database = await bmOpenDeviceKeyDatabase();
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(BM_DEVICE_KEY_STORE, 'readwrite');
    transaction.objectStore(BM_DEVICE_KEY_STORE).put(record);
    transaction.oncomplete = () => { database.close(); resolve(); };
    transaction.onerror = () => { database.close(); reject(transaction.error || new Error('Не удалось сохранить ключ устройства.')); };
    transaction.onabort = () => { database.close(); reject(transaction.error || new Error('Сохранение ключа устройства отменено.')); };
  });
}

async function bmDeleteDeviceKeyRecord(sessionId) {
  if (!sessionId || !window.indexedDB) return;
  const database = await bmOpenDeviceKeyDatabase();
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(BM_DEVICE_KEY_STORE, 'readwrite');
    transaction.objectStore(BM_DEVICE_KEY_STORE).delete(String(sessionId));
    transaction.oncomplete = () => { database.close(); resolve(); };
    transaction.onerror = () => { database.close(); reject(transaction.error || new Error('Не удалось удалить ключ устройства.')); };
    transaction.onabort = () => { database.close(); reject(transaction.error || new Error('Удаление ключа устройства отменено.')); };
  });
}

async function bmCreateLoginDeviceKey() {
  if (!window.isSecureContext || !window.crypto?.subtle) throw new Error('Для защиты устройства нужен HTTPS или localhost и поддержка Web Crypto API.');
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const exportedPublicKey = await crypto.subtle.exportKey('spki', pair.publicKey);
  return { privateKey: pair.privateKey, publicKey: bmBytesToBase64Url(exportedPublicKey) };
}

async function bmSaveDeviceKeyForSession(sessionId, keyPair) {
  if (!sessionId || !keyPair?.privateKey || !keyPair?.publicKey) throw new Error('Сервер не передал идентификатор сессии для привязки браузера.');
  await bmWriteDeviceKeyRecord({ sessionId: String(sessionId), privateKey: keyPair.privateKey, publicKey: keyPair.publicKey });
  localStorage.setItem(BM_DEVICE_SESSION_STORAGE_KEY, String(sessionId));
}

// BERSERK_REQUEST_INTEGRITY_HTTPS_XSS_V1: sign method, URL, content type and body hash.
async function bmCreateDeviceRequestProof(path, method, requestBody, contentType) {
  const sessionId = localStorage.getItem(BM_DEVICE_SESSION_STORAGE_KEY);
  if (!sessionId) return null;
  const record = await bmReadDeviceKeyRecord(sessionId);
  if (!record?.privateKey) return null;
  const requestUrl = new URL(path, window.location.origin);
  const requestTarget = requestUrl.pathname + requestUrl.search;
  const timestamp = Date.now();
  const nonce = bmBytesToBase64Url(crypto.getRandomValues(new Uint8Array(18)));
  if (requestBody != null && typeof requestBody !== 'string') throw new Error('Защищённые API-запросы должны отправлять тело через JSON.stringify().');
  const bodyBytes = new TextEncoder().encode(requestBody == null ? '' : requestBody);
  const bodyHash = bmBytesToBase64Url(await crypto.subtle.digest('SHA-256', bodyBytes));
  const normalizedContentType = String(contentType || '').trim().toLowerCase();
  const canonical = [method, requestTarget, timestamp, nonce, normalizedContentType, bodyHash].join(String.fromCharCode(10));
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, record.privateKey, new TextEncoder().encode(canonical));
  return { sessionId, timestamp, nonce, contentType: normalizedContentType, bodyHash, signature: bmBytesToBase64Url(signature) };
}

async function apiRequest(path, options = {}) {
  const headers = { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) };
  const requestMethod = String(options.method || 'GET').toUpperCase();
  const requestPath = String(path).split('?')[0];
  const deviceProofExemptPaths = ['/api/auth/login', '/api/auth/login/2fa', '/api/auth/register'];
  if (!deviceProofExemptPaths.includes(requestPath)) {
    const contentType = headers['Content-Type'] || headers['content-type'] || '';
    const deviceProof = await bmCreateDeviceRequestProof(path, requestMethod, options.body, contentType);
    if (deviceProof) headers['X-BM-Device-Proof'] = JSON.stringify(deviceProof);
  }
  const passkeyExemptPaths = ['/api/auth/logout', '/api/auth/passkeys/register-options', '/api/auth/passkeys/register-verify', '/api/auth/passkeys/recover'];
  if (currentUser?.isRootSession && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(requestMethod) && !passkeyExemptPaths.includes(requestPath)) {
    const proof = await createRootPasskeyProof(requestPath, requestMethod);
    if (proof) headers['X-BM-Passkey-Proof'] = JSON.stringify(proof);
  }
  let response;
  try {
    response = await fetch(path, { ...options, headers, credentials: 'same-origin' });
  } catch (error) {
    throw new Error('Сервер сайта недоступен. Хостинг должен запускать проект как Node.js-приложение, а не только раздавать HTML-файлы.');
  }
  const contentType = response.headers.get('content-type') || '';
  let data = {};
  if (contentType.includes('application/json')) {
    data = await response.json().catch(() => ({}));
  } else {
    const raw = await response.text().catch(() => '');
    if (response.status === 404 || /<!doctype html|<html[\s>]/i.test(raw)) {
      throw new Error('Серверная часть не найдена на этом адресе. Сейчас хостинг, похоже, отдаёт только статические файлы. Нужен запуск Node.js-команды npm start.');
    }
  }
  if (response.status === 401 && currentUser &&
      !['/api/auth/me', '/api/auth/login', '/api/auth/login/2fa', '/api/auth/register', '/api/auth/logout'].includes(path)) {
    // The server has rejected the current session (for example, it was revoked elsewhere).
    // Clear client-side privileges immediately; the next protected action must require sign-in.
    currentUser = null;
    isAdmin = false;
    orders = [];
    try {
      refreshAccountUI();
      document.getElementById('adminLogin')?.style && (document.getElementById('adminLogin').style.display = 'none');
      document.getElementById('adminDashboard')?.style && (document.getElementById('adminDashboard').style.display = 'none');
      closeForm();
      renderMyOrders();
      navigateTo('account');
      showToast('Сессия завершена. Войдите в аккаунт снова.', 'error');
    } catch (uiError) {
      console.warn('Не удалось обновить интерфейс после завершения сессии:', uiError);
    }
  }
  if (!response.ok) throw new Error(data.error || `Ошибка сервера (${response.status})`);
  if (!contentType.includes('application/json')) {
    throw new Error('Сервер вернул не JSON-ответ. Проверьте настройки Node.js-хостинга и маршруты /api.');
  }
  if (requestPath === '/api/auth/logout') {
    const oldSessionId = localStorage.getItem(BM_DEVICE_SESSION_STORAGE_KEY);
    try { await bmDeleteDeviceKeyRecord(oldSessionId); } catch (error) { console.warn('Не удалось удалить локальный ключ устройства:', error); }
    localStorage.removeItem(BM_DEVICE_SESSION_STORAGE_KEY);
  }
  return data;
}


function base64UrlToBytes(value) {
  const normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}
function bytesToBase64Url(value) {
  const bytes = new Uint8Array(value);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function preparePublicKeyOptions(options) {
  const prepared = { ...options, challenge: base64UrlToBytes(options.challenge) };
  if (options.user?.id) prepared.user = { ...options.user, id: base64UrlToBytes(options.user.id) };
  if (Array.isArray(options.allowCredentials)) prepared.allowCredentials = options.allowCredentials.map(item => ({ ...item, id: base64UrlToBytes(item.id) }));
  if (Array.isArray(options.excludeCredentials)) prepared.excludeCredentials = options.excludeCredentials.map(item => ({ ...item, id: base64UrlToBytes(item.id) }));
  return prepared;
}
function serializeWebAuthnCredential(credential) {
  const response = credential.response;
  const result = { id: credential.id, rawId: bytesToBase64Url(credential.rawId), type: credential.type, response: {} };
  if (response.clientDataJSON) result.response.clientDataJSON = bytesToBase64Url(response.clientDataJSON);
  if (response.attestationObject) result.response.attestationObject = bytesToBase64Url(response.attestationObject);
  if (response.authenticatorData) result.response.authenticatorData = bytesToBase64Url(response.authenticatorData);
  if (response.signature) result.response.signature = bytesToBase64Url(response.signature);
  if (response.userHandle) result.response.userHandle = bytesToBase64Url(response.userHandle);
  if (typeof response.getTransports === 'function') result.response.transports = response.getTransports();
  if (typeof credential.getClientExtensionResults === 'function') result.clientExtensionResults = credential.getClientExtensionResults();
  if (credential.authenticatorAttachment) result.authenticatorAttachment = credential.authenticatorAttachment;
  return result;
}
async function createRootPasskeyProof(targetPath, targetMethod) {
  const query = new URLSearchParams({ method: targetMethod, path: targetPath });
  const challengeData = await apiRequest('/api/auth/root-proof/options?' + query.toString());
  if (challengeData.required === false) return null;
  if (!window.PublicKeyCredential || !navigator.credentials?.get) throw new Error('Этот браузер не поддерживает WebAuthn. Откройте Berserk Market в актуальном браузере через localhost или HTTPS.');
  const assertion = await navigator.credentials.get({ publicKey: preparePublicKeyOptions(challengeData.options) });
  if (!assertion) throw new Error('Подтверждение ключом доступа отменено. Операция не выполнена.');
  return { requestId: challengeData.requestId, response: serializeWebAuthnCredential(assertion) };
}

// ===================== INIT =====================
document.addEventListener('DOMContentLoaded', async () => {
  try {
    await loadProducts();
    await loadSettings();
    const auth = await apiRequest('/api/auth/me');
    currentUser = auth.user;
    isAdmin = !!currentUser?.isAdmin;
    if (isAdmin) { await loadProducts(); await migrateLegacyProducts(); }
    await loadOrders();
  } catch (error) {
    console.error('Не удалось загрузить данные сайта:', error);
    const empty = document.getElementById('emptyState');
    if (empty) {
      empty.style.display = 'block';
      empty.innerHTML = `<p>${escapeHtml(error.message || 'Не удалось загрузить каталог.')}</p>`;
    }
    showToast(error.message || 'Не удалось подключиться к серверу.', 'error');
  }
  renderProducts();
  setupNavigation();
  setupFilters();
  setupSearch();
  setupAdmin();
  setupAccount();
  setupModal();
  refreshAccountUI();
  initParticles();
  initDragScroll();
  // An authenticated owner goes straight to the admin workspace; buyers stay in the catalog.
  if (currentUser && currentUser.isAdmin) navigateTo('admin');
});

// Horizontal drag + wheel scroll for catalog
function initDragScroll() {
  const el = document.querySelector('.products-scroll-wrap');
  if (!el) return;

  let isDown = false;
  let startX;
  let scrollLeft;

  el.addEventListener('mousedown', (e) => {
    isDown = true;
    startX = e.pageX - el.offsetLeft;
    scrollLeft = el.scrollLeft;
  });
  el.addEventListener('mouseleave', () => { isDown = false; });
  el.addEventListener('mouseup', () => { isDown = false; });
  el.addEventListener('mousemove', (e) => {
    if (!isDown) return;
    e.preventDefault();
    const x = e.pageX - el.offsetLeft;
    el.scrollLeft = scrollLeft - (x - startX) * 1.5;
  });

  el.addEventListener('wheel', (e) => {
    if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
      el.scrollLeft += e.deltaY;
      e.preventDefault();
    }
  }, { passive: false });
}

// ===================== LIVE PARTICLES =====================
function initParticles() {
  const canvas = document.getElementById('particles');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  let particles = [];
  let w, h;

  function resize() {
    w = canvas.width = window.innerWidth;
    h = canvas.height = window.innerHeight;
  }
  resize();
  window.addEventListener('resize', resize);

  class Particle {
    constructor() {
      this.reset(true);
    }
    reset(initial = false) {
      this.x = Math.random() * w;
      this.y = initial ? Math.random() * h : h + 10;
      this.size = Math.random() * 2.2 + 0.6;
      this.speedY = -(Math.random() * 0.6 + 0.15);
      this.speedX = (Math.random() - 0.5) * 0.4;
      this.opacity = Math.random() * 0.6 + 0.2;
      this.life = 0;
      this.maxLife = 200 + Math.random() * 300;
    }
    update() {
      this.x += this.speedX;
      this.y += this.speedY;
      this.life++;
      if (this.life > this.maxLife || this.y < -10) this.reset();
    }
    draw() {
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.size, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(255, 40, 50, ${this.opacity})`;
      ctx.shadowBlur = 8;
      ctx.shadowColor = 'rgba(255, 30, 40, 0.8)';
      ctx.fill();
      ctx.shadowBlur = 0;
    }
  }

  for (let i = 0; i < 55; i++) particles.push(new Particle());

  function animate() {
    ctx.clearRect(0, 0, w, h);
    particles.forEach(p => {
      p.update();
      p.draw();
    });
    requestAnimationFrame(animate);
  }
  animate();
}

// ===================== STORAGE =====================
async function loadProducts() {
  const data = await apiRequest('/api/products');
  products = Array.isArray(data.products) ? data.products : [];
  return products;
}

async function refreshProducts() {
  await loadProducts();
  renderProducts();
  if (isAdmin) {
    updateStats();
    renderAdminTable();
  }
  return products;
}

// Import legacy listings saved by the previous static version in this same browser.
// A backup is retained locally after the server confirms the migration.
async function migrateLegacyProducts() {
  if (!isAdmin || localStorage.getItem('bm_legacy_products_migrated') === '1') return;
  const raw = localStorage.getItem('berserk_market_products');
  if (!raw) return;
  let legacy;
  try { legacy = JSON.parse(raw); } catch { return; }
  if (!Array.isArray(legacy) || legacy.length === 0 || legacy.length > 500) return;
  const merged = new Map();
  for (const product of products) if (product && Number.isSafeInteger(Number(product.id))) merged.set(Number(product.id), product);
  for (const product of legacy) if (product && Number.isSafeInteger(Number(product.id))) merged.set(Number(product.id), product);
  try {
    await apiRequest('/api/products/import', { method: 'PUT', body: JSON.stringify({ products: [...merged.values()] }) });
    localStorage.setItem('bm_legacy_products_backup', raw);
    localStorage.setItem('bm_legacy_products_migrated', '1');
    await refreshProducts();
    showToast(`Восстановлено объявлений из старого браузера: ${legacy.length}`, 'success');
  } catch (error) {
    console.warn('Миграция старых объявлений не выполнена:', error);
    showToast('Старые объявления найдены, но не перенесены. Проверьте подключение к серверу.', 'error');
  }
}

async function loadSettings() {
  const data = await apiRequest('/api/settings');
  settings = { tonAddress: data.tonAddress || DEFAULT_TON_ADDRESS, contactLinks: Array.isArray(data.contactLinks) ? data.contactLinks : [], depositWallets: Array.isArray(data.depositWallets) ? data.depositWallets : [] };
}

// Load orders visible to the current session. The server decides whether this
// session is the owner, a signed-in buyer, or a guest and returns only the
// orders this visitor is allowed to see.
async function loadOrders() {
  const data = await apiRequest('/api/orders');
  orders = Array.isArray(data.orders) ? data.orders : [];
  if (isAdmin) renderOrdersTable();
  renderMyOrders();
  return orders;
}

async function saveSettings() {
  const data = await apiRequest('/api/settings', {
    method: 'PUT', body: JSON.stringify({ tonAddress: settings.tonAddress, contactLinks: settings.contactLinks || [], depositWallets: settings.depositWallets || [] })
  });
  settings = { tonAddress: data.tonAddress, contactLinks: Array.isArray(data.contactLinks) ? data.contactLinks : settings.contactLinks || [], depositWallets: Array.isArray(data.depositWallets) ? data.depositWallets : settings.depositWallets || [] };
}

// ===================== RENDER CATALOG =====================
function renderProducts() {
  const grid = document.getElementById('productsGrid');
  const empty = document.getElementById('emptyState');

  let filtered = products.filter(p => p.active);

  if (currentCategory !== 'all') {
    filtered = filtered.filter(p => p.category === currentCategory);
  }

  if (searchQuery) {
    const q = searchQuery.toLowerCase();
    filtered = filtered.filter(p =>
      p.title.toLowerCase().includes(q) ||
      (p.description || '').toLowerCase().includes(q)
    );
  }

  if (filtered.length === 0) {
    grid.innerHTML = '';
    empty.style.display = 'block';
    return;
  }

  empty.style.display = 'none';
  grid.innerHTML = filtered.map(p => `
    <div class="product-card" data-id="${p.id}">
      <div class="product-image">
        ${p.image
          ? `<img src="${escapeHtml(p.image)}" alt="${escapeHtml(p.title)}" onerror="this.parentElement.innerHTML='🎮'">`
          : getCategoryEmoji(p.category)}
      </div>
      <div class="product-body">
        <div class="product-category">${getCategoryName(p.category)}</div>
        <div class="product-title">${escapeHtml(p.title)}</div>
        <div class="product-price">${
          p.special === 'stars' ? 'от 75 ₽' :
          p.special === 'premium' ? 'от 1290 ₽' :
          p.special === 'usdt' ? (() => { const x=getUsdtExchangeConfig(p); return 'от ' + formatTon(usdtToTon(x.minUsd,x)) + ' GRAM / $' + x.minUsd; })() :
          (p.priceTon ? formatTon(p.priceTon) + ' <span>GRAM</span> · ' : '') +
          formatPrice(p.price) + ' <span>₽</span>'
        }</div>
        ${p.category === 'crypto' && getProductNetworks(p).length ? `<div style="margin-top:7px;color:var(--text-muted);font-size:0.76rem;">Сети: ${getProductNetworks(p).map(depositNetworkLabel).join(' · ')}</div>` : ''}
      </div>
    </div>
  `).join('');

  // Click handlers
  grid.querySelectorAll('.product-card').forEach(card => {
    card.addEventListener('click', () => {
      const id = parseInt(card.dataset.id);
      openProductModal(id);
    });
  });
}

function getCategoryName(cat) {
  const map = { games: 'Игры', accounts: 'Аккаунты', keys: 'Ключи', other: 'Другое', telegram: 'Telegram', crypto: 'Крипто' };
  return map[cat] || cat;
}

function getCategoryEmoji(cat) {
  const map = { games: '🎮', accounts: '👤', keys: '🔑', other: '📦', telegram: '✈️', crypto: '₮' };
  return map[cat] || '📦';
}

function formatPrice(n) {
  return new Intl.NumberFormat('ru-RU').format(n);
}
function formatTon(n) {
  return new Intl.NumberFormat('ru-RU', {
    maximumFractionDigits: 4
  }).format(Number(n) || 0);
}
function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function requestBuyerContact() {
  const previous = localStorage.getItem('bm_buyer_contact') || '';
  const value = window.prompt('Оставьте контакт для связи по заказу (Telegram @username, email или телефон):', previous);
  if (value === null) return '';
  const contact = value.trim().slice(0, 120);
  if (contact.length < 3) { showToast('Укажите корректный контакт для связи', 'error'); return ''; }
  localStorage.setItem('bm_buyer_contact', contact);
  return contact;
}

async function createUsdtOrder({ usd, network, wallet, buyerContact }) {
  const result = await apiRequest('/api/orders', {
    method: 'POST', body: JSON.stringify({ type: 'usdt', usd, network, wallet, buyerContact })
  });
  const order = result.order;
  orders.unshift(order);
  renderMyOrders();
  return order;
}

async function createCryptoProductOrder({ product, network, wallet, buyerContact }) {
  const result = await apiRequest('/api/orders', {
    method: 'POST', body: JSON.stringify({ type: 'crypto_product', productId: product.id, network, wallet, buyerContact })
  });
  const order = result.order;
  orders.unshift(order);
  renderMyOrders();
  return order;
}

async function createServiceOrder({ product, username = '', quantity, months, details, buyerContact }) {
  const result = await apiRequest('/api/orders', {
    method: 'POST', body: JSON.stringify({ type: 'service', productId: product.id, username, quantity, months, details, buyerContact })
  });
  const order = result.order;
  orders.unshift(order);
  renderMyOrders();
  if (isAdmin) renderOrdersTable();
  return order;
}

async function updateOrder(id, patch) {
  const result = await apiRequest(`/api/orders/${encodeURIComponent(id)}`, {
    method: 'PATCH', body: JSON.stringify(patch)
  });
  const updated = result.order;
  const index = orders.findIndex(order => order.id === id);
  if (index >= 0) orders[index] = updated; else orders.unshift(updated);
  if (isAdmin) renderOrdersTable();
  renderMyOrders();
  return updated;
}

function stopPaymentPoll() {
  if (activePaymentPoll) {
    clearInterval(activePaymentPoll);
    activePaymentPoll = null;
  }
}

function startPaymentPoll(orderId, onPaid, onTick) {
  stopPaymentPoll();
  const order = orders.find(o => o.id === orderId);
  if (!order) return;
  let tries = 0;
  let checking = false;
  const tick = async () => {
    if (checking) return;
    checking = true;
    tries++;
    if (onTick) onTick(tries);
    try {
      const data = await apiRequest(`/api/orders/${encodeURIComponent(orderId)}/check-payment`, { method: 'POST' });
      const updated = data.order;
      const index = orders.findIndex(o => o.id === orderId);
      if (index >= 0) orders[index] = updated;
      else orders.unshift(updated);
      renderMyOrders();
      if (updated.status === 'paid' || updated.status === 'usdt_sent') {
        stopPaymentPoll();
        if (onPaid) onPaid({ hash: updated.txHash, valueTon: updated.tonAmount });
      }
    } catch (e) {
      console.warn('server payment check', e);
      if (onTick) onTick(tries, e.message || 'ошибка сети');
    } finally {
      checking = false;
    }
    if (tries > 120) stopPaymentPoll();
  };
  tick();
  activePaymentPoll = setInterval(tick, 7000);
}

function renderOrdersTable() {
  const tbody = document.getElementById('ordersTableBody');
  const empty = document.getElementById('ordersEmpty');
  if (!tbody) return;
  if (!orders.length) {
    tbody.innerHTML = '';
    if (empty) empty.style.display = 'block';
    return;
  }
  if (empty) empty.style.display = 'none';
  const statusRu = {
    new: 'Новая заявка',
    awaiting_payment: 'Ждёт GRAM',
    paid: 'GRAM получен',
    usdt_sent: 'Токен отправлен',
    completed: 'Выполнено',
    cancelled: 'Отменён'
  };
  tbody.innerHTML = orders.map(o => `
    <tr>
      <td><code>${escapeHtml(o.id)}</code>${o.memo ? `<br><span style="font-size:0.7rem;color:var(--accent);">MEMO ${escapeHtml(o.memo)}</span>` : ''}</td>
      <td>${escapeHtml(o.productTitle || (o.type === 'usdt' ? 'Покупка USDT' : 'Крипто-товар'))}${o.type === 'usdt' ? `<br>$${formatPrice(o.usd)}` : ''}${o.rubAmount ? `<br>${formatPrice(o.rubAmount)} ₽` : ''}${o.details ? `<br><small>${escapeHtml(o.details)}</small>` : ''}<br><small>${escapeHtml(o.buyerEmail || 'Гость')}</small><br><small>Связь: ${escapeHtml(o.buyerContact || '—')}</small></td>
      <td>${escapeHtml(o.network || '—')}</td>
      <td style="max-width:140px;overflow:hidden;text-overflow:ellipsis;" title="${escapeHtml(o.wallet || '—')}"><code style="font-size:0.75rem;">${escapeHtml(o.wallet || '—')}</code></td>
      <td>${o.tonAmount ? `${formatTon(o.tonAmount)} GRAM` : (o.rubAmount ? `${formatPrice(o.rubAmount)} ₽` : '—')}</td>
      <td>${statusRu[o.status] || o.status}</td>
      <td style="white-space:nowrap;">
        ${o.status === 'new' && o.type === 'service' ? `<button class="btn btn-primary" style="padding:4px 8px;font-size:0.8rem;" onclick="completeServiceOrder('${o.id}')">Выполнено</button>` : ''}
        ${o.status === 'paid' ? `<button class="btn btn-primary" style="padding:4px 8px;font-size:0.8rem;" onclick="markUsdtSent('${o.id}')">Токен отправлен</button>` : ''}
        ${o.status === 'awaiting_payment' ? `<button class="btn btn-outline" style="padding:4px 8px;font-size:0.8rem;" onclick="verifyOrderTon('${o.id}')">Проверить GRAM</button>` : ''}
        ${o.txHash ? `<span style="font-size:0.7rem;color:var(--text-muted);">tx</span>` : ''}
        <button class="btn btn-outline" style="padding:4px 8px;font-size:0.8rem;" onclick="showOrderHistory('${o.id}')">История</button>
      </td>
    </tr>
  `).join('');
}

window.markUsdtSent = async function(id) {
  try { await updateOrder(id, { status: 'usdt_sent' }); showToast('Заказ отмечен: токен отправлен', 'success'); }
  catch (error) { showToast(error.message, 'error'); }
};

window.completeServiceOrder = async function(id) {
  try {
    const result = await apiRequest(`/api/orders/${encodeURIComponent(id)}/complete`, { method: 'POST', body: '{}' });
    const index = orders.findIndex(order => order.id === id);
    if (index >= 0) orders[index] = result.order;
    renderOrdersTable();
    renderMyOrders();
    showToast('Заявка отмечена выполненной', 'success');
  } catch (error) { showToast(error.message, 'error'); }
};

window.verifyOrderTon = async function(id) {
  try {
    const data = await apiRequest(`/api/orders/${encodeURIComponent(id)}/check-payment`, { method: 'POST' });
    const updated = data.order;
    const index = orders.findIndex(item => item.id === id);
    if (index >= 0) orders[index] = updated;
    renderOrdersTable();
    renderMyOrders();
    if (updated.status === 'paid' || updated.status === 'usdt_sent') showToast('GRAM-платёж подтверждён сервером по блокчейну', 'success');
    else showToast('Транзакция с точной суммой и MEMO пока не найдена', 'error');
  } catch (error) {
    showToast('Ошибка проверки GRAM: ' + (error.message || 'неизвестная ошибка'), 'error');
  }
};

function renderContactLinks() {
  const container=document.getElementById('contactLinksList'); if(!container) return;
  const links=settings.contactLinks||[];
  container.innerHTML=links.length ? links.map(item=>`<a class="contact-link-item" href="${escapeHtml(item.url)}" target="_blank" rel="noopener noreferrer"><span>${escapeHtml(item.label)}</span><span aria-hidden="true">›</span></a>`).join('') : '<p class="empty-state">Ссылки для связи пока не добавлены.</p>';
}

// ===================== NAVIGATION =====================
function setupNavigation() {
  document.getElementById('contactLinksNav')?.addEventListener('click', (e) => { e.preventDefault(); renderContactLinks(); document.getElementById('contactLinksModal')?.classList.add('open'); });
  document.getElementById('contactLinksClose')?.addEventListener('click', () => document.getElementById('contactLinksModal')?.classList.remove('open'));
  document.querySelectorAll('.nav-link').forEach(link => {
    link.addEventListener('click', (e) => {
      e.preventDefault();
      const page = link.dataset.page;
      navigateTo(page);
    });
  });
}

// ===================== FILTERS & SEARCH =====================
function setupFilters() {
  document.querySelectorAll('.filter-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentCategory = btn.dataset.category;
      renderProducts();
    });
  });
}

function setupSearch() {
  const input = document.getElementById('searchInput');
  let timeout;
  input.addEventListener('input', () => {
    clearTimeout(timeout);
    timeout = setTimeout(() => {
      searchQuery = input.value.trim();
      renderProducts();
    }, 250);
  });
}

// ===================== ACCOUNT / AUTH =====================
let authRegisterMode = false;

function navigateTo(page) {
  if (page === 'admin' && !(currentUser && currentUser.isAdmin)) {
    page = 'account';
    showToast('Сначала войдите в аккаунт владельца.', 'error');
  }
  document.querySelectorAll('.nav-link').forEach(link => {
    link.classList.toggle('active', link.dataset.page === page);
  });
  document.querySelectorAll('.page').forEach(section => {
    section.classList.toggle('active', section.id === `page-${page}`);
  });
  if (page === 'admin') checkAdminAuth();
  if (page === 'account') refreshAccountUI();
}

async function requestAccountPasswordReset() {
  const emailField = document.getElementById('authEmail');
  const email = String(emailField?.value || '').trim() || String(window.prompt('Введите email, привязанный к аккаунту:') || '').trim();
  if (!email) return;
  const button = document.getElementById('authPasswordResetBtn');
  if (button) button.disabled = true;
  try {
    const result = await apiRequest('/api/auth/password-reset/request', {
      method: 'POST',
      body: JSON.stringify({ email })
    });
    showToast(result.message || 'Если адрес подтверждён, инструкция будет отправлена.', 'success');
  } catch (error) {
    showToast(error.message, 'error');
  } finally {
    if (button) button.disabled = false;
  }
}

function depositNetworkLabel(network) { return network; }
function depositAssetLabel(asset) { return asset; }

function depositStatusLabel(status) {
  return ({ awaiting_payment: 'Ожидает перевода', pending_verification: 'Хэш отправлен — ожидает проверки', credited: 'Зачислено', verified: 'Зачислено', rejected: 'Отклонено', expired: 'Истекла' })[status] || status;
}
let userDepositsBefore = null;
async function loadMoreUserDeposits() {
  const button = document.getElementById('depositHistoryMoreBtn');
  const list = document.getElementById('depositRequestsList');
  if (!button || !list || !userDepositsBefore) return;
  button.disabled = true;
  try {
    const query = new URLSearchParams({ limit: '50', before: JSON.stringify(userDepositsBefore) });
    appendDepositFilters(query, 'userDeposit');
    const data = await apiRequest('/api/deposits?' + query.toString());
    const html = (data.deposits || []).map(d => `<article style="padding:12px;border:1px solid var(--border);border-radius:9px;background:rgba(0,0,0,.12);"><strong>${escapeHtml(d.asset)} · ${escapeHtml(depositNetworkLabel(d.network))} — ${escapeHtml(d.paymentAmount || d.amount)} к оплате</strong><span style="margin-left:8px;color:var(--text-muted);font-size:.8rem;">${escapeHtml(depositStatusLabel(d.status))}</span>${d.txHash ? '<p><code style="overflow-wrap:anywhere;">'+escapeHtml(d.txHash)+'</code></p>' : ''}${d.status === 'pending_verification' ? '<button type="button" class="btn btn-outline" data-deposit-verify="'+escapeHtml(d.id)+'" style="margin-top:8px;">Проверить ещё раз</button>' : ''}</article>`).join('');
    list.insertAdjacentHTML('beforeend', html);
    userDepositsBefore = data.nextBefore || null;
    button.style.display = userDepositsBefore ? '' : 'none';
  } catch (error) { showToast(error.message || 'Не удалось загрузить историю', 'error'); }
  finally { button.disabled = false; }
}

async function loadDepositPanel() {
  const status = document.getElementById('depositPanelStatus');
  const list = document.getElementById('depositRequestsList');
  if (!currentUser || !status || !list) return;
  try {
    userDepositsBefore = null;
    const historyQuery = new URLSearchParams({ limit: '50' });
    appendDepositFilters(historyQuery, 'userDeposit');
    const [config, data] = await Promise.all([apiRequest('/api/settings'), apiRequest('/api/deposits?' + historyQuery.toString())]);
    const balanceNode = document.getElementById('accountDepositBalances');
    if (balanceNode) {
      const labels = { GRAM: 'GRAM', TON: 'TON', SOL: 'SOL', ETH: 'ETH', BNB: 'BNB', TRX: 'TRX', USDT: 'USDT', USDC: 'USDC' }, scale = 10n ** 18n;
      const rows = (data.balances || []).map(balance => { const atomic = BigInt(String(balance.amountAtomic || '0')), whole = atomic / scale, fraction = (atomic % scale).toString().padStart(18, '0').replace(/0+$/, ''); return { atomic, label: labels[balance.asset] || balance.asset, amount: whole.toString() + (fraction ? '.' + fraction : '') }; }).filter(balance => balance.atomic > 0n);
      balanceNode.textContent = rows.length ? 'Баланс: ' + rows.map(balance => balance.label + ' — ' + balance.amount + ' ' + balance.label).join(' · ') : 'Баланс: пока нет зачисленных средств';
    }
    const wallets = (Array.isArray(config.depositWallets) ? config.depositWallets : []).filter(w => w.enabled);
    const assetSelect = document.getElementById('depositAssetSelect');
    const networkSelect = document.getElementById('depositNetworkSelect');
    const pairs = [...new Map(wallets.map(w => [w.asset + ':' + w.network, w])).values()];
    const assets = [...new Set(pairs.map(w => w.asset))];
    const selectedAsset = assets.includes(assetSelect.value) ? assetSelect.value : (assets[0] || '');
    assetSelect.innerHTML = assets.map(asset => '<option value="' + escapeHtml(asset) + '">' + escapeHtml(depositAssetLabel(asset)) + '</option>').join('');
    assetSelect.value = selectedAsset;
    const networks = pairs.filter(w => w.asset === selectedAsset);
    const selectedNetwork = networks.some(w => w.network === networkSelect.value) ? networkSelect.value : (networks[0]?.network || '');
    networkSelect.innerHTML = networks.map(w => '<option value="' + escapeHtml(w.network) + '">' + escapeHtml(depositNetworkLabel(w.network)) + '</option>').join('');
    networkSelect.value = selectedNetwork;
    const create = document.getElementById('depositCreateBtn');
    create.disabled = pairs.length === 0;
    status.textContent = pairs.length ? 'Доступные способы пополнения загружены.' : 'Владелец сайта ещё не настроил адреса для пополнения.';
    list.innerHTML = (data.deposits || []).map(d => `
      <article style="padding:12px;border:1px solid var(--border);border-radius:9px;background:rgba(0,0,0,.12);">
        <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;"><strong>${escapeHtml(d.asset)} · ${escapeHtml(depositNetworkLabel(d.network))} — ${escapeHtml(d.paymentAmount || d.amount)} к оплате</strong>${d.paymentAmount && d.paymentAmount !== d.amount ? '<div style="font-size:.78rem;color:var(--text-muted);margin-top:4px;">Вы указали: '+escapeHtml(d.amount)+' · Уникальная сумма заявки: '+escapeHtml(d.paymentAmount)+'</div>' : ''}<span style="font-size:.8rem;color:var(--text-muted);">${escapeHtml(depositStatusLabel(d.status))}</span></div>
        <p style="font-size:.78rem;color:var(--text-muted);margin:7px 0 3px;">Адрес получателя</p><code style="display:block;overflow-wrap:anywhere;user-select:all;">${escapeHtml(d.address)}</code>
        ${d.memo ? '<p style="font-size:.78rem;color:var(--text-muted);margin:8px 0 3px;">Memo / комментарий — обязательно укажите</p><code style="display:block;overflow-wrap:anywhere;user-select:all;">'+escapeHtml(d.memo)+'</code>' : ''}
        ${d.txHash ? '<p style="font-size:.78rem;color:var(--text-muted);margin:8px 0 3px;">Хэш транзакции</p><code style="display:block;overflow-wrap:anywhere;">'+escapeHtml(d.txHash)+'</code>' : ''}
        ${d.status === 'awaiting_payment' ? '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;"><input data-deposit-hash="'+escapeHtml(d.id)+'" maxlength="160" placeholder="Хэш транзакции" style="flex:1;min-width:190px;padding:9px;background:rgba(255,255,255,.06);border:1px solid var(--border);border-radius:8px;color:var(--text);"><button type="button" class="btn btn-outline" data-deposit-submit="'+escapeHtml(d.id)+'">Я оплатил</button></div>' : ''}
         ${d.status === 'pending_verification' ? '<p style="font-size:.78rem;color:var(--warning,#f0b44d);margin:8px 0 0;">Платёж ожидает независимой проверки. Баланс пока не пополнен.</p>' + '<button type="button" class="btn btn-outline" data-deposit-verify="'+escapeHtml(d.id)+'" style="margin-top:8px;">Проверить ещё раз</button>' : ''}
         ${d.status === 'verified' ? '<p style="font-size:.78rem;color:var(--success,#55c98a);margin:8px 0 0;">Платёж подтверждён, средства зачислены.</p>' : ''}
      </article>`).join('') || '<p class="empty-state">Заявок на пополнение пока нет.</p>';
    userDepositsBefore = data.nextBefore || null;
    const historyMore = document.getElementById('depositHistoryMoreBtn');
    if (historyMore) historyMore.style.display = userDepositsBefore ? '' : 'none';
  } catch (error) {
    status.textContent = error.message || 'Не удалось загрузить пополнения.';
  }
}
async function createDepositRequest() {
  const button = document.getElementById('depositCreateBtn');
  const amount = document.getElementById('depositAmountInput')?.value.trim();
  button.disabled = true;
  try {
    await showDepositInstructionsBeforeDeposit(async () => {
      const result = await apiRequest('/api/deposits', { method: 'POST', body: JSON.stringify({
        asset: document.getElementById('depositAssetSelect').value,
        network: document.getElementById('depositNetworkSelect').value,
        amount
      }) });
      document.getElementById('depositAmountInput').value = '';
      showToast('Заявка создана. Проверьте адрес и сумму.', 'success');
      await loadDepositPanel();
    });
  } catch (error) { showToast(error.message || 'Не удалось создать заявку', 'error'); }
  finally { button.disabled = false; }
}
async function retryDepositVerification(id, button) {
  button.disabled = true;
  try {
    const result = await apiRequest('/api/deposits/' + encodeURIComponent(id) + '/verify', { method: 'POST', body: '{}' });
    showToast(result.message || (result.credited ? 'Платёж подтверждён и зачислен.' : 'Транзакция пока не подтверждена.'), result.credited ? 'success' : 'info');
    await loadDepositPanel();
  } catch (error) { showToast(error.message || 'Не удалось проверить транзакцию', 'error'); }
  finally { button.disabled = false; }
}
async function submitDepositHash(id, button) {
  const input = document.querySelector('[data-deposit-hash="' + CSS.escape(id) + '"]');
  button.disabled = true;
  try {
    const result = await apiRequest('/api/deposits/' + encodeURIComponent(id) + '/transaction', {
      method: 'POST', body: JSON.stringify({ txHash: input?.value.trim() || '' })
    });
    showToast(result.message || 'Хэш отправлен. Ожидает проверки.', 'success');
    await loadDepositPanel();
  } catch (error) { showToast(error.message || 'Не удалось отправить хэш', 'error'); }
  finally { button.disabled = false; }
}
let activeAccountTab = 'overview';

function setAccountTab(tab) {
  const dashboard = document.getElementById('accountDashboard');
  if (!dashboard) return;
  const panels = [...dashboard.querySelectorAll('[data-account-panel]')];
  const target = panels.find(panel => panel.getAttribute('data-account-panel') === tab);
  if (!target) tab = 'overview';
  panels.forEach(panel => {
    const active = panel.getAttribute('data-account-panel') === tab;
    panel.hidden = !active;
    panel.classList.toggle('is-active', active);
  });
  dashboard.querySelectorAll('[data-account-tab]').forEach(button => {
    const active = button.getAttribute('data-account-tab') === tab;
    button.classList.toggle('active', active);
    if (button.classList.contains('account-nav-button')) {
      button.setAttribute('aria-current', active ? 'page' : 'false');
    }
  });
  activeAccountTab = tab;
}

function setupAccount() {
  document.getElementById('accountDashboard')?.addEventListener('click', event => {
    const trigger = event.target.closest('[data-account-tab]');
    if (!trigger || !document.getElementById('accountDashboard')?.contains(trigger)) return;
    setAccountTab(trigger.getAttribute('data-account-tab'));
  });
  document.getElementById('depositCreateBtn')?.addEventListener('click', createDepositRequest);
  document.getElementById('depositHistoryMoreBtn')?.addEventListener('click', loadMoreUserDeposits);
  ['userDepositPeriod','userDepositState','userDepositNetwork'].forEach(id => document.getElementById(id)?.addEventListener('change', loadDepositPanel));
  document.getElementById('depositAssetSelect')?.addEventListener('change', loadDepositPanel);
  document.getElementById('depositNetworkSelect')?.addEventListener('change', () => {});
  document.getElementById('depositRequestsList')?.addEventListener('click', event => {
    const verifyButton = event.target.closest('button[data-deposit-verify]');
    if (verifyButton) { retryDepositVerification(verifyButton.getAttribute('data-deposit-verify'), verifyButton); return; }
    const button = event.target.closest('button[data-deposit-submit]');
    if (button) submitDepositHash(button.getAttribute('data-deposit-submit'), button);
  });

  document.getElementById('authPasswordResetBtn')?.addEventListener('click', requestAccountPasswordReset);
  document.getElementById('authModeToggle')?.addEventListener('click', () => {
    authRegisterMode = !authRegisterMode;
    const title = document.getElementById('authTitle');
    const button = document.getElementById('authSubmitBtn');
    const toggle = document.getElementById('authModeToggle');
    title.textContent = authRegisterMode ? 'Создать аккаунт' : 'Вход в аккаунт';
    button.textContent = authRegisterMode ? 'Зарегистрироваться' : 'Войти';
    toggle.textContent = authRegisterMode ? 'Уже есть аккаунт? Войти' : 'Нет аккаунта? Зарегистрироваться';
    document.getElementById('authPassword').setAttribute('autocomplete', authRegisterMode ? 'new-password' : 'current-password');
    const resetButton = document.getElementById('authPasswordResetBtn');
    if (resetButton) resetButton.style.display = authRegisterMode ? 'none' : '';
  });
  document.getElementById('authForm')?.addEventListener('submit', async event => {
    event.preventDefault();
    const email = document.getElementById('authEmail').value.trim();
    const password = document.getElementById('authPassword').value;
    const button = document.getElementById('authSubmitBtn');
    button.disabled = true;
    try {
      const wasRegister = authRegisterMode;
      const deviceKeyPair = await bmCreateLoginDeviceKey();
      const endpoint = authRegisterMode ? '/api/auth/register' : '/api/auth/login';
      let result = await apiRequest(endpoint, { method: 'POST', body: JSON.stringify({ email, password, devicePublicKey: deviceKeyPair.publicKey }) });
      if (!wasRegister && result.twoFactorRequired) {
        const code = window.prompt('Введите шестизначный код из приложения-аутентификатора или один резервный код:');
        if (code === null) throw new Error('Вход отменён. Полноценная сессия не создавалась.');
        result = await apiRequest('/api/auth/login/2fa', {
          method: 'POST',
          body: JSON.stringify({ challengeToken: result.challengeToken, code: code.trim(), devicePublicKey: deviceKeyPair.publicKey })
        });
      }
      if (!result.user) throw new Error('Сервер не завершил авторизацию. Повторите вход.');
      await bmSaveDeviceKeyForSession(result.user.sessionId, deviceKeyPair);
      currentUser = result.user;
      isAdmin = !!currentUser.isAdmin;
      document.getElementById('authPassword').value = '';
      if (authRegisterMode) {
        authRegisterMode = false;
        document.getElementById('authTitle').textContent = 'Вход в аккаунт';
        document.getElementById('authSubmitBtn').textContent = 'Войти';
        document.getElementById('authModeToggle').textContent = 'Нет аккаунта? Зарегистрироваться';
      }
      if (currentUser.isAdmin) { await loadProducts(); await migrateLegacyProducts(); }
      await loadOrders();
      refreshAccountUI();
      showToast(wasRegister ? (result.emailVerificationSent ? 'Аккаунт создан. Проверьте почту для подтверждения email.' : 'Аккаунт создан') : 'Вы вошли в аккаунт', 'success');
      if (currentUser.isAdmin) navigateTo('admin');
    } catch (error) {
      showToast(error.message, 'error');
    } finally { button.disabled = false; }
  });
  document.getElementById('accountLogoutBtn')?.addEventListener('click', logout);
  document.getElementById('accountPasswordChangeBtn')?.addEventListener('click', changeAccountPassword);
  document.getElementById('accountProfileSaveBtn')?.addEventListener('click', saveAccountProfile);
  document.getElementById('accountDataExportBtn')?.addEventListener('click', exportAccountData);
  document.getElementById('accountPrimaryEmailRequestBtn')?.addEventListener('click', () => requestAccountEmailChange('primary'));
  document.getElementById('accountBackupEmailRequestBtn')?.addEventListener('click', () => requestAccountEmailChange('backup'));
  document.getElementById('securityRefreshBtn')?.addEventListener('click', loadSecuritySessions);
  document.getElementById('securityEventsRefreshBtn')?.addEventListener('click', loadSecurityEvents);
  document.getElementById('securityNotificationsReadBtn')?.addEventListener('click', markSecurityNotificationsRead);
  document.getElementById('securityNotificationsList')?.addEventListener('click', handleSecurityNotificationClick);
  document.getElementById('securityRevokeOthersBtn')?.addEventListener('click', revokeOtherSecuritySessions);
  document.getElementById('securitySessionsList')?.addEventListener('click', handleSecuritySessionListClick);
  document.getElementById('accountLoginLockBtn')?.addEventListener('click', toggleAccountLoginLock);
  document.getElementById('accountTotpSetupBtn')?.addEventListener('click', startTotpSetup);
  document.getElementById('accountTotpConfirmBtn')?.addEventListener('click', confirmTotpSetup);
  document.getElementById('accountTotpDisableBtn')?.addEventListener('click', disableTotp);
  document.getElementById('accountTotpRecoveryCloseBtn')?.addEventListener('click', () => {
    const box = document.getElementById('accountTotpRecoveryBox');
    if (box) box.style.display = 'none';
    const codes = document.getElementById('accountTotpRecoveryCodes');
    if (codes) codes.textContent = '';
  });
  document.getElementById('sessionRenewalBtn')?.addEventListener('click', renewCurrentSession);
  document.getElementById('passkeyRegisterBtn')?.addEventListener('click', registerAccountPasskey);
  document.getElementById('passkeyRecoverBtn')?.addEventListener('click', recoverAccountPasskeys);
  document.getElementById('passkeyList')?.addEventListener('click', event => {
    const button = event.target.closest('button[data-passkey-revoke]');
    if (button) revokeAccountPasskey(button.getAttribute('data-passkey-revoke'), button);
  });
}

function refreshAccountUI() {
  const authPanel = document.getElementById('authPanel');
  const dashboard = document.getElementById('accountDashboard');
  const nav = document.getElementById('accountNav');
  const adminNav = document.getElementById('adminNav');
  if (adminNav) adminNav.style.display = currentUser && currentUser.isAdmin ? '' : 'none'; 
  if (!authPanel || !dashboard) return;
  authPanel.style.display = currentUser ? 'none' : 'block';
  dashboard.style.display = currentUser ? 'block' : 'none';
  setAccountTab(currentUser ? activeAccountTab : 'overview');
  if (nav) nav.textContent = currentUser ? 'Аккаунт' : 'Войти';
  const email = document.getElementById('accountEmail');
  const accountId = document.getElementById('accountStableId');
  const role = document.getElementById('accountRole');
  if (email) email.textContent = currentUser ? currentUser.email : '';
  if (accountId) accountId.textContent = currentUser ? (currentUser.accountId || ('BM-' + String(currentUser.id).padStart(8, '0'))) : '';
  if (role) role.textContent = currentUser ? (currentUser.isAdmin ? 'Владелец сайта' : 'Покупатель') : '';
  renderMyOrders();
  if (currentUser) {
    loadAccountProfile();
    loadDepositPanel();
    loadSecuritySessions();
    loadSecurityEvents();
    loadSecurityNotifications();
    loadAccountLoginLock();
    loadSessionRenewalStatus();
    loadTotpStatus();
    loadPasskeyStatus();
  } else {
    accountLoginLocked = false;
    renderAccountLoginLock();
    const securityList = document.getElementById('securitySessionsList');
    const securityStatus = document.getElementById('securitySessionsStatus');
    if (securityList) securityList.innerHTML = '';
    if (securityStatus) securityStatus.textContent = 'Войдите в аккаунт, чтобы просматривать устройства.';
    const eventsList = document.getElementById('securityEventsList');
    const eventsStatus = document.getElementById('securityEventsStatus');
    if (eventsList) eventsList.innerHTML = '';
    if (eventsStatus) eventsStatus.textContent = 'Войдите в аккаунт, чтобы просматривать историю безопасности.';
    const notificationList = document.getElementById('securityNotificationsList');
    const notificationStatus = document.getElementById('securityNotificationsStatus');
    const notificationBadge = document.getElementById('securityNotificationsBadge');
    if (notificationList) notificationList.innerHTML = '';
    if (notificationStatus) notificationStatus.textContent = 'Войдите в аккаунт, чтобы получать предупреждения.';
    if (notificationBadge) notificationBadge.style.display = 'none';
    const passkeyPanel = document.getElementById('passkeySecurityPanel');
    if (passkeyPanel) passkeyPanel.style.display = 'none';
    const profileName = document.getElementById('accountProfileName');
    const profileBio = document.getElementById('accountProfileBio');
    if (profileName) profileName.value = '';
    if (profileBio) profileBio.value = '';
    ['accountPrimaryEmailNew','accountBackupEmailNew','accountEmailChangePassword','accountEmailChangeTotp'].forEach(id => { const field = document.getElementById(id); if (field) field.value = ''; });
    const emailPending = document.getElementById('accountEmailPending'); if (emailPending) emailPending.textContent = 'Нет ожидающих запросов.';
  }
}

let accountLoginLocked = false;

// BERSERK_SECURITY_UI_V1
let securitySessionsCache = [];

function renderAccountLoginLock() {
  const status = document.getElementById('accountLoginLockStatus');
  const button = document.getElementById('accountLoginLockBtn');
  if (status) status.textContent = accountLoginLocked
    ? 'Новые входы запрещены. Уже открытые сессии продолжают работать.'
    : 'Новые входы в аккаунт разрешены.';
  if (button) button.textContent = accountLoginLocked ? 'Разрешить новые входы' : 'Запретить новые входы';
}

async function loadAccountProfile() {
  if (!currentUser) return;
  const nameInput = document.getElementById('accountProfileName');
  const bioInput = document.getElementById('accountProfileBio');
  const status = document.getElementById('accountProfileStatus');
  if (!nameInput || !bioInput) return;
  try {
    const profile = await apiRequest('/api/auth/profile');
    nameInput.value = String(profile.displayName || '');
    bioInput.value = String(profile.bio || '');
    const primary = document.getElementById('accountPrimaryEmailCurrent');
    const backup = document.getElementById('accountBackupEmailCurrent');
    const backupState = document.getElementById('accountBackupEmailState');
    if (primary) primary.textContent = String(profile.email || '');
    const primaryState = document.getElementById('accountPrimaryEmailState');
    if (primaryState) primaryState.textContent = profile.emailVerified ? 'Подтверждён' : 'Статус подтверждения не проверен';
    if (backup) backup.textContent = profile.backupEmail || 'Не указан';
    if (backupState) backupState.textContent = profile.backupEmailVerified ? 'Подтверждён' : (profile.backupEmail ? 'Не подтверждён' : 'Не настроен');
    const pending = document.getElementById('accountEmailPending');
    if (pending) pending.textContent = (profile.pendingEmailChange || []).map(item => (item.purpose === 'primary' ? 'Основной: ' : 'Резервный: ') + item.targetEmail + ' — ожидает подтверждения').join(' · ') || 'Нет ожидающих запросов.';
    if (status) status.textContent = 'Профиль загружен.';
  } catch (error) {
    if (status) status.textContent = error.message || 'Не удалось загрузить профиль.';
  }
}

async function requestAccountEmailChange(purpose) {
  const isPrimary = purpose === 'primary';
  const emailInput = document.getElementById(isPrimary ? 'accountPrimaryEmailNew' : 'accountBackupEmailNew');
  const passwordInput = document.getElementById('accountEmailChangePassword');
  const totpInput = document.getElementById('accountEmailChangeTotp');
  const status = document.getElementById('accountEmailChangeStatus');
  const button = document.getElementById(isPrimary ? 'accountPrimaryEmailRequestBtn' : 'accountBackupEmailRequestBtn');
  const email = String(emailInput?.value || '').trim().toLowerCase();
  const password = String(passwordInput?.value || '');
  const totpCode = String(totpInput?.value || '').trim();
  if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email) || email.length > 254) {
    showToast('Введите корректный email.', 'error');
    emailInput?.focus();
    return;
  }
  if (!password) {
    showToast('Введите текущий пароль.', 'error');
    passwordInput?.focus();
    return;
  }
  if (button) button.disabled = true;
  if (status) status.textContent = 'Проверяем данные и отправляем письмо…';
  try {
    const result = await apiRequest('/api/auth/email-change', {
      method: 'POST',
      body: JSON.stringify({ purpose, email, password, totpCode })
    });
    if (emailInput) emailInput.value = '';
    if (passwordInput) passwordInput.value = '';
    if (totpInput) totpInput.value = '';
    if (status) status.textContent = result.message || 'Письмо отправлено.';
    showToast('Письмо подтверждения отправлено.', 'success');
    await loadAccountProfile();
  } catch (error) {
    if (status) status.textContent = error.message || 'Не удалось отправить подтверждение.';
    showToast(error.message || 'Не удалось отправить подтверждение.', 'error');
  } finally {
    if (button) button.disabled = false;
  }
}

async function exportAccountData() {
  const button = document.getElementById('accountDataExportBtn');
  const status = document.getElementById('accountDataExportStatus');
  if (button) button.disabled = true;
  if (status) status.textContent = 'Готовим архив данных…';
  try {
    const data = await apiRequest('/api/auth/export');
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json;charset=utf-8' });
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const accountId = String(data.account?.id || 'account').replace(/[^a-zA-Z0-9_-]/g, '');
    const date = new Date(data.generatedAt || Date.now()).toISOString().slice(0, 10);
    link.href = objectUrl;
    link.download = 'berserk-market-account-' + accountId + '-' + date + '.json';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
    if (status) status.textContent = 'Экспорт подготовлен. Храните файл в безопасном месте: он содержит персональные данные и историю заказов.';
    showToast('Данные аккаунта подготовлены к скачиванию.', 'success');
  } catch (error) {
    if (status) status.textContent = error.message || 'Не удалось подготовить экспорт.';
    showToast(error.message || 'Не удалось подготовить экспорт.', 'error');
  } finally {
    if (button) button.disabled = false;
  }
}

async function saveAccountProfile() {
  const nameInput = document.getElementById('accountProfileName');
  const bioInput = document.getElementById('accountProfileBio');
  const status = document.getElementById('accountProfileStatus');
  const button = document.getElementById('accountProfileSaveBtn');
  const displayName = String(nameInput?.value || '').trim();
  const bio = String(bioInput?.value || '').trim();
  if (displayName && (displayName.length < 2 || displayName.length > 32)) {
    showToast('Имя профиля должно содержать от 2 до 32 символов.', 'error');
    nameInput?.focus();
    return;
  }
  if (bio.length > 240) {
    showToast('Описание профиля не должно превышать 240 символов.', 'error');
    bioInput?.focus();
    return;
  }
  if (button) button.disabled = true;
  try {
    const result = await apiRequest('/api/auth/profile', {
      method: 'PUT',
      body: JSON.stringify({ displayName, bio })
    });
    if (nameInput) nameInput.value = result.displayName || '';
    if (bioInput) bioInput.value = result.bio || '';
    if (status) status.textContent = 'Изменения сохранены.';
    showToast('Профиль обновлён.', 'success');
  } catch (error) {
    if (status) status.textContent = error.message || 'Не удалось сохранить профиль.';
    showToast(error.message || 'Не удалось сохранить профиль.', 'error');
  } finally {
    if (button) button.disabled = false;
  }
}

async function changeAccountPassword() {
  const currentInput = document.getElementById('accountPasswordCurrent');
  const nextInput = document.getElementById('accountPasswordNew');
  const confirmInput = document.getElementById('accountPasswordConfirm');
  const totpInput = document.getElementById('accountPasswordTotp');
  const button = document.getElementById('accountPasswordChangeBtn');
  const currentPassword = currentInput?.value || '';
  const newPassword = nextInput?.value || '';
  const confirmPassword = confirmInput?.value || '';
  const revokeOtherSessions = !!document.getElementById('accountPasswordRevokeOthers')?.checked;
  if (!currentPassword || !newPassword) {
    showToast('Введите текущий и новый пароль.', 'error');
    (!currentPassword ? currentInput : nextInput)?.focus();
    return;
  }
  if (newPassword.length < 12) {
    showToast('Новый пароль должен содержать минимум 12 символов.', 'error');
    nextInput?.focus();
    return;
  }
  if (newPassword !== confirmPassword) {
    showToast('Подтверждение нового пароля не совпадает.', 'error');
    confirmInput?.focus();
    return;
  }
  const message = revokeOtherSessions
    ? 'Изменить пароль и завершить все остальные активные сессии? Текущая сессия останется открытой.'
    : 'Изменить пароль? Остальные активные сессии продолжат работать.';
  if (!window.confirm(message)) return;
  if (button) button.disabled = true;
  try {
    const result = await apiRequest('/api/auth/password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword, revokeOtherSessions, totpCode: totpInput?.value || '' })
    });
    if (currentInput) currentInput.value = '';
    if (nextInput) nextInput.value = '';
    if (confirmInput) confirmInput.value = '';
    if (totpInput) totpInput.value = '';
    if (currentUser) currentUser.isRootSession = !!result.isRootSession;
    showToast('Пароль успешно изменён. Завершено сессий: ' + Number(result.revokedSessions || 0) + '.', 'success');
    await Promise.all([loadSecuritySessions(), loadSecurityEvents(), loadSecurityNotifications(), loadPasskeyStatus()]);
  } catch (error) {
    showToast(error.message || 'Не удалось изменить пароль.', 'error');
  } finally {
    if (button) button.disabled = false;
  }
}

async function loadAccountLoginLock() {
  if (!currentUser) return;
  const status = document.getElementById('accountLoginLockStatus');
  try {
    const result = await apiRequest('/api/auth/login-lock');
    accountLoginLocked = !!result.loginLocked;
    renderAccountLoginLock();
  } catch (error) {
    if (status) status.textContent = 'Не удалось загрузить настройку запрета входов.';
  }
}

async function toggleAccountLoginLock() {
  const passwordInput = document.getElementById('accountLoginLockPassword');
  const button = document.getElementById('accountLoginLockBtn');
  const password = passwordInput?.value || '';
  if (!password) {
    showToast('Введите текущий пароль для изменения настройки.', 'error');
    passwordInput?.focus();
    return;
  }
  const enabled = !accountLoginLocked;
  const message = enabled
    ? 'Запретить новые входы в этот аккаунт? Уже открытые сессии продолжат работать. Не выходите из последней активной сессии.'
    : 'Разрешить новые входы в этот аккаунт?';
  if (!window.confirm(message)) return;
  if (button) button.disabled = true;
  try {
    const result = await apiRequest('/api/auth/login-lock', {
      method: 'POST',
      body: JSON.stringify({ enabled, password, totpCode: document.getElementById('accountLoginLockTotpCode')?.value || '' })
    });
    accountLoginLocked = !!result.loginLocked;
    if (passwordInput) passwordInput.value = '';
    const lockTotpInput = document.getElementById('accountLoginLockTotpCode');
    if (lockTotpInput) lockTotpInput.value = '';
    renderAccountLoginLock();
    showToast(accountLoginLocked ? 'Новые входы запрещены' : 'Новые входы разрешены', 'success');
  } catch (error) {
    showToast(error.message, 'error');
  } finally {
    if (button) button.disabled = false;
  }
}
// BERSERK_SESSION_RENEWAL_V1
function renderSessionRenewalStatus(data) {
  const status = document.getElementById('sessionRenewalStatus');
  const button = document.getElementById('sessionRenewalBtn');
  if (!status || !button) return;
  const expiresAt = Number(data?.expiresAt);
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
    status.textContent = 'Срок действия сессии истёк. Войдите в аккаунт заново.';
    button.disabled = true;
    return;
  }
  button.disabled = false;
  const remainingMs = expiresAt - Date.now();
  const expiresText = new Date(expiresAt).toLocaleString('ru-RU');
  if (remainingMs <= 24 * 60 * 60 * 1000) {
    status.textContent = `Сессия истекает в ближайшие 24 часа (${expiresText}). Рекомендуем продлить её сейчас.`;
  } else if (remainingMs <= 7 * 24 * 60 * 60 * 1000) {
    status.textContent = `До окончания сессии менее 7 дней. Дата истечения: ${expiresText}.`;
  } else {
    const days = Math.ceil(remainingMs / 86400000);
    status.textContent = `Сессия действует до ${expiresText}. Осталось примерно ${days} дн. Продлить можно заранее.`;
  }
}

async function loadSessionRenewalStatus() {
  if (!currentUser) return;
  const status = document.getElementById('sessionRenewalStatus');
  const button = document.getElementById('sessionRenewalBtn');
  try {
    const data = await apiRequest('/api/auth/session-renewal');
    renderSessionRenewalStatus(data);
  } catch (error) {
    if (status) status.textContent = 'Не удалось загрузить срок действия сессии: ' + error.message;
    if (button) button.disabled = true;
  }
}

async function renewCurrentSession() {
  const passwordInput = document.getElementById('sessionRenewalPassword');
  const button = document.getElementById('sessionRenewalBtn');
  const password = passwordInput?.value || '';
  if (!password) {
    showToast('Введите текущий пароль для продления сессии.', 'error');
    passwordInput?.focus();
    return;
  }
  if (!window.confirm('Продлить текущую сессию ещё на 30 дней? Её ID и первоначальный возраст для ограничений безопасности сохранятся.')) return;
  if (button) button.disabled = true;
  try {
    const result = await apiRequest('/api/auth/session-renewal', {
      method: 'POST',
      body: JSON.stringify({ password, totpCode: document.getElementById('sessionRenewalTotpCode')?.value || '' })
    });
    if (passwordInput) passwordInput.value = '';
    const renewalTotpInput = document.getElementById('sessionRenewalTotpCode');
    if (renewalTotpInput) renewalTotpInput.value = '';
    showToast('Сессия продлена ещё на 30 дней', 'success');
    renderSessionRenewalStatus(result);
    await loadSecuritySessions();
  } catch (error) {
    showToast(error.message, 'error');
  } finally {
    if (button) button.disabled = false;
  }
}
// BERSERK_TOTP_UI_V1: enrollment uses a manual TOTP key; secrets and recovery codes are not stored in browser storage.
let accountTotpEnabled = false;
async function loadTotpStatus() {
  if (!currentUser) return;
  const status = document.getElementById('accountTotpStatus');
  const setup = document.getElementById('accountTotpSetupControls');
  const disable = document.getElementById('accountTotpDisableControls');
  if (status) status.textContent = 'Загрузка состояния 2FA…';
  try {
    const result = await apiRequest('/api/auth/2fa/status');
    accountTotpEnabled = !!result.enabled;
    if (status) status.textContent = accountTotpEnabled
      ? `2FA включена. Осталось резервных кодов: ${Number(result.recoveryCodesRemaining || 0)}.`
      : '2FA выключена. Владелец должен включить её из этой действующей сессии; после включения новые входы потребуют код.';
    if (setup) setup.style.display = accountTotpEnabled ? 'none' : 'flex';
    if (disable) disable.style.display = accountTotpEnabled ? 'flex' : 'none';
    renderOptionalTotpInputs(accountTotpEnabled);
  } catch (error) {
    renderOptionalTotpInputs(true);
    if (status) status.textContent = 'Не удалось загрузить состояние 2FA: ' + error.message;
  }
}
function renderOptionalTotpInputs(enabled) {
  document.querySelectorAll('[data-totp-optional]').forEach(field => {
    field.hidden = !enabled;
  });
}
async function startTotpSetup() {
  const passwordInput = document.getElementById('accountTotpPassword');
  const password = passwordInput?.value || '';
  if (!password) { showToast('Введите текущий пароль для настройки 2FA.', 'error'); passwordInput?.focus(); return; }
  const button = document.getElementById('accountTotpSetupBtn');
  if (button) button.disabled = true;
  try {
    const result = await apiRequest('/api/auth/2fa/setup', { method: 'POST', body: JSON.stringify({ password }) });
    const secret = document.getElementById('accountTotpSecret');
    const pending = document.getElementById('accountTotpPending');
    if (secret) secret.textContent = result.secret;
    if (pending) pending.style.display = 'block';
    if (passwordInput) passwordInput.value = '';
    showToast('Добавьте ключ в приложение-аутентификатор и подтвердите кодом.', 'success');
  } catch (error) { showToast(error.message, 'error'); }
  finally { if (button) button.disabled = false; }
}
async function confirmTotpSetup() {
  const codeInput = document.getElementById('accountTotpConfirmCode');
  const code = codeInput?.value || '';
  if (!/^\d{6}$/.test(code.trim())) { showToast('Введите шестизначный код из приложения.', 'error'); codeInput?.focus(); return; }
  const button = document.getElementById('accountTotpConfirmBtn');
  if (button) button.disabled = true;
  try {
    const result = await apiRequest('/api/auth/2fa/confirm', { method: 'POST', body: JSON.stringify({ code: code.trim() }) });
    const pending = document.getElementById('accountTotpPending');
    const secret = document.getElementById('accountTotpSecret');
    const box = document.getElementById('accountTotpRecoveryBox');
    const codes = document.getElementById('accountTotpRecoveryCodes');
    if (pending) pending.style.display = 'none';
    if (secret) secret.textContent = '';
    if (codeInput) codeInput.value = '';
    if (codes) codes.textContent = (result.recoveryCodes || []).join('\n');
    if (box) box.style.display = 'block';
    showToast('2FA включена. Сохраните резервные коды — повторно они не появятся.', 'success');
    await loadTotpStatus();
  } catch (error) { showToast(error.message, 'error'); }
  finally { if (button) button.disabled = false; }
}
async function disableTotp() {
  const password = document.getElementById('accountTotpDisablePassword')?.value || '';
  const code = document.getElementById('accountTotpDisableCode')?.value || '';
  if (!password || !code) { showToast('Введите пароль и код 2FA или резервный код.', 'error'); return; }
  if (!window.confirm('Отключить 2FA? Это чувствительное действие доступно только после 7 дней с момента входа с этого устройства.')) return;
  const button = document.getElementById('accountTotpDisableBtn');
  if (button) button.disabled = true;
  try {
    await apiRequest('/api/auth/2fa/disable', { method: 'POST', body: JSON.stringify({ password, code }) });
    const passwordInput = document.getElementById('accountTotpDisablePassword');
    const codeInput = document.getElementById('accountTotpDisableCode');
    if (passwordInput) passwordInput.value = '';
    if (codeInput) codeInput.value = '';
    showToast('2FA отключена.', 'success');
    await loadTotpStatus();
  } catch (error) { showToast(error.message, 'error'); }
  finally { if (button) button.disabled = false; }
}
function formatSecurityDate(value) {
  const timestamp = Number(value);
  if (!Number.isFinite(timestamp) || timestamp <= 0) return 'Неизвестно';
  return new Date(timestamp).toLocaleString('ru-RU');
}

function getSecurityDeviceLabel(session) {
  const ua = String(session.userAgent || session.deviceName || '');
  if (!ua || ua === 'Unknown device') return 'Неизвестное устройство';
  let platform = 'Устройство';
  if (/Windows/i.test(ua)) platform = 'Windows';
  else if (/Android/i.test(ua)) platform = 'Android';
  else if (/iPhone|iPad|iPod/i.test(ua)) platform = 'iOS';
  else if (/Mac OS|Macintosh/i.test(ua)) platform = 'macOS';
  else if (/Linux/i.test(ua)) platform = 'Linux';
  let browser = 'Браузер не определён';
  let match;
  if ((match = ua.match(/YaBrowser\/([0-9.]+)/i))) browser = 'Yandex Browser ' + match[1];
  else if ((match = ua.match(/Edg\/([0-9.]+)/i))) browser = 'Microsoft Edge ' + match[1];
  else if ((match = ua.match(/Firefox\/([0-9.]+)/i))) browser = 'Firefox ' + match[1];
  else if ((match = ua.match(/Chrome\/([0-9.]+)/i))) browser = 'Chrome ' + match[1];
  else if (/Safari/i.test(ua)) browser = 'Safari';
  return platform + ' · ' + browser;
}

// BERSERK_BROWSER_CLIENTS_UI_V1
function renderSecuritySessions(data) {
  const list = document.getElementById('securitySessionsList');
  const status = document.getElementById('securitySessionsStatus');
  const revokeOthersButton = document.getElementById('securityRevokeOthersBtn');
  if (!list) return;
  const sessions = Array.isArray(data.sessions) ? data.sessions : [];
  securitySessionsCache = sessions;
  const otherSessionCount = sessions.filter(session => !session.current).length;
  const connectionCount = sessions.reduce((sum, session) => sum + (Array.isArray(session.clients) ? session.clients.length : 0), 0);
  if (revokeOthersButton) revokeOthersButton.disabled = otherSessionCount === 0;
  if (status) {
    status.textContent = 'Активных сессий: ' + sessions.length + '. Обнаружено браузерных подключений: ' + connectionCount +
      '. Если несколько браузеров используют один токен, завершение подключения завершит всю общую сессию.';
  }
  if (!sessions.length) {
    list.innerHTML = '<p class="empty-state">Активных сессий не найдено.</p>';
    return;
  }
  list.innerHTML = sessions.map(session => {
    const created = escapeHtml(formatSecurityDate(session.createdAt));
    const currentTag = session.current
      ? '<span style="display:inline-block;color:var(--success, #35c98a);font-size:.78rem;font-weight:600;margin-top:5px;">Текущая сессия</span>'
      : '';
    const rootTag = session.root
      ? '<span style="display:inline-block;color:#f5d9a0;font-size:.76rem;font-weight:600;margin:5px 0 0 8px;">Корневая сессия</span>'
      : '';
    const expires = session.expiresAt
      ? '<div style="color:var(--text-muted);font-size:.76rem;margin-top:5px;">Истекает: ' + escapeHtml(formatSecurityDate(session.expiresAt)) + '</div>'
      : '';
    const clients = Array.isArray(session.clients) ? session.clients : [];
    const clientsMarkup = clients.length
      ? '<div style="display:grid;gap:9px;margin-top:12px;">' + clients.map(client => {
          const label = escapeHtml(getSecurityDeviceLabel(client));
          const firstSeen = escapeHtml(formatSecurityDate(client.createdAt));
          const lastSeen = escapeHtml(formatSecurityDate(client.lastSeenAt));
          const ip = client.ipAddress
            ? '<div style="color:var(--text-muted);font-size:.76rem;margin-top:3px;">IP: ' + escapeHtml(client.ipAddress) + '</div>'
            : '';
          const clientCurrent = client.current
            ? '<span style="display:inline-block;color:var(--success, #35c98a);font-size:.76rem;font-weight:600;margin-top:4px;">Этот браузер</span>'
            : '<span style="display:inline-block;color:var(--text-muted);font-size:.76rem;margin-top:4px;">Другое подключение</span>';
          const revokeButton = client.current ? '' :
            '<button type="button" class="btn btn-outline" data-security-revoke="' + escapeHtml(session.id) +
            '" data-security-client="' + escapeHtml(client.id) +
            '" style="white-space:nowrap;margin-top:7px;">Завершить всю сессию</button>';
          return '<div style="padding:10px;border:1px solid var(--border, rgba(255,255,255,.1));border-radius:9px;background:rgba(255,255,255,.02);">' +
            '<div style="font-weight:600;overflow-wrap:anywhere;">' + label + '</div>' +
            '<div style="color:var(--text-muted);font-size:.76rem;margin-top:4px;">Подключение обнаружено: ' + firstSeen + '</div>' +
            '<div style="color:var(--text-muted);font-size:.76rem;margin-top:3px;">Последняя активность: ' + lastSeen + '</div>' +
            ip + clientCurrent + (revokeButton ? '<div>' + revokeButton + '</div>' : '') +
            '</div>';
        }).join('') + '</div>'
      : '<div style="color:var(--text-muted);font-size:.8rem;margin-top:8px;">' +
        escapeHtml(getSecurityDeviceLabel(session)) +
        (session.ipAddress ? ' · IP: ' + escapeHtml(session.ipAddress) : '') +
        '<br>Последняя активность: ' + escapeHtml(formatSecurityDate(session.lastSeenAt)) +
        '</div>' +
        (!session.current ? '<button type="button" class="btn btn-outline" data-security-revoke="' + escapeHtml(session.id) +
          '" style="white-space:nowrap;margin-top:8px;">Завершить сессию</button>' : '');
    return '<article style="padding:14px;border:1px solid var(--border, rgba(255,255,255,.12));border-radius:12px;background:rgba(255,255,255,.025);">' +
      '<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">' +
      '<div><div style="font-weight:600;">Сессия · вход ' + created + '</div>' + currentTag + rootTag + '</div></div>' +
      expires + clientsMarkup +
      '</article>';
  }).join('');
}


async function loadPasskeyStatus() {
  const panel = document.getElementById('passkeySecurityPanel');
  const status = document.getElementById('passkeySecurityStatus');
  const button = document.getElementById('passkeyRegisterBtn');
  const recoverButton = document.getElementById('passkeyRecoverBtn');
  const list = document.getElementById('passkeyList');
  if (!panel || !currentUser) return;
  panel.style.display = currentUser.isRootSession ? 'block' : 'none';
  if (!currentUser.isRootSession) return;
  try {
    const data = await apiRequest('/api/auth/passkeys/status');
    const passkeys = Array.isArray(data.passkeys) ? data.passkeys : [];
    if (recoverButton) recoverButton.style.display = Number(data.count || 0) > 0 ? '' : 'none';
    if (status) status.textContent = data.count
      ? 'Зарегистрировано ключей доступа: ' + data.count + '. Для каждого изменяющего действия требуется подтверждение.'
      : 'Windows Hello / FIDO2 не включён. Изменения и пополнения доступны без этого подтверждения.';
    if (button) button.textContent = data.count ? 'Добавить ещё один ключ доступа' : 'Зарегистрировать Windows Hello / FIDO2';
    if (list) list.innerHTML = passkeys.length ? passkeys.map(item => {
      const transports = Array.isArray(item.transports) && item.transports.length ? item.transports.join(', ') : 'не указан';
      const deviceType = item.deviceType === 'multiDevice' ? 'Синхронизируемый ключ' : 'Ключ одного устройства';
      const backup = item.backedUp ? ' · резервная копия доступна' : '';
      const created = escapeHtml(formatSecurityDate(item.createdAt));
      const lastUsed = item.lastUsedAt ? escapeHtml(formatSecurityDate(item.lastUsedAt)) : 'ещё не использовался';
      const id = encodeURIComponent(String(item.id || ''));
      const deleteButton = passkeys.length > 1
        ? '<button type="button" class="btn btn-outline" data-passkey-revoke="' + escapeHtml(id) + '" style="margin-top:9px;">Удалить этот ключ</button>'
        : '<p style="color:var(--text-muted);font-size:.76rem;margin:8px 0 0;">Последний ключ защищён от обычного удаления.</p>';
      return '<article style="padding:11px 12px;border:1px solid var(--border, rgba(255,255,255,.1));border-radius:9px;">' +
        '<strong>' + escapeHtml(item.label || 'Ключ доступа') + '</strong>' +
        '<div style="color:var(--text-muted);font-size:.76rem;margin-top:4px;">Добавлен: ' + created + '</div>' +
        '<div style="color:var(--text-muted);font-size:.76rem;margin-top:3px;">Последнее использование: ' + lastUsed + '</div>' +
        '<div style="color:var(--text-muted);font-size:.76rem;margin-top:3px;">' + escapeHtml(deviceType + backup + ' · транспорт: ' + transports) + '</div>' +
        deleteButton + '</article>';
    }).join('') : '<p class="empty-state">Ключи доступа пока не зарегистрированы.</p>';
  } catch (error) {
    if (status) status.textContent = error.message || 'Не удалось проверить ключи доступа.';
    if (list) list.innerHTML = '<p class="empty-state">Не удалось загрузить список ключей.</p>';
  }
}

async function revokeAccountPasskey(encodedId, button) {
  const credentialId = decodeURIComponent(String(encodedId || ''));
  if (!credentialId || !window.confirm('Удалить выбранный ключ доступа? Для подтверждения потребуется Windows Hello / FIDO2. Последний ключ удалить нельзя.')) return;
  if (button) button.disabled = true;
  try {
    await apiRequest('/api/auth/passkeys/' + encodeURIComponent(credentialId), { method: 'DELETE' });
    showToast('Ключ доступа удалён.', 'success');
    await loadPasskeyStatus();
    await loadSecurityEvents();
  } catch (error) {
    if (button) button.disabled = false;
    showToast(error.message || 'Не удалось удалить ключ доступа.', 'error');
  }
}

async function registerAccountPasskey() {
  const button = document.getElementById('passkeyRegisterBtn');
  const status = document.getElementById('passkeySecurityStatus');
  if (!window.PublicKeyCredential || !navigator.credentials?.create) {
    showToast('Браузер не поддерживает регистрацию WebAuthn. Используйте актуальный браузер через localhost или HTTPS.', 'error');
    return;
  }
  const password = window.prompt('Введите текущий пароль аккаунта для регистрации ключа доступа:');
  if (password === null || !password) return;
  let totpCode = '';
  try {
    const currentStatus = await apiRequest('/api/auth/passkeys/status');
    if (currentStatus.totpEnabled) {
      totpCode = window.prompt('Введите код 2FA или один резервный код:') || '';
      if (!totpCode) throw new Error('Регистрация отменена: требуется подтверждение 2FA.');
    }
    if (button) button.disabled = true;
    if (status) status.textContent = 'Подготавливаем регистрацию ключа…';
    const challenge = await apiRequest('/api/auth/passkeys/register-options', {
      method: 'POST', body: JSON.stringify({ password, totpCode })
    });
    const credential = await navigator.credentials.create({ publicKey: preparePublicKeyOptions(challenge.options) });
    if (!credential) throw new Error('Регистрация ключа доступа отменена.');
    await apiRequest('/api/auth/passkeys/register-verify', {
      method: 'POST', body: JSON.stringify({ requestId: challenge.requestId, response: serializeWebAuthnCredential(credential) })
    });
    showToast('Ключ доступа зарегистрирован', 'success');
    await loadPasskeyStatus();
    await loadSecurityEvents();
  } catch (error) {
    if (status) status.textContent = error.message || 'Не удалось зарегистрировать ключ доступа.';
    showToast(error.message || 'Не удалось зарегистрировать ключ доступа.', 'error');
  } finally {
    if (button) button.disabled = false;
  }
}


async function recoverAccountPasskeys() {
  const button = document.getElementById('passkeyRecoverBtn');
  const status = document.getElementById('passkeySecurityStatus');
  const password = window.prompt('Для восстановления введите текущий пароль аккаунта:');
  if (password === null || !password) return;
  if (button) button.disabled = true;
  try {
    const currentStatus = await apiRequest('/api/auth/passkeys/status');
    if (!Number(currentStatus.count || 0)) throw new Error('В аккаунте нет зарегистрированных ключей доступа для восстановления.');
    let totpCode = '';
    if (currentStatus.totpEnabled) {
      const enteredCode = window.prompt('Введите действующий код 2FA или один резервный код. Код будет использован однократно:');
      if (enteredCode === null || !enteredCode.trim()) return;
      totpCode = enteredCode.trim();
    }
    const confirmed = window.confirm('ВНИМАНИЕ: все зарегистрированные ключи доступа будут удалены, а все остальные сессии завершены. Текущий браузер останется корневым. Продолжить?');
    if (!confirmed) return;
    const result = await apiRequest('/api/auth/passkeys/recover', {
      method: 'POST',
      body: JSON.stringify({ password, totpCode })
    });
    if (status) status.textContent = 'Старые ключи удалены. Зарегистрируйте новый ключ Windows Hello / FIDO2.';
    showToast(result.message || 'Ключи доступа восстановлены. Зарегистрируйте новый ключ.', 'success');
    await loadPasskeyStatus();
    await loadSecuritySessions();
    await loadSecurityEvents();
  } catch (error) {
    if (status) status.textContent = error.message || 'Не удалось восстановить ключи доступа.';
    showToast(error.message || 'Не удалось восстановить ключи доступа.', 'error');
  } finally {
    if (button) button.disabled = false;
  }
}

async function loadSecurityNotifications() {
  const list = document.getElementById('securityNotificationsList');
  const status = document.getElementById('securityNotificationsStatus');
  const readButton = document.getElementById('securityNotificationsReadBtn');
  const badge = document.getElementById('securityNotificationsBadge');
  if (!list || !currentUser) return;
  try {
    const data = await apiRequest('/api/auth/security-notifications');
    const notifications = Array.isArray(data.notifications) ? data.notifications : [];
    const unread = Number(data.unreadCount || 0);
    if (status) status.textContent = unread ? 'Непрочитанных предупреждений: ' + unread : 'Новых предупреждений нет.';
    if (badge) { badge.textContent = unread ? String(unread) : ''; badge.style.display = unread ? 'inline-flex' : 'none'; }
    if (readButton) readButton.style.display = unread ? '' : 'none';
    list.innerHTML = notifications.length ? notifications.map(item => {
      const details = item.details || {};
      const reasons = [];
      if (details.newDevice) reasons.push('новый браузер');
      if (details.newNetwork) reasons.push('новая сеть / IP');
      const date = escapeHtml(formatSecurityDate(item.createdAt));
      const title = escapeHtml(item.title || 'Предупреждение безопасности');
      const message = escapeHtml(item.message || '');
      const context = reasons.length ? '<div style="font-size:.76rem;color:var(--text-muted);margin-top:5px;">Причина: ' + escapeHtml(reasons.join(', ')) + '</div>' : '';
      const state = item.readAt ? '' : '<span style="font-size:.7rem;color:#f5d9a0;margin-left:8px;">НОВОЕ</span>';
      const notificationId = Number(item.id);
      const markButton = !item.readAt && Number.isSafeInteger(notificationId) && notificationId > 0
        ? '<button type="button" class="btn btn-outline" data-security-notification-read="' + notificationId + '" style="margin-top:8px;padding:5px 9px;font-size:.76rem;">Прочитано</button>'
        : '';
      return '<article style="padding:11px 12px;border:1px solid var(--border, rgba(255,255,255,.1));border-radius:9px;' + (item.readAt ? 'opacity:.72;' : '') + '"><strong>' + title + state + '</strong><div style="font-size:.82rem;margin-top:5px;">' + message + '</div>' + context + '<div style="font-size:.74rem;color:var(--text-muted);margin-top:6px;">' + date + '</div>' + markButton + '</article>';
    }).join('') : '<p class="empty-state">Предупреждений безопасности пока нет.</p>';
  } catch (error) {
    if (status) status.textContent = error.message || 'Не удалось загрузить предупреждения.';
    list.innerHTML = '<p class="empty-state">Не удалось загрузить предупреждения безопасности.</p>';
  }
}
async function handleSecurityNotificationClick(event) {
  const button = event.target.closest('button[data-security-notification-read]');
  if (!button) return;
  const notificationId = button.getAttribute('data-security-notification-read') || '';
  if (!/^\\d+$/.test(notificationId)) return;
  button.disabled = true;
  try {
    await apiRequest('/api/auth/security-notifications/' + notificationId + '/read', { method: 'POST' });
    await loadSecurityNotifications();
  } catch (error) {
    button.disabled = false;
    showToast(error.message || 'Не удалось отметить предупреждение прочитанным.', 'error');
  }
}

async function markSecurityNotificationsRead() {
  const button = document.getElementById('securityNotificationsReadBtn');
  if (button) button.disabled = true;
  try {
    await apiRequest('/api/auth/security-notifications/read-all', { method: 'POST' });
    await loadSecurityNotifications();
  } catch (error) { showToast(error.message || 'Не удалось отметить предупреждения прочитанными.', 'error'); }
  finally { if (button) button.disabled = false; }
}

async function loadSecurityEvents() {
  const list = document.getElementById('securityEventsList');
  const status = document.getElementById('securityEventsStatus');
  const button = document.getElementById('securityEventsRefreshBtn');
  if (!list || !currentUser) return;
  if (button) button.disabled = true;
  if (status) status.textContent = 'Загружаем историю безопасности…';
  try {
    const data = await apiRequest('/api/auth/security-events');
    const events = Array.isArray(data.events) ? data.events : [];
    const labels = { suspicious_login: 'Подозрительный вход', login_failed_2fa: 'Неудачная проверка 2FA', login_blocked: 'Новый вход заблокирован', passkey_revoked: 'Ключ доступа удалён', password_changed: 'Пароль изменён', profile_updated: 'Профиль обновлён', email_change_requested: 'Запрошена смена email', email_changed: 'Основной email изменён', backup_email_verified: 'Резервный email подтверждён', totp_enabled: '2FA включена', totp_disabled: '2FA отключена', login_lock_enabled: 'Новые входы запрещены', login_lock_disabled: 'Новые входы разрешены', account_registered: 'Аккаунт создан', login_succeeded: 'Успешный вход', login_succeeded_2fa: 'Успешный вход с 2FA', login_failed: 'Неудачная попытка входа', logout: 'Выход из аккаунта', session_revoked: 'Сессия завершена', passkey_registered: 'Зарегистрирован ключ доступа', passkeys_recovered: 'Ключи доступа восстановлены', root_action_passkey_verified: 'Подтверждено действие корневой сессии', root_action_passkey_failed: 'Неудачная проверка ключа доступа' };
    if (status) status.textContent = events.length ? 'Последние события безопасности: ' + events.length : 'Событий пока нет.';
    list.innerHTML = events.length ? events.map(event => {
      const label = labels[event.type] || 'Событие безопасности';
      const date = escapeHtml(formatSecurityDate(event.createdAt));
      const agent = event.userAgent ? '<div style="color:var(--text-muted);font-size:.76rem;margin-top:3px;overflow-wrap:anywhere;">' + escapeHtml(event.userAgent) + '</div>' : '';
      const fingerprint = event.ipFingerprint ? '<div style="color:var(--text-muted);font-size:.72rem;margin-top:3px;">Отпечаток IP: ' + escapeHtml(event.ipFingerprint) + '</div>' : '';
      return '<article style="padding:10px 12px;border:1px solid var(--border, rgba(255,255,255,.1));border-radius:9px;"><strong>' + escapeHtml(label) + '</strong><div style="color:var(--text-muted);font-size:.78rem;margin-top:4px;">' + date + '</div>' + agent + fingerprint + '</article>';
    }).join('') : '<p class="empty-state">История пока пуста.</p>';
  } catch (error) {
    if (status) status.textContent = error.message || 'Не удалось загрузить историю безопасности.';
    list.innerHTML = '<p class="empty-state">Не удалось получить историю. Попробуйте обновить.</p>';
  } finally { if (button) button.disabled = false; }
}
async function loadSecuritySessions() {
  const list = document.getElementById('securitySessionsList');
  const status = document.getElementById('securitySessionsStatus');
  const refreshButton = document.getElementById('securityRefreshBtn');
  if (!list || !currentUser) return;
  if (refreshButton) refreshButton.disabled = true;
  if (status) status.textContent = 'Обновляем список устройств…';
  try {
    const data = await apiRequest('/api/auth/sessions');
    renderSecuritySessions(data);
  } catch (error) {
    if (status) status.textContent = error.message || 'Не удалось загрузить список устройств.';
    list.innerHTML = '<p class="empty-state">Не удалось получить список сессий. Нажмите «Обновить».</p>';
  } finally {
    if (refreshButton) refreshButton.disabled = false;
  }
}

async function handleSecuritySessionListClick(event) {
  const button = event.target.closest('button[data-security-revoke]');
  if (!button) return;
  const sessionId = button.getAttribute('data-security-revoke') || '';
  if (!/^[0-9a-f-]{36}$/i.test(sessionId)) return;
  const wasCurrentSession = securitySessionsCache.some(session => session.id === sessionId && session.current);
  const confirmation = button.hasAttribute('data-security-client')
    ? 'Завершить всю сессию, в которой обнаружено это браузерное подключение? Все браузеры с тем же токеном, включая текущий, потеряют доступ.'
    : 'Завершить эту сессию? Все браузеры, использующие её токен, потеряют доступ.';
  if (!window.confirm(confirmation)) return;
  button.disabled = true;
  try {
    await apiRequest('/api/auth/sessions/' + encodeURIComponent(sessionId), { method: 'DELETE' });
    if (wasCurrentSession) {
      await logout();
      return;
    }
    showToast('Сессия завершена. Все подключения с её токеном потеряли доступ.', 'success');
    await loadSecuritySessions();
  } catch (error) {
    button.disabled = false;
    showToast(error.message || 'Не удалось завершить сессию.', 'error');
  }
}

async function revokeOtherSecuritySessions() {
  const button = document.getElementById('securityRevokeOthersBtn');
  if (!window.confirm('Завершить все остальные сессии? Браузеры, использующие текущую сессию и её токен, останутся подключёнными.')) return;
  if (button) button.disabled = true;
  try {
    const result = await apiRequest('/api/auth/sessions/revoke-others', { method: 'POST' });
    showToast('Завершено других сессий: ' + Number(result.revoked || 0), 'success');
    await loadSecuritySessions();
  } catch (error) {
    if (button) button.disabled = false;
    showToast(error.message || 'Не удалось завершить остальные сессии.', 'error');
  }
}

window.showOrderHistory = async function(id) {
  try {
    const result = await apiRequest(`/api/orders/${encodeURIComponent(id)}/history`);
    const labels = {
      created: 'Заказ создан',
      paid: 'Оплата подтверждена',
      cancelled: 'Заказ отменён',
      usdt_sent: 'Токен отправлен',
      completed: 'Заявка выполнена'
    };
    const lines = (result.events || []).map(event => {
      const when = new Date(Number(event.createdAt)).toLocaleString();
      const action = labels[event.eventType] || event.eventType;
      const transition = event.fromStatus || event.toStatus
        ? ` (${event.fromStatus || '—'} → ${event.toStatus || '—'})`
        : '';
      const tx = event.details?.txHash ? `\nTX: ${event.details.txHash}` : '';
      return `${when} — ${action}${transition}${tx}`;
    });
    window.alert(lines.length ? `История заказа ${id}\n\n${lines.join('\n\n')}` : 'История пока пуста.');
  } catch (error) {
    showToast(error.message || 'Не удалось загрузить историю заказа', 'error');
  }
};

function renderMyOrders() {
  const container = document.getElementById('myOrdersList');
  if (!container) return;
  if (!currentUser) { container.innerHTML = '<p class="empty-state">Оформлять заказы можно без аккаунта. Войдите или зарегистрируйтесь, чтобы привязать гостевые заказы к профилю и видеть историю покупок.</p>'; return; }
  const statusRu = { new: 'Заявка принята', awaiting_payment: 'Ожидает оплату GRAM', paid: 'GRAM получен · ожидает выдачи', usdt_sent: 'Токен отправлен', completed: 'Выполнено', cancelled: 'Отменён' };
  // GET /api/orders is already scoped by immutable user_id (and the guest-order token).
  // Do not filter by mutable email: that would hide guest-linked orders from the account.
  const ownOrders = orders;
  if (!ownOrders.length) { container.innerHTML = '<p class="empty-state">У вас пока нет заказов.</p>'; return; }
  container.innerHTML = `<div class="admin-table-wrap glass"><table class="admin-table"><thead><tr><th>Заказ</th><th>Товар</th><th>Сеть</th><th>Сумма GRAM</th><th>Статус</th><th>История</th></tr></thead><tbody>${ownOrders.map(order => `<tr><td><code>${escapeHtml(order.id)}</code></td><td>${escapeHtml(order.productTitle || (order.type === 'usdt' ? 'USDT' : 'Крипто-заказ'))}${order.details ? `<br><small>${escapeHtml(order.details)}</small>` : ''}</td><td>${escapeHtml(depositNetworkLabel(order.network || '—'))}</td><td>${order.tonAmount ? `${formatTon(order.tonAmount)} GRAM` : (order.rubAmount ? `${formatPrice(order.rubAmount)} ₽` : '—')}</td><td>${statusRu[order.status] || escapeHtml(order.status)}</td><td><button class="btn btn-outline" style="padding:4px 8px;font-size:0.8rem;" onclick="showOrderHistory('${order.id}')">Открыть</button></td></tr>`).join('')}</tbody></table></div>`;
}

// ===================== ADMIN =====================
function setupAdmin() {
  document.getElementById('refreshAdminUsersBtn')?.addEventListener('click', loadAdminUsers);
  document.getElementById('adminUsersTableBody')?.addEventListener('click', handleAdminUserAction);
  document.getElementById('refreshAdminAuditBtn')?.addEventListener('click', () => loadAdminAudit(true));
  document.getElementById('refreshAdminDepositsBtn')?.addEventListener('click', () => loadAdminDeposits(true));
  document.getElementById('adminDepositsMoreBtn')?.addEventListener('click', () => loadAdminDeposits(false));
  ['adminDepositPeriod','adminDepositState','adminDepositNetwork'].forEach(id => document.getElementById(id)?.addEventListener('change', () => loadAdminDeposits(true)));
  document.getElementById('adminAuditMoreBtn')?.addEventListener('click', () => loadAdminAudit(false));
  document.getElementById('adminGoAccountBtn')?.addEventListener('click', () => navigateTo('account'));
  document.getElementById('logoutBtn').addEventListener('click', logout);
  document.getElementById('btnNewProduct').addEventListener('click', () => openForm());
  document.getElementById('cancelFormBtn').addEventListener('click', closeForm);
  document.getElementById('productForm').addEventListener('submit', saveProduct);
  const categorySelect = document.getElementById('productCategory');
  if (categorySelect) categorySelect.addEventListener('change', syncCryptoNetworkVisibility);
  document.getElementById('btnExport').addEventListener('click', exportJSON);
  document.getElementById('btnImport').addEventListener('click', () => document.getElementById('importFile').click());
  document.getElementById('importFile').addEventListener('change', importJSON);

  // Image upload
  document.getElementById('productImageFile').addEventListener('change', handleImageUpload);
  document.getElementById('clearImageBtn').addEventListener('click', clearImage);
  document.getElementById('productImage').addEventListener('input', handleImageUrlInput);

  const tonInput = document.getElementById('tonPaymentAddress');
  const tonSave = document.getElementById('saveTonAddressBtn');
  if (tonInput) tonInput.value = getTonAddress();
  if (tonSave) {
    tonSave.addEventListener('click', async () => {
      const addr = (document.getElementById('tonPaymentAddress').value || '').trim();
      if (!isValidAddressForNetwork(addr, 'TON')) {
        showToast('Введите GRAM-адрес в формате UQ… / EQ… или 0:…', 'error');
        return;
      }
      settings.tonAddress = addr;
      settings.depositWallets = (settings.depositWallets || []).map(wallet => wallet.network === 'TON' && ['GRAM','TON'].includes(wallet.asset) ? { ...wallet, address: addr } : wallet);
      try { await saveSettings(); } catch (error) { showToast(error.message, 'error'); return; }
      const ok = document.getElementById('tonAddressSaved');
      if (ok) {
        ok.style.display = 'inline';
        setTimeout(() => { ok.style.display = 'none'; }, 2000);
      }
      showToast('Адрес оплаты сохранён', 'success');
    });
  }

  const officialDepositTokens = {
    'TON:USDT': ['EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs', 6],
    'SOL:USDT': ['Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', 6],
    'SOL:USDC': ['EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', 6],
    'TRX:USDT': ['TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 6],
    'ETH:USDT': ['0xdac17f958d2ee523a2206206994597c13d831ec7', 6],
    'ETH:USDC': ['0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', 6],
    'BASE:USDC': ['0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', 6]
  };
  const syncDepositTokenConfig = () => {
    const network = document.getElementById('depositWalletNetwork')?.value || '';
    const asset = document.getElementById('depositWalletAsset')?.value || '';
    const box = document.getElementById('depositTokenConfig');
    const needsToken = !!officialDepositTokens[network + ':' + asset];
    if (box) box.style.display = needsToken ? 'grid' : 'none';
    const label = document.querySelector('label[for="depositWalletTokenAddress"]');
    const input = document.getElementById('depositWalletTokenAddress');
    if (label) label.textContent = network === 'SOL' ? 'SPL mint (Solana)' : network === 'TON' ? 'Jetton master-контракт USDT' : network === 'TRX' ? 'TRC-20 contract (TRON)' : 'ERC-20 contract (' + (network || 'EVM') + ')';
    const official = officialDepositTokens[network + ':' + asset];
    if (input && official) input.value = official[0];
    const decimalsField = document.getElementById('depositWalletDecimals');
    if (decimalsField && official) decimalsField.value = String(official[1]);
    if (input) input.placeholder = network === 'SOL' ? 'Адрес mint Solana' : network === 'TON' ? 'EQ… / UQ… / 0:…' : network === 'TRX' ? 'T…' : '0x…';
  };
  document.getElementById('depositWalletNetwork')?.addEventListener('change', syncDepositTokenConfig);
  document.getElementById('depositWalletAsset')?.addEventListener('change', syncDepositTokenConfig);
  syncDepositTokenConfig();
  renderDepositWallets();
  document.getElementById('addDepositWalletBtn')?.addEventListener('click', () => {
    const network = document.getElementById('depositWalletNetwork')?.value || '';
    const asset = document.getElementById('depositWalletAsset')?.value || '';
    const address = (document.getElementById('depositWalletAddress')?.value || '').trim();
    const tokenAddress = (document.getElementById('depositWalletTokenAddress')?.value || '').trim();
    const decimalsInput = String(document.getElementById('depositWalletDecimals')?.value ?? '').trim();
    const decimals = decimalsInput === '' ? NaN : Number(decimalsInput);
    if (!isValidAddressForNetwork(address, network)) { showToast('Адрес не соответствует выбранной сети: ' + networkAddressHint(network), 'error'); return; }
    const official = officialDepositTokens[network + ':' + asset];
    if (['USDT','USDC'].includes(asset) && !official) { showToast('Этот токен официально не поддерживается в выбранной сети.', 'error'); return; }
    if (official) {
      if (tokenAddress !== official[0] || decimals !== official[1] || !isValidAddressForNetwork(tokenAddress, network)) {
        showToast('Контракт или decimals не совпадают с официальной конфигурацией этого токена.', 'error');
        return;
      }
      if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) { showToast('Decimals должны быть целым числом от 0 до 18', 'error'); return; }
    }
    const wallets = settings.depositWallets || [];
    if (wallets.some(item => item.network === network && item.asset === asset)) { showToast('Для этого актива и сети адрес уже добавлен', 'error'); return; }
    if (wallets.length >= 30) { showToast('Можно добавить не более 30 адресов', 'error'); return; }
    wallets.push({ network, asset, address, ...(official ? { tokenAddress, decimals } : {}), enabled: true });
    settings.depositWallets = wallets;
    document.getElementById('depositWalletAddress').value = '';
    if (document.getElementById('depositWalletTokenAddress')) document.getElementById('depositWalletTokenAddress').value = '';
    renderDepositWallets();
  });
  document.getElementById('depositWalletList')?.addEventListener('click', event => {
    const button = event.target.closest('button[data-wallet-remove]');
    if (!button) return;
    const index = Number(button.dataset.walletRemove);
    if (!Number.isInteger(index) || index < 0 || index >= (settings.depositWallets || []).length) return;
    settings.depositWallets.splice(index, 1);
    renderDepositWallets();
  });
  document.getElementById('depositWalletList')?.addEventListener('change', event => {
    const checkbox = event.target.closest('input[data-wallet-enabled]');
    if (!checkbox) return;
    const index = Number(checkbox.dataset.walletEnabled);
    if (!Number.isInteger(index) || !settings.depositWallets?.[index]) return;
    settings.depositWallets[index].enabled = checkbox.checked;
  });
  document.getElementById('saveDepositWalletsBtn')?.addEventListener('click', async () => {
    const button = document.getElementById('saveDepositWalletsBtn');
    button.disabled = true;
    try {
      await saveSettings();
      const saved = document.getElementById('depositWalletSaved');
      if (saved) { saved.style.display = 'inline'; setTimeout(() => { saved.style.display = 'none'; }, 2200); }
      showToast('Адреса кошельков сохранены', 'success');
      renderDepositWallets();
    } catch (error) { showToast(error.message || 'Не удалось сохранить адреса', 'error'); }
    finally { button.disabled = false; }
  });

  const settingsBox = document.getElementById('tonSettingsBox');
  if (settingsBox && !document.getElementById('contactLinksEditor')) {
    const editor = document.createElement('div'); editor.id = 'contactLinksEditor'; editor.style.cssText = 'margin-top:20px;padding-top:16px;border-top:1px solid var(--border);';
    editor.innerHTML = `<h3 style="margin:0 0 8px;font-size:1.05rem;">Ссылки для связи</h3><p style="color:var(--text-muted);font-size:.88rem;margin-bottom:10px;">Каждая строка: название|ссылка. Например: Telegram|https://t.me/username</p><textarea id="contactLinksInput" rows="5" placeholder="Владелец|https://t.me/username&#10;Телеграм-канал|https://t.me/+invite" style="width:100%;padding:10px;background:rgba(255,255,255,.06);border:1px solid var(--border);border-radius:8px;color:#fff;"></textarea><button type="button" class="btn btn-primary" id="saveContactLinksBtn" style="margin-top:10px;">Сохранить ссылки</button>`;
    settingsBox.appendChild(editor);
    document.getElementById('saveContactLinksBtn').addEventListener('click', async () => {
      const lines = document.getElementById('contactLinksInput').value.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
      const contactLinks = lines.map(line => { const i=line.indexOf('|'); return i>0 ? {label:line.slice(0,i).trim(),url:line.slice(i+1).trim()} : null; }).filter(Boolean);
      try { const result = await apiRequest('/api/settings',{method:'PUT',body:JSON.stringify({tonAddress:settings.tonAddress,contactLinks})}); settings.contactLinks=result.contactLinks||[]; renderContactLinks(); showToast('Ссылки для связи сохранены','success'); }
      catch(error){showToast(error.message,'error');}
    });
  }
  const editorInput=document.getElementById('contactLinksInput');
  if(editorInput) editorInput.value=(settings.contactLinks||[]).map(x=>`${x.label}|${x.url}`).join('\n');
}

function renderDepositWallets() {
  const container = document.getElementById('depositWalletList');
  if (!container) return;
  const wallets = Array.isArray(settings.depositWallets) ? settings.depositWallets : [];
  if (!wallets.length) {
    container.innerHTML = '<div style="padding:12px;border:1px dashed var(--border);border-radius:8px;color:var(--text-muted);font-size:.86rem;">Адреса ещё не добавлены. Старый GRAM-адрес продолжает работать для существующих заказов.</div>';
    return;
  }
  const networkNames = { TON: 'TON', SOL: 'Solana', TRX: 'TRON', ETH: 'Ethereum', BNB: 'BNB Smart Chain', BASE: 'Base' };
  container.innerHTML = wallets.map((wallet, index) => '<div style="display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:10px;align-items:center;padding:10px;border:1px solid var(--border);border-radius:8px;">' +
    '<input type="checkbox" data-wallet-enabled="' + index + '"' + (wallet.enabled !== false ? ' checked' : '') + ' aria-label="Включить адрес">' +
    '<div style="min-width:0;"><strong>' + escapeHtml(depositAssetLabel(wallet.asset)) + ' · ' + escapeHtml(networkNames[wallet.network] || wallet.network) + '</strong><div style="font-family:monospace;font-size:.76rem;overflow-wrap:anywhere;color:var(--text-muted);">' + escapeHtml(wallet.address) + '</div>' + (wallet.tokenAddress ? '<div style="font-size:.75rem;color:var(--text-muted);overflow-wrap:anywhere;">Mint / Master: ' + escapeHtml(wallet.tokenAddress) + ' · decimals: ' + escapeHtml(wallet.decimals) + '</div>' : (['TON','SOL','ETH','BNB','BASE','TRX'].includes(wallet.network) && (['USDT','USDC'].includes(wallet.asset) || wallet.asset === 'GRAM') ? '<div style="font-size:.75rem;color:var(--danger);">Не задан token contract / mint</div>' : '')) + '</div>' +
    '<button type="button" class="btn btn-outline" data-wallet-remove="' + index + '" style="padding:5px 9px;">Удалить</button></div>').join('');
}

function checkAdminAuth() {
  if (currentUser && currentUser.isAdmin) {
    isAdmin = true;
    showDashboard();
    return;
  }
  isAdmin = false;
  document.getElementById('adminLogin').style.display = 'none';
  document.getElementById('adminDashboard').style.display = 'none';
  // The only sign-in form is the normal account sign-in page.
  document.querySelectorAll('.page').forEach(section => section.classList.toggle('active', section.id === 'page-account'));
  refreshAccountUI();
}

async function logout() {
  try { await apiRequest('/api/auth/logout', { method: 'POST', body: '{}' }); }
  catch (error) { console.warn('logout', error); }
  currentUser = null;
  isAdmin = false;
  orders = [];
  refreshAccountUI();
  document.getElementById('adminLogin').style.display = 'none';
  document.getElementById('adminDashboard').style.display = 'none';
  closeForm();
  renderMyOrders();
  navigateTo('account');
  showToast('Вы вышли из аккаунта', 'success');
}

async function loadAdminUsers() {
  const status = document.getElementById('adminUsersStatus');
  const body = document.getElementById('adminUsersTableBody');
  if (!status || !body) return;
  status.textContent = 'Загрузка аккаунтов…';
  try {
    const result = await apiRequest('/api/admin/users');
    const users = Array.isArray(result.users) ? result.users : [];
    body.innerHTML = users.map(account => {
      const protectedOwner = Boolean(account.protectedOwner);
      const roleLabel = protectedOwner ? 'Владелец' : 'Покупатель';
      return '<tr><td>#' + Number(account.id) + '<br>' + escapeHtml(account.email) + '</td>' +
        '<td>' + roleLabel + '</td><td>' + (account.twoFactorEnabled ? 'Включена' : 'Нет') + '</td>' +
        '<td>' + (account.emailVerified ? 'Подтверждён' : 'Не подтверждён') + '</td>' +
        '<td>' + (account.loginLocked ? 'Запрещены' : 'Разрешены') + '</td><td>' +
        (protectedOwner ? '<span style="color:var(--text-muted)">Защищённый владелец</span>' :
          '<button class="btn btn-outline" type="button" data-admin-user-action="lock" data-user-id="' + Number(account.id) + '" data-value="' + (!account.loginLocked) + '">' + (account.loginLocked ? 'Разрешить входы' : 'Запретить входы') + '</button>') +
        '</td></tr>';
    }).join('') || '<tr><td colspan="6">Аккаунтов нет.</td></tr>';
    status.textContent = 'Аккаунтов: ' + users.length + (users.length === 500 ? ' (показаны первые 500)' : '');
  } catch (error) {
    status.textContent = 'Не удалось загрузить аккаунты: ' + (error.message || 'ошибка');
    body.innerHTML = '<tr><td colspan="6">Ошибка загрузки.</td></tr>';
  }
}

async function handleAdminUserAction(event) {
  const button = event.target.closest('button[data-admin-user-action]');
  if (!button) return;
  const id = Number(button.dataset.userId);
  const action = button.dataset.adminUserAction;
  const value = button.dataset.value;
  if (action !== 'lock') return;
  const payload = { loginLocked: value === 'true' };
  const confirmation = payload.loginLocked ? 'Запретить этому аккаунту новые входы?' : 'Разрешить этому аккаунту новые входы?';
  if (!window.confirm(confirmation)) return;
  button.disabled = true;
  try {
    await apiRequest('/api/admin/users/' + id, { method: 'PATCH', body: JSON.stringify(payload) });
    showToast('Настройки аккаунта обновлены. Действие записано в журнал.', 'success');
    await loadAdminUsers();
    await loadAdminAudit(true);
  } catch (error) {
    showToast(error.message || 'Не удалось изменить аккаунт', 'error');
    button.disabled = false;
  }
}

let adminAuditBefore = null;
let adminDepositsBefore = null;
function depositHistoryRange(period) {
  const now = new Date();
  const start = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  if (period === 'today') return { from: start.getTime() };
  if (period === 'yesterday') { const end = new Date(start); end.setDate(end.getDate() - 1); return { from: end.getTime(), to: start.getTime() }; }
  if (period === 'week') {
    const day = (start.getDay() + 6) % 7;
    start.setDate(start.getDate() - day);
    return { from: start.getTime() };
  }
  if (period === 'month') return { from: new Date(now.getFullYear(), now.getMonth(), 1).getTime() };
  return {};
}
function appendDepositFilters(query, prefix) {
  const period = document.getElementById(prefix + 'Period')?.value || 'all';
  const range = depositHistoryRange(period);
  if (range.from) query.set('from', String(range.from));
  if (range.to) query.set('to', String(range.to));
  document.getElementById(prefix + 'State')?.selectedOptions && [...document.getElementById(prefix + 'State').selectedOptions].forEach(o => query.append('state', o.value));
  document.getElementById(prefix + 'Network')?.selectedOptions && [...document.getElementById(prefix + 'Network').selectedOptions].forEach(o => query.append('network', o.value));
}
async function loadAdminDeposits(reset = true) {
  const status = document.getElementById('adminDepositsStatus');
  const body = document.getElementById('adminDepositsTableBody');
  const more = document.getElementById('adminDepositsMoreBtn');
  if (!status || !body) return;
  if (reset) { adminDepositsBefore = null; body.innerHTML = ''; }
  status.textContent = 'Загрузка истории пополнений…';
  try {
    const query = new URLSearchParams({ limit: '50' });
    appendDepositFilters(query, 'adminDeposit');
    if (adminDepositsBefore) query.set('before', JSON.stringify(adminDepositsBefore));
    const result = await apiRequest('/api/admin/deposits?' + query.toString());
    const deposits = Array.isArray(result.deposits) ? result.deposits : [];
    const rows = deposits.map(d => '<tr><td>' + escapeHtml(formatSecurityDate(d.createdAt)) + '</td><td>#' + Number(d.userId) + (d.email ? '<div style="color:var(--text-muted);font-size:.8rem;">' + escapeHtml(d.email) + '</div>' : '') + '</td><td>' + escapeHtml(depositAssetLabel(d.asset)) + '</td><td>' + escapeHtml(depositNetworkLabel(d.network)) + '</td><td>' + escapeHtml(d.paymentAmount || d.amount) + '</td><td>' + escapeHtml(depositStatusLabel(d.status)) + '</td><td style="max-width:180px;overflow-wrap:anywhere;">' + escapeHtml(d.txHash || '—') + '</td></tr>').join('');
    body.insertAdjacentHTML('beforeend', rows);
    adminDepositsBefore = result.nextBefore || null;
    more.style.display = adminDepositsBefore ? '' : 'none';
    status.textContent = deposits.length ? 'Показано заявок: ' + body.querySelectorAll('tr').length : (reset ? 'Заявок пока нет.' : 'Больше заявок нет.');
  } catch (error) {
    status.textContent = 'Не удалось загрузить историю: ' + (error.message || 'ошибка');
    if (reset) body.innerHTML = '<tr><td colspan="7">Ошибка загрузки.</td></tr>';
    more.style.display = 'none';
  }
}

async function loadAdminAudit(reset = true) {
  const status = document.getElementById('adminAuditStatus');
  const body = document.getElementById('adminAuditTableBody');
  const more = document.getElementById('adminAuditMoreBtn');
  if (!status || !body) return;
  if (reset) { adminAuditBefore = null; body.innerHTML = ''; }
  status.textContent = 'Загрузка журнала…';
  try {
    const query = new URLSearchParams({ limit: '50' });
    if (adminAuditBefore) query.set('before', String(adminAuditBefore));
    const result = await apiRequest('/api/admin/audit?' + query.toString());
    const events = Array.isArray(result.events) ? result.events : [];
    const rows = events.map(event => {
      const before = event.before || {};
      const after = event.after || {};
      const changes = Object.keys(after).slice(0, 8).map(key => {
        const oldValue = before[key] == null ? '—' : JSON.stringify(before[key]);
        const newValue = after[key] == null ? '—' : JSON.stringify(after[key]);
        return '<div><strong>' + escapeHtml(key) + ':</strong> ' + escapeHtml(oldValue.slice(0, 100)) + ' → ' + escapeHtml(newValue.slice(0, 100)) + '</div>';
      }).join('');
      return '<tr><td>' + escapeHtml(formatSecurityDate(event.created_at)) + '</td><td>#' + Number(event.actor_user_id) + '</td><td>' + escapeHtml(event.action) + '</td><td>' + escapeHtml(event.target_type + (event.target_id ? ' #' + event.target_id : '')) + '</td><td>' + (changes || '<span style="color:var(--text-muted)">Запись события</span>') + '</td></tr>';
    }).join('');
    body.insertAdjacentHTML('beforeend', rows);
    adminAuditBefore = result.nextBefore || null;
    more.style.display = adminAuditBefore ? '' : 'none';
    status.textContent = events.length ? 'Показано записей: ' + body.querySelectorAll('tr').length : (reset ? 'Записей пока нет.' : 'Больше записей нет.');
  } catch (error) {
    status.textContent = 'Не удалось загрузить журнал: ' + (error.message || 'ошибка');
    if (reset) body.innerHTML = '<tr><td colspan="5">Ошибка загрузки.</td></tr>';
    more.style.display = 'none';
  }
}

async function showDashboard() {
  document.getElementById('adminLogin').style.display = 'none';
  document.getElementById('adminDashboard').style.display = 'block';
  const tonInput = document.getElementById('tonPaymentAddress');
  if (tonInput) tonInput.value = getTonAddress();
  updateStats();
  renderAdminTable();
  loadAdminAudit(true);
  loadAdminDeposits(true);
  loadAdminUsers();
  try { await loadOrders(); } catch (error) { showToast(error.message, 'error'); }
}

function updateStats() {
  const total = products.length;
  const active = products.filter(p => p.active).length;
  const value = products.reduce((sum, p) => sum + (p.active ? p.price : 0), 0);
  document.getElementById('statTotal').textContent = total;
  document.getElementById('statActive').textContent = active;
  document.getElementById('statValue').textContent = formatPrice(value) + ' ₽';
}

function renderAdminTable() {
  const tbody = document.getElementById('adminTableBody');
  const empty = document.getElementById('adminEmpty');

  if (products.length === 0) {
    tbody.innerHTML = '';
    empty.style.display = 'block';
    return;
  }

  empty.style.display = 'none';
  tbody.innerHTML = products.map(p => `
    <tr>
      <td>#${p.id}</td>
      <td>${escapeHtml(p.title)}</td>
      <td>${getCategoryName(p.category)}${p.category === 'crypto' && getProductNetworks(p).length ? `<br><small style="color:var(--text-muted);">${getProductNetworks(p).map(depositNetworkLabel).join(', ')}</small>` : ''}</td>
      <td>${p.special === 'usdt' ? (() => { const x=getUsdtExchangeConfig(p); return 'от ' + formatTon(usdtToTon(x.minUsd,x)) + ' GRAM'; })() : (p.special === 'premium' ? 'от 1290 ₽' : (p.special === 'stars' ? 'от 75 ₽' : (formatPrice(p.price) + ' ₽' + (p.priceTon ? ' / ' + formatTon(p.priceTon) + ' GRAM' : ''))))}</td>
      <td>
        <span class="badge ${p.active ? 'badge-active' : 'badge-hidden'}">
          ${p.active ? 'Активен' : 'Скрыт'}
        </span>
      </td>
      <td>
        <div class="action-btns">
          <button class="btn-icon" title="Редактировать" onclick="editProduct(${p.id})">✏️</button>
          <button class="btn-icon" title="Изменить цену" onclick="quickPrice(${p.id})">💰</button>
          <button class="btn-icon" title="${p.active ? 'Скрыть' : 'Показать'}" onclick="toggleActive(${p.id})">
            ${p.active ? '👁️' : '👁️‍🗨️'}
          </button>
          <button class="btn-icon delete" title="Удалить" onclick="deleteProduct(${p.id})">🗑️</button>
        </div>
      </td>
    </tr>
  `).join('');
}

// Form + Image handling
let currentImageData = ''; // base64 or url

function openForm(product = null) {
  editingId = product ? product.id : null;
  document.getElementById('formTitle').textContent = product ? 'Редактировать объявление' : 'Новое объявление';
  document.getElementById('productId').value = product ? product.id : '';
  document.getElementById('productTitle').value = product ? product.title : '';
  document.getElementById('productPrice').value = product ? product.price : '';
  const tonField = document.getElementById('productPriceTon');
  if (tonField) tonField.value = product && product.priceTon != null ? product.priceTon : '';
  document.getElementById('productCategory').value = product ? product.category : 'games';
  document.getElementById('productActive').value = product ? String(product.active) : 'true';
  document.getElementById('productDesc').value = product ? (product.description || '') : '';
  const selectedNetworks = product ? getProductNetworks(product) : [];
  document.querySelectorAll('input[name="cryptoNetwork"]').forEach(input => { input.checked = selectedNetworks.includes(input.value); });
  const exchangeConfig = getUsdtExchangeConfig(product), exchangeEnabledInput = document.getElementById('exchangeEnabled'), exchangeMinInput = document.getElementById('exchangeMinUsd'), exchangeBaseInput = document.getElementById('exchangeBaseTon'), exchangeRateInput = document.getElementById('exchangeRateTon');
  if (exchangeEnabledInput) exchangeEnabledInput.checked = exchangeConfig.enabled;
  if (exchangeMinInput) exchangeMinInput.value = String(exchangeConfig.minUsd);
  if (exchangeBaseInput) exchangeBaseInput.value = String(exchangeConfig.baseGram);
  if (exchangeRateInput) exchangeRateInput.value = String(exchangeConfig.rateGram);
  syncCryptoNetworkVisibility();
  
  // Image
  currentImageData = product && product.image ? product.image : '';
  document.getElementById('productImage').value = (currentImageData && !currentImageData.startsWith('data:')) ? currentImageData : '';
  document.getElementById('productImageFile').value = '';
  updateImagePreview(currentImageData);

  document.getElementById('productFormWrap').style.display = 'block';
  document.getElementById('productFormWrap').scrollIntoView({ behavior: 'smooth' });
}

function syncCryptoNetworkVisibility() {
  const group = document.getElementById('cryptoNetworksGroup'), category = document.getElementById('productCategory'), exchangeBox = document.getElementById('cryptoExchangeSettings');
  const editedProduct = editingId ? products.find(product => product.id === editingId) : null;
  if (group && category) group.style.display = category.value === 'crypto' ? 'block' : 'none';
  if (exchangeBox) exchangeBox.style.display = category?.value === 'crypto' && editedProduct?.special === 'usdt' ? 'block' : 'none';
}

function closeForm() {
  document.getElementById('productFormWrap').style.display = 'none';
  editingId = null;
  currentImageData = '';
  document.getElementById('productForm').reset();
  syncCryptoNetworkVisibility();
  updateImagePreview('');
}

function updateImagePreview(src) {
  const preview = document.getElementById('imagePreview'), clearBtn = document.getElementById('clearImageBtn');
  if (!preview || !clearBtn) return;
  preview.replaceChildren();
  if (src) { const image = document.createElement('img'); image.src = String(src); image.alt = 'preview'; preview.appendChild(image); clearBtn.style.display = 'inline-flex'; }
  else { const placeholder = document.createElement('span'); placeholder.className = 'preview-placeholder'; placeholder.textContent = '📷'; preview.appendChild(placeholder); clearBtn.style.display = 'none'; }
}

function handleImageUpload(e) {
  const file = e.target.files[0];
  if (!file) return;

  if (!file.type.startsWith('image/')) {
    showToast('Выберите файл изображения', 'error');
    return;
  }

  // Limit uploads to keep request sizes reasonable
  if (file.size > 1.5 * 1024 * 1024) {
    showToast('Файл слишком большой (макс. 1.5 МБ). Сожмите фото.', 'error');
    e.target.value = '';
    return;
  }

  const reader = new FileReader();
  reader.onload = (ev) => {
    // Optional: resize large images to reduce storage
    resizeImage(ev.target.result, 800, 800, (resized) => {
      currentImageData = resized;
      document.getElementById('productImage').value = ''; // clear URL when file chosen
      updateImagePreview(currentImageData);
      showToast('Фото загружено', 'success');
    });
  };
  reader.onerror = () => showToast('Ошибка чтения файла', 'error');
  reader.readAsDataURL(file);
}

function resizeImage(dataUrl, maxWidth, maxHeight, callback) {
  const img = new Image();
  img.onload = () => {
    let { width, height } = img;
    if (width <= maxWidth && height <= maxHeight) {
      callback(dataUrl);
      return;
    }
    const ratio = Math.min(maxWidth / width, maxHeight / height);
    width = Math.round(width * ratio);
    height = Math.round(height * ratio);

    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(img, 0, 0, width, height);
    // JPEG for smaller size, quality 0.82
    callback(canvas.toDataURL('image/jpeg', 0.82));
  };
  img.onerror = () => callback(dataUrl);
  img.src = dataUrl;
}

function handleImageUrlInput(e) {
  const url = e.target.value.trim();
  if (url) {
    currentImageData = url;
    updateImagePreview(url);
  }
}

function clearImage() {
  currentImageData = '';
  document.getElementById('productImage').value = '';
  document.getElementById('productImageFile').value = '';
  updateImagePreview('');
}

async function saveProduct(e) {
  e.preventDefault();
  const title = document.getElementById('productTitle').value.trim();
  const price = parseInt(document.getElementById('productPrice').value, 10);
  const priceTonRaw = document.getElementById('productPriceTon')?.value;
  const priceTon = priceTonRaw !== undefined && priceTonRaw !== '' ? parseFloat(priceTonRaw) : null;
  const category = document.getElementById('productCategory').value;
  const active = document.getElementById('productActive').value === 'true';
  const description = document.getElementById('productDesc').value.trim();
  const networks = category === 'crypto'
    ? [...new Set(Array.from(document.querySelectorAll('input[name="cryptoNetwork"]:checked')).map(input => input.value).filter(n => USDT_NETWORKS.includes(n)))]
    : [];
  
  // Prefer uploaded base64, otherwise URL field
  let image = currentImageData;
  const urlVal = document.getElementById('productImage').value.trim();
  if (urlVal && !currentImageData.startsWith('data:')) {
    image = urlVal;
  }

  if (!title || isNaN(price) || price < 0) {
    showToast('Заполните название и цену корректно', 'error');
    return;
  }
  if (category === 'crypto' && networks.length === 0) {
    showToast('Для крипто-объявления выберите хотя бы одну сеть', 'error');
    return;
  }
  if (category === 'crypto' && !(Number(priceTon) > 0)) {
    showToast('Для крипто-объявления укажите цену в GRAM больше нуля', 'error');
    return;
  }

  const existing = editingId ? (products.find(p => p.id === editingId) || {}) : {};
  const payload = { ...existing, title, price, priceTon: isNaN(priceTon) ? null : priceTon, category, networks, active, description, image };
  if (existing.special === 'usdt') {
    if (category !== 'crypto') { showToast('Объявление обмена USDT должно оставаться в категории «Крипто».', 'error'); return; }
    const exchangeEnabled = !!document.getElementById('exchangeEnabled')?.checked, exchangeMinUsd = Number(document.getElementById('exchangeMinUsd')?.value), exchangeBaseTon = Number(document.getElementById('exchangeBaseTon')?.value), exchangeRateTon = Number(document.getElementById('exchangeRateTon')?.value);
    const minimumGram = Math.round((exchangeBaseTon + exchangeRateTon * exchangeMinUsd) * 100) / 100;
    if (!Number.isSafeInteger(exchangeMinUsd) || exchangeMinUsd < 1 || exchangeMinUsd > 1_000_000 || !Number.isFinite(exchangeBaseTon) || exchangeBaseTon < 0 || exchangeBaseTon > 1_000_000 || Math.round(exchangeBaseTon * 100) !== exchangeBaseTon * 100 || !Number.isFinite(exchangeRateTon) || exchangeRateTon < 0.000001 || exchangeRateTon > 1000 || Math.round(exchangeRateTon * 1_000_000) !== exchangeRateTon * 1_000_000 || !Number.isFinite(minimumGram) || minimumGram <= 0) { showToast('Проверьте минимум USDT, базовую оплату GRAM и курс обмена.', 'error'); return; }
    Object.assign(payload, { exchangeEnabled, exchangeMinUsd, exchangeBaseTon, exchangeRateTon });
  }
  try {
    const endpoint = editingId ? `/api/products/${editingId}` : '/api/products';
    const method = editingId ? 'PUT' : 'POST';
    await apiRequest(endpoint, { method, body: JSON.stringify({ product: payload }) });
    await refreshProducts();
    showToast(editingId ? 'Объявление обновлено' : 'Объявление создано', 'success');
  } catch (error) { showToast(error.message, 'error'); return; }

  
  closeForm();
  updateStats();
  renderAdminTable();
  renderProducts();
}

function editProduct(id) {
  const product = products.find(p => p.id === id);
  if (product) openForm(product);
}

async function quickPrice(id) {
  const product = products.find(p => p.id === id);
  if (!product) return;
  const newPrice = prompt(`Новая цена для "${product.title}" (текущая: ${product.price} ₽):`, product.price);
  if (newPrice === null) return;
  const price = parseInt(newPrice, 10);
  if (isNaN(price) || price < 0) {
    showToast('Некорректная цена', 'error');
    return;
  }
  product.price = price;
  try { await apiRequest(`/api/products/${id}`, { method: 'PUT', body: JSON.stringify({ product }) }); await refreshProducts(); }
  catch (error) { showToast(error.message, 'error'); return; }
  updateStats();
  renderAdminTable();
  renderProducts();
  showToast('Цена обновлена', 'success');
}

async function toggleActive(id) {
  const product = products.find(p => p.id === id);
  if (!product) return;
  product.active = !product.active;
  try { await apiRequest(`/api/products/${id}`, { method: 'PUT', body: JSON.stringify({ product }) }); await refreshProducts(); }
  catch (error) { product.active = !product.active; showToast(error.message, 'error'); return; }
  updateStats();
  renderAdminTable();
  renderProducts();
  showToast(product.active ? 'Товар показан' : 'Товар скрыт', 'success');
}

async function deleteProduct(id) {
  if (!confirm('Удалить это объявление безвозвратно?')) return;
  try { await apiRequest(`/api/products/${id}`, { method: 'DELETE' }); await refreshProducts(); }
  catch (error) { showToast(error.message, 'error'); return; }
  updateStats();
  renderAdminTable();
  renderProducts();
  showToast('Объявление удалено', 'success');
}

// Export / Import
function exportJSON() {
  const data = JSON.stringify(products, null, 2);
  const blob = new Blob([data], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `berserk-market-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
  showToast('Экспорт выполнен', 'success');
}

function importJSON(e) {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = (ev) => {
    try {
      const data = JSON.parse(ev.target.result);
      if (!Array.isArray(data)) throw new Error('Неверный формат');
      apiRequest('/api/products/import', { method: 'PUT', body: JSON.stringify({ products: data }) }).then(async () => { await refreshProducts(); showToast(`Импортировано ${data.length} товаров`, 'success'); }).catch(error => showToast(error.message, 'error'));
    } catch {
      showToast('Ошибка при импорте файла', 'error');
    }
  };
  reader.readAsText(file);
  e.target.value = '';
}

// ===================== MODAL =====================
let pendingDepositInstructionContinue = null;
let depositInstructionActionInProgress = false;

async function showDepositInstructionsBeforeDeposit(onContinue) {
  if (typeof onContinue !== 'function') throw new Error('Не задано действие после инструкции');
  if (!currentUser) {
    showToast('Войдите в аккаунт перед пополнением баланса', 'error');
    return false;
  }
  try {
    const preference = await apiRequest('/api/auth/deposit-instructions');
    if (preference.dismissed) {
      await onContinue();
      return true;
    }
  } catch (error) {
    showToast(error.message || 'Не удалось загрузить инструкцию', 'error');
    return false;
  }
  pendingDepositInstructionContinue = onContinue;
  document.getElementById('depositInstructionsModal')?.classList.add('open');
  return false;
}

async function continueAfterDepositInstructions(neverShowAgain) {
  if (depositInstructionActionInProgress) return;
  const modal = document.getElementById('depositInstructionsModal');
  const callback = pendingDepositInstructionContinue;
  if (!callback) { modal?.classList.remove('open'); return; }
  depositInstructionActionInProgress = true;
  const buttons = ['depositInstructionsContinue', 'depositInstructionsNever']
    .map(id => document.getElementById(id)).filter(Boolean);
  buttons.forEach(button => { button.disabled = true; });
  try {
    if (neverShowAgain) await apiRequest('/api/auth/deposit-instructions/dismiss', { method: 'POST', body: '{}' });
    pendingDepositInstructionContinue = null;
    modal?.classList.remove('open');
    await callback();
  } catch (error) {
    showToast(error.message || 'Не удалось продолжить пополнение', 'error');
  } finally {
    depositInstructionActionInProgress = false;
    buttons.forEach(button => { button.disabled = false; });
  }
}

function setupModal() {
  document.getElementById('depositInstructionsContinue')?.addEventListener('click', () => continueAfterDepositInstructions(false));
  document.getElementById('depositInstructionsNever')?.addEventListener('click', () => continueAfterDepositInstructions(true));
  document.getElementById('modalClose').addEventListener('click', closeModal);
  document.getElementById('productModal').addEventListener('click', (e) => {
    if (e.target.id === 'productModal') closeModal();
  });
}


function paymentBoxHtml(tonAmountLabel) {
  const addr = getTonAddress();
  return `
    <div class="payment-box" style="margin-top:18px;padding:14px;border:1px solid var(--border);border-radius:10px;background:rgba(0,0,0,0.25);">
      <div style="font-size:0.85rem;color:var(--text-muted);margin-bottom:6px;">Оплата в сети GRAM</div>
      <div style="font-weight:700;margin-bottom:8px;color:var(--accent);">${tonAmountLabel}</div>
      <div style="font-size:0.8rem;color:var(--text-muted);margin-bottom:4px;">Адрес кошелька:</div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
        <code id="payTonAddr" style="flex:1;min-width:0;word-break:break-all;font-size:0.78rem;background:rgba(255,255,255,0.06);padding:8px 10px;border-radius:6px;">${escapeHtml(addr)}</code>
        <button type="button" class="btn btn-outline" id="copyTonAddrBtn" style="white-space:nowrap;">Копировать</button>
      </div>
    </div>`;
}

function bindCopyTonAddr() {
  const btn = document.getElementById('copyTonAddrBtn');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    const addr = getTonAddress();
    try {
      await navigator.clipboard.writeText(addr);
      showToast('Адрес скопирован', 'success');
    } catch {
      showToast(addr, 'success');
    }
  });
}

// Prices for special products (актуальные ориентиры для РФ)
const STAR_PRICE = 1.5; // ₽ за 1 звезду
const PREMIUM_PRICES = {
  3: 1290,
  6: 1790,
  12: 2990,
  24: 5500
};

// Username: 5–32 символа, начинается с буквы, a-z / 0-9 / _
function isValidTelegramUsername(u) {
  return /^[a-zA-Z][a-zA-Z0-9_]{4,31}$/.test(u);
}


// ===================== WALLET ADDRESS VALIDATION =====================
const BASE58 = /^[1-9A-HJ-NP-Za-km-z]+$/;
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function base58DecodedLength(value) {
  let number = 0n;
  for (const char of value) {
    const digit = BASE58_ALPHABET.indexOf(char);
    if (digit < 0) return 0;
    number = number * 58n + BigInt(digit);
  }
  let byteLength = 0;
  while (number > 0n) {
    byteLength++;
    number >>= 8n;
  }
  for (const char of value) {
    if (char !== '1') break;
    byteLength++;
  }
  return byteLength;
}

/** Format-level rules for destination token networks (not an on-chain ownership/existence check). */
function isValidAddressForNetwork(address, network) {
  const a = (address || '').trim();
  if (!a) return false;
  switch (network) {
    case 'ETH':
    case 'BNB':
    case 'BASE':
      // EVM: 0x + 40 hex
      return /^0x[a-fA-F0-9]{40}$/.test(a);
    case 'SOL':
      // Solana public key: base58 encoding of exactly 32 bytes
      return a.length >= 32 && a.length <= 44 && BASE58.test(a) && base58DecodedLength(a) === 32;
    case 'TRX':
      // Tron: T + 33 base58 = 34 chars
      return a.length === 34 && a.startsWith('T') && BASE58.test(a.slice(1));
    case 'TON':
      // Friendly: EQ… / UQ… ~48 chars base64url, or raw 0:<64 hex>
      if (/^[UE]Q[A-Za-z0-9_-]{46}$/.test(a)) return true;
      if (/^0:[a-fA-F0-9]{64}$/.test(a)) return true;
      return false;
    default:
      return false;
  }
}

function networkAddressHint(network) {
  const hints = {
    ETH: '0x… (42 символа, Ethereum)',
    BNB: '0x… (42 символа, BNB Smart Chain)',
    BASE: '0x… (42 символа, Base)',
    SOL: 'Solana base58, 32–44 символа',
    TRX: 'T… ровно 34 символа (TRON)',
    TON: 'UQ… / EQ… (GRAM) или 0:…'
  };
  return hints[network] || '';
}

function sanitizeUsernameInput(el) {
  const clean = () => {
    let v = el.value;
    // убрать @ если вставили
    v = v.replace(/^@+/, '');
    // только латиница, цифры, _
    v = v.replace(/[^a-zA-Z0-9_]/g, '');
    // не начинать с цифры или _
    if (v && !/^[a-zA-Z]/.test(v)) {
      v = v.replace(/^[^a-zA-Z]+/, '');
    }
    if (v.length > 32) v = v.slice(0, 32);
    if (el.value !== v) el.value = v;
  };

  el.addEventListener('input', clean);
  el.addEventListener('paste', (e) => {
    e.preventDefault();
    const text = (e.clipboardData || window.clipboardData).getData('text') || '';
    const start = el.selectionStart || 0;
    const end = el.selectionEnd || 0;
    const before = el.value.slice(0, start);
    const after = el.value.slice(end);
    el.value = before + text + after;
    clean();
  });
  // блок ввода запрещённых клавиш
  el.addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const allowed = ['Backspace', 'Delete', 'Tab', 'ArrowLeft', 'ArrowRight', 'Home', 'End'];
    if (allowed.includes(e.key)) return;
    if (e.key.length === 1 && !/[a-zA-Z0-9_]/.test(e.key)) {
      e.preventDefault();
    }
  });
}

function sanitizeStarsQty(el) {
  const clean = () => {
    // только цифры, без минуса, точек, букв
    let v = el.value.replace(/\D/g, '');
    // убрать ведущие нули (кроме пустого)
    if (v.length > 1) v = v.replace(/^0+/, '') || '0';
    if (v.length > 5) v = v.slice(0, 5); // max 10000
    if (el.value !== v) el.value = v;
  };

  el.addEventListener('input', clean);
  el.addEventListener('paste', (e) => {
    e.preventDefault();
    const text = (e.clipboardData || window.clipboardData).getData('text') || '';
    el.value = text.replace(/\D/g, '').slice(0, 5);
    clean();
    el.dispatchEvent(new Event('input'));
  });
  el.addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const allowed = ['Backspace', 'Delete', 'Tab', 'ArrowLeft', 'ArrowRight', 'Home', 'End'];
    if (allowed.includes(e.key)) return;
    // запрет e, E, +, -, ., и любых не-цифр
    if (e.key.length === 1 && !/[0-9]/.test(e.key)) {
      e.preventDefault();
    }
  });
  el.addEventListener('blur', () => {
    let n = parseInt(el.value, 10);
    if (isNaN(n) || n < 50) n = 50;
    if (n > 10000) n = 10000;
    el.value = String(n);
    el.dispatchEvent(new Event('input'));
  });
}

function openFixedCryptoProductModal(product, body) {
  const networks = getProductNetworks(product);
  const amountTon = Number(product.priceTon);
  body.innerHTML = `
    <h2 style="margin:0 0 6px;font-family:'Orbitron',sans-serif;text-align:center;">${escapeHtml(product.title)}</h2>
    <p style="color:var(--text-muted);text-align:center;margin:0 0 16px;font-size:0.9rem;">Оплата в GRAM · получение токена в выбранной сети</p>
    <div class="form-group" style="margin-bottom:14px;">
      <label>Сеть получения</label>
      <div id="cryptoProductNetworks" style="display:flex;flex-wrap:wrap;gap:8px;margin-top:7px;">
        ${networks.map(network => `<button type="button" class="btn btn-outline crypto-product-net" data-net="${network}" style="padding:8px 12px;">${network}</button>`).join('')}
      </div>
      ${networks.length ? '' : '<p style="color:#e63946;font-size:0.85rem;">Для этого объявления не настроены сети. Свяжитесь с продавцом.</p>'}
    </div>
    <div class="form-group">
      <label>Адрес получателя</label>
      <input type="text" id="cryptoProductWallet" placeholder="Сначала выберите сеть" spellcheck="false" autocomplete="off" style="width:100%;padding:10px 14px;background:rgba(255,255,255,0.06);border:1px solid var(--border);border-radius:8px;color:#fff;font-family:monospace;font-size:0.85rem;">
      <div id="cryptoProductWalletHint" style="margin-top:6px;color:var(--text-muted);font-size:0.82rem;"></div>
    </div>
    <div style="margin:14px 0;padding:12px;border:1px solid var(--border);border-radius:10px;background:rgba(255,255,255,0.04);">
      <div style="color:var(--text-muted);font-size:0.8rem;">К оплате</div>
      <div style="font-size:1.45rem;font-weight:700;">${formatTon(amountTon)} GRAM</div>
    </div>
    <button class="btn btn-primary" style="width:100%;" id="cryptoProductBuyBtn" disabled>Выберите сеть и укажите адрес</button>
  `;
  document.getElementById('productModal').classList.add('open');

  const walletEl = document.getElementById('cryptoProductWallet');
  const hintEl = document.getElementById('cryptoProductWalletHint');
  const buyBtn = document.getElementById('cryptoProductBuyBtn');
  let selectedNetwork = null;

  const refreshValidation = () => {
    const value = (walletEl.value || '').trim();
    if (!selectedNetwork) {
      hintEl.textContent = 'Сначала выберите сеть получения';
      hintEl.style.color = 'var(--text-muted)';
      walletEl.style.borderColor = '';
      buyBtn.disabled = true;
      return false;
    }
    if (!value) {
      hintEl.textContent = networkAddressHint(selectedNetwork);
      hintEl.style.color = 'var(--text-muted)';
      walletEl.style.borderColor = '';
      buyBtn.disabled = true;
      return false;
    }
    const valid = isValidAddressForNetwork(value, selectedNetwork);
    hintEl.textContent = valid
      ? `Формат адреса подходит для ${selectedNetwork}`
      : `Адрес не соответствует формату сети ${selectedNetwork}`;
    hintEl.style.color = valid ? '#2ecc71' : '#e63946';
    walletEl.style.borderColor = valid ? 'rgba(46,204,113,0.7)' : 'rgba(230,57,70,0.8)';
    buyBtn.disabled = !valid;
    buyBtn.textContent = valid ? `Продолжить · ${formatTon(amountTon)} GRAM` : 'Проверьте адрес';
    return valid;
  };

  document.querySelectorAll('.crypto-product-net').forEach(button => {
    button.addEventListener('click', () => {
      document.querySelectorAll('.crypto-product-net').forEach(item => {
        item.classList.remove('btn-primary');
        item.classList.add('btn-outline');
      });
      button.classList.remove('btn-outline');
      button.classList.add('btn-primary');
      selectedNetwork = button.dataset.net;
      walletEl.placeholder = `Адрес ${selectedNetwork}`;
      refreshValidation();
    });
  });
  walletEl.addEventListener('input', refreshValidation);
  walletEl.addEventListener('paste', () => setTimeout(refreshValidation, 0));
  walletEl.addEventListener('blur', refreshValidation);

  buyBtn.addEventListener('click', async () => {
    if (!selectedNetwork || !refreshValidation()) {
      showToast('Проверьте выбранную сеть и адрес', 'error');
      return;
    }
    const wallet = walletEl.value.trim();
    const buyerContact = requestBuyerContact(); if (!buyerContact) return;
    try {
      const order = await createCryptoProductOrder({ product, network: selectedNetwork, wallet, buyerContact });
      renderTonOrderPayment(order, `${product.title} · ${selectedNetwork}`, `Токен будет отправлен на ${wallet}`);
    } catch (error) { showToast(error.message, 'error'); }
  });
}

function renderTonOrderPayment(order, orderTitle, receiveDescription) {
  const body = document.getElementById('modalBody');
  body.innerHTML = `
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:14px;">
      <h2 style="margin:0;font-family:'Orbitron',sans-serif;font-size:1.12rem;flex:1;">Оплата заказа <span style="color:var(--text-muted);font-size:0.85rem;">#${escapeHtml(order.id.replace(/^ORD-/, ''))}</span></h2>
    </div>
    <div style="background:rgba(255,255,255,0.04);border:1px solid var(--border);border-radius:14px;padding:14px;margin-bottom:14px;">
      <div style="font-weight:700;margin-bottom:6px;">${escapeHtml(orderTitle)}</div>
      <div style="font-size:1.4rem;font-weight:700;color:var(--accent);">${formatTon(order.tonAmount)} GRAM</div>
      <div style="margin-top:6px;color:var(--text-muted);font-size:0.82rem;word-break:break-word;">${escapeHtml(receiveDescription)}</div>
    </div>
    <div style="margin-bottom:12px;">
      <div style="font-size:0.8rem;color:var(--text-muted);margin-bottom:6px;">Адрес оплаты (сеть GRAM)</div>
      <div style="display:flex;gap:8px;align-items:center;">
        <code id="payTonAddr" style="flex:1;min-width:0;word-break:break-all;font-size:0.8rem;background:rgba(255,255,255,0.06);padding:10px 12px;border-radius:10px;border:1px solid var(--border);">${escapeHtml(getTonAddress())}</code>
        <button type="button" class="btn btn-outline" id="copyTonAddrBtn" style="white-space:nowrap;padding:10px 12px;">Копировать</button>
      </div>
    </div>
    <div style="margin-bottom:12px;">
      <div style="font-size:0.8rem;color:var(--text-muted);margin-bottom:6px;">Обязательный комментарий к переводу (MEMO)</div>
      <div style="display:flex;gap:8px;align-items:center;">
        <code id="payMemoCode" style="flex:1;word-break:break-all;font-size:1rem;font-weight:700;background:rgba(255,255,255,0.06);padding:10px 12px;border-radius:10px;border:1px solid var(--border);">${escapeHtml(order.memo)}</code>
        <button type="button" class="btn btn-outline" id="copyMemoBtn" style="white-space:nowrap;padding:10px 12px;">Копировать</button>
      </div>
    </div>
    <div id="payStatusBlock" style="text-align:center;padding:18px 12px;margin-bottom:12px;">
      <div class="pay-spinner" id="paySpinner" aria-hidden="true"></div>
      <div id="payStatus" style="margin-top:12px;color:var(--text-muted);font-size:0.95rem;">Ожидаем поступление GRAM</div>
      <div id="payStatusSub" style="margin-top:4px;font-size:0.8rem;color:var(--text-muted);">Проверяем транзакцию в блокчейне по точной сумме и уникальному MEMO.</div>
    </div>
    <button type="button" class="btn btn-outline" style="width:100%;" id="cancelPayBtn">Отменить заказ</button>
  `;
  bindCopyTonAddr();

  document.getElementById('copyMemoBtn')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(order.memo);
      showToast('MEMO скопирован', 'success');
    } catch {
      showToast(order.memo, 'success');
    }
  });

  let paymentConfirmed = false;
  document.getElementById('cancelPayBtn')?.addEventListener('click', () => {
    if (paymentConfirmed) {
      closeModal();
      return;
    }
    stopPaymentPoll();
    updateOrder(order.id, { status: 'cancelled' });
    closeModal();
  });

  const statusEl = document.getElementById('payStatus');
  const statusSub = document.getElementById('payStatusSub');
  const spinnerEl = document.getElementById('paySpinner');
  startPaymentPoll(order.id, hit => {
    paymentConfirmed = true;
    if (spinnerEl) {
      spinnerEl.classList.remove('pay-spinner');
      spinnerEl.classList.add('pay-check');
      spinnerEl.textContent = '✓';
    }
    if (statusEl) statusEl.innerHTML = '<span style="color:#2ecc71;font-weight:600;">Платёж подтверждён в GRAM</span>';
    if (statusSub) statusSub.textContent = `Получено ${formatTon(hit.valueTon)} GRAM. Следующий шаг — отправка токена продавцом вручную.`;
    const cancelBtn = document.getElementById('cancelPayBtn');
    if (cancelBtn) {
      cancelBtn.textContent = 'Закрыть';
    }
    showToast('GRAM-платёж найден в блокчейне', 'success');
  }, (tries, error) => {
    if (statusSub) statusSub.textContent = error
      ? `Проверка #${tries}: ${error}`
      : `Проверка #${tries} · обновление примерно раз в 7 секунд`;
  });
}

function openProductModal(id) {
  const p = products.find(x => x.id === id);
  if (!p) return;
  const body = document.getElementById('modalBody');

  if (p.special === 'stars') {
    body.innerHTML = `
      <div style="text-align:center;margin-bottom:16px;font-size:3rem;">⭐</div>
      <div class="product-category">Telegram</div>
      <h2 style="margin:8px 0 12px;font-family:'Orbitron',sans-serif;">Telegram Stars</h2>
      <p style="color:var(--text-muted);line-height:1.5;margin-bottom:18px;">От 50 до 10 000 Stars. Только цифры и латинский username.</p>
      <div class="form-group">
        <label>Количество Stars (50–10000)</label>
        <input type="text" inputmode="numeric" id="starsQty" value="100" maxlength="5" style="width:100%;padding:10px 14px;background:rgba(255,255,255,0.06);border:1px solid var(--border);border-radius:8px;color:#fff;">
      </div>
      <div class="form-group">
        <label>Username получателя (без @)</label>
        <input type="text" id="starsUser" placeholder="username" maxlength="32" autocomplete="off" style="width:100%;padding:10px 14px;background:rgba(255,255,255,0.06);border:1px solid var(--border);border-radius:8px;color:#fff;">
      </div>
      <div class="product-price" style="margin:12px 0 18px;" id="starsTotal">Итого: ${formatPrice(100 * STAR_PRICE)} ₽</div>
      <button class="btn btn-primary" style="width:100%;" id="starsBuyBtn">Оформить</button>
    `;
    document.getElementById('productModal').classList.add('open');
    const qtyInput = document.getElementById('starsQty');
    const userInput = document.getElementById('starsUser');
    const totalEl = document.getElementById('starsTotal');
    sanitizeStarsQty(qtyInput);
    sanitizeUsernameInput(userInput);
    const updateTotal = () => {
      let q = parseInt(qtyInput.value, 10) || 0;
      if (q < 50) q = 50;
      if (q > 10000) q = 10000;
      totalEl.textContent = `Итого: ${formatPrice(Math.round(q * STAR_PRICE))} ₽`;
    };
    qtyInput.addEventListener('input', updateTotal);
    document.getElementById('starsBuyBtn').addEventListener('click', async () => {
      let q = parseInt(qtyInput.value, 10);
      if (isNaN(q) || q < 50 || q > 10000) {
        showToast('Количество Stars: от 50 до 10 000', 'error');
        return;
      }
      const user = (userInput.value || '').trim();
      if (!isValidTelegramUsername(user)) {
        showToast('Username: 5–32 символа, латиница, начинается с буквы', 'error');
        return;
      }
      const buyerContact = requestBuyerContact(); if (!buyerContact) return;
      try {
        const order = await createServiceOrder({ product: p, username: user, quantity: q, buyerContact });
        showToast(`Заявка ${order.id}: ${q} Stars → @${user} отправлена продавцу`, 'success');
        closeModal();
      } catch (error) { showToast(error.message, 'error'); }
    });
    return;
  }

  if (p.special === 'premium') {
    body.innerHTML = `
      <div style="text-align:center;margin-bottom:16px;font-size:3rem;">✈️</div>
      <div class="product-category">Telegram</div>
      <h2 style="margin:8px 0 12px;font-family:'Orbitron',sans-serif;">Telegram Premium</h2>
      <p style="color:var(--text-muted);line-height:1.5;margin-bottom:18px;">Выберите срок подписки</p>
      <div class="premium-options" style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:18px;">
        ${[3,6,12,24].map(m => `
          <button class="btn btn-outline premium-opt" data-months="${m}" style="padding:14px;">
            <div style="font-weight:700;font-size:1.1rem;">${m} мес.</div>
            <div style="color:var(--accent);margin-top:4px;">${formatPrice(PREMIUM_PRICES[m])} ₽</div>
          </button>
        `).join('')}
      </div>
      <div class="form-group">
        <label>Username получателя (без @)</label>
        <input type="text" id="premiumUser" placeholder="username" maxlength="32" autocomplete="off" style="width:100%;padding:10px 14px;background:rgba(255,255,255,0.06);border:1px solid var(--border);border-radius:8px;color:#fff;">
      </div>
      <button class="btn btn-primary" style="width:100%;margin-top:8px;" id="premiumBuyBtn" disabled>Выберите срок</button>
    `;
    document.getElementById('productModal').classList.add('open');
    sanitizeUsernameInput(document.getElementById('premiumUser'));
    let selectedMonths = null;
    document.querySelectorAll('.premium-opt').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.premium-opt').forEach(b => {
          b.style.borderColor = '';
          b.style.background = '';
        });
        btn.style.borderColor = 'var(--accent)';
        btn.style.background = 'rgba(230,57,70,0.15)';
        selectedMonths = parseInt(btn.dataset.months, 10);
        const buyBtn = document.getElementById('premiumBuyBtn');
        buyBtn.disabled = false;
        buyBtn.textContent = `Купить на ${selectedMonths} мес. — ${formatPrice(PREMIUM_PRICES[selectedMonths])} ₽`;
      });
    });
    document.getElementById('premiumBuyBtn').addEventListener('click', async () => {
      if (!selectedMonths) return;
      const user = (document.getElementById('premiumUser').value || '').trim();
      if (!isValidTelegramUsername(user)) {
        showToast('Username: 5–32 символа, латиница, начинается с буквы', 'error');
        return;
      }
      const buyerContact = requestBuyerContact(); if (!buyerContact) return;
      try {
        const order = await createServiceOrder({ product: p, username: user, months: selectedMonths, buyerContact });
        showToast(`Заявка ${order.id}: Premium ${selectedMonths} мес. → @${user} отправлена продавцу`, 'success');
        closeModal();
      } catch (error) { showToast(error.message, 'error'); }
    });
    return;
  }


  if (p.category === 'crypto' && p.special !== 'usdt') {
    openFixedCryptoProductModal(p, body);
    return;
  }

  if (p.special === 'usdt') {
    const exchange = getUsdtExchangeConfig(p);
    if (!exchange.enabled) { body.innerHTML = '<p class="empty-state">Обмен GRAM → USDT временно отключён владельцем сайта.</p>'; document.getElementById('productModal').classList.add('open'); return; }
    const minimumGram = usdtToTon(exchange.minUsd, exchange);
    const enabledNetworks = getProductNetworks(p);
    body.innerHTML = `
      <h2 style="margin:0 0 4px;font-family:'Orbitron',sans-serif;text-align:center;font-size:1.25rem;">Обмен GRAM → USDT</h2>
      <p style="color:var(--text-muted);text-align:center;margin:0 0 14px;font-size:0.9rem;">Оплата только в GRAM · минимум $${exchange.minUsd} USDT · сети: ${enabledNetworks.join(', ')}</p>

      <div class="form-group" style="margin-bottom:12px;">
        <label>Пара (сеть получения USDT)</label>
        <div id="usdtNetworks" style="display:flex;flex-wrap:wrap;gap:8px;margin-top:6px;">
          ${enabledNetworks.map(n => `
            <button type="button" class="btn btn-outline usdt-net" data-net="${n}" style="padding:8px 12px;min-width:56px;font-size:0.85rem;">GRAM → ${n}</button>
          `).join('')}
        </div>
      </div>

      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:12px;">
        <div style="background:rgba(255,255,255,0.05);border:1px solid var(--border);border-radius:12px;padding:12px;">
          <div style="font-size:0.75rem;color:var(--text-muted);margin-bottom:6px;">Вы отправляете</div>
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
            <input type="text" inputmode="decimal" id="usdtSendTon" value="${minimumGram}" maxlength="10"
              style="width:100%;background:transparent;border:none;outline:none;color:#fff;font-size:1.35rem;font-weight:700;padding:0;">
            <div style="display:flex;align-items:center;gap:6px;background:rgba(0,136,204,0.2);border:1px solid rgba(0,136,204,0.45);border-radius:20px;padding:4px 10px;font-size:0.85rem;font-weight:600;white-space:nowrap;">
              ◆ GRAM
            </div>
          </div>
          <div id="usdtSendHint" style="font-size:0.75rem;color:var(--text-muted);margin-top:6px;">к оплате в сети GRAM · мин. ${formatTon(minimumGram)}</div>
        </div>
        <div style="background:rgba(255,255,255,0.05);border:1px solid var(--border);border-radius:12px;padding:12px;">
          <div style="font-size:0.75rem;color:var(--text-muted);margin-bottom:6px;">Вы получаете</div>
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
            <input type="text" inputmode="numeric" id="usdtAmount" value="${exchange.minUsd}" maxlength="8"
              style="width:100%;background:transparent;border:none;outline:none;color:#fff;font-size:1.35rem;font-weight:700;padding:0;">
            <div id="usdtRecvBadge" style="display:flex;align-items:center;gap:6px;background:rgba(38,161,123,0.2);border:1px solid rgba(38,161,123,0.45);border-radius:20px;padding:4px 10px;font-size:0.8rem;font-weight:600;white-space:nowrap;">
              USDT
            </div>
          </div>
          <div id="usdtRecvHint" style="font-size:0.75rem;color:var(--text-muted);margin-top:6px;">выберите сеть пары</div>
        </div>
      </div>

      <div style="background:rgba(255,255,255,0.04);border-radius:10px;padding:10px 12px;margin-bottom:12px;font-size:0.85rem;color:var(--text-muted);display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <span>Курс по объёму: <span id="usdtRateLine">$${exchange.minUsd} → ${formatTon(minimumGram)} GRAM</span></span>
        <span id="usdtPairLine" style="color:var(--accent);font-weight:600;">Пара не выбрана</span>
      </div>

      <div class="form-group">
        <label>Адрес получателя USDT</label>
        <div style="position:relative;">
          <input type="text" id="usdtWallet" placeholder="Сначала выберите пару, затем вставьте адрес" spellcheck="false" autocomplete="off" style="width:100%;padding:10px 36px 10px 14px;background:rgba(255,255,255,0.06);border:1px solid var(--border);border-radius:8px;color:#fff;font-family:monospace;font-size:0.85rem;">
          <span id="usdtWalletMark" style="position:absolute;right:12px;top:50%;transform:translateY(-50%);font-size:1.1rem;display:none;"></span>
        </div>
        <div id="usdtWalletHint" style="margin-top:6px;font-size:0.85rem;color:var(--text-muted);"></div>
      </div>

      ${paymentBoxHtml('К оплате: <strong id="payBoxTonLabel">' + formatTon(minimumGram) + ' GRAM</strong>')}
      <button class="btn btn-primary" style="width:100%;margin-top:14px;" id="usdtBuyBtn" disabled>Выберите пару</button>
    `;
    document.getElementById('productModal').classList.add('open');
    let selectedNet = null;
    const amountEl = document.getElementById('usdtAmount');
    const buyBtn = document.getElementById('usdtBuyBtn');
    const walletEl = document.getElementById('usdtWallet');
    const markEl = document.getElementById('usdtWalletMark');
    const hintEl = document.getElementById('usdtWalletHint');
    const sendTonEl = document.getElementById('usdtSendTon');
    const rateLine = document.getElementById('usdtRateLine');
    const pairLine = document.getElementById('usdtPairLine');
    const recvBadge = document.getElementById('usdtRecvBadge');
    const recvHint = document.getElementById('usdtRecvHint');

    function refreshWalletValidation() {
      const val = (walletEl.value || '').trim();
      if (!selectedNet) {
        markEl.style.display = 'none';
        hintEl.style.color = 'var(--text-muted)';
        hintEl.textContent = 'Сначала выберите пару GRAM → сеть';
        walletEl.style.borderColor = '';
        return false;
      }
      if (!val) {
        markEl.style.display = 'none';
        hintEl.style.color = 'var(--text-muted)';
        hintEl.textContent = networkAddressHint(selectedNet);
        walletEl.style.borderColor = '';
        return false;
      }
      if (isValidAddressForNetwork(val, selectedNet)) {
        markEl.style.display = 'inline';
        markEl.textContent = '✓';
        markEl.style.color = '#2ecc71';
        hintEl.style.color = '#2ecc71';
        hintEl.textContent = 'Адрес подходит для сети ' + selectedNet;
        walletEl.style.borderColor = 'rgba(46,204,113,0.7)';
        return true;
      }
      markEl.style.display = 'inline';
      markEl.textContent = '✕';
      markEl.style.color = '#e63946';
      hintEl.style.color = '#e63946';
      hintEl.textContent = 'Не похоже на адрес сети ' + selectedNet;
      walletEl.style.borderColor = 'rgba(230,57,70,0.8)';
      return false;
    }

    let editingField = null; // 'usd' | 'ton' — чтобы не зацикливать пересчёт

    function getCurrentUsd() {
      let usd = parseInt(String(amountEl.value).replace(/\D/g, ''), 10);
      return isNaN(usd) ? 0 : usd;
    }

    function getCurrentTon() {
      const raw = String(sendTonEl.value || '').replace(',', '.').replace(/[^\d.]/g, '');
      const t = parseFloat(raw);
      return isNaN(t) ? 0 : t;
    }

    function syncFromUsd() {
      const usd = getCurrentUsd();
      const validUsd = Number.isSafeInteger(usd) && usd >= exchange.minUsd && usd <= 1_000_000;
      const ton = validUsd ? usdtToTon(usd, exchange) : minimumGram;
      if (editingField !== 'ton') sendTonEl.value = validUsd ? String(ton) : '';
      updatePayAndBtn(usd >= exchange.minUsd ? usd : 0, ton);
    }

    function syncFromTon() {
      let ton = getCurrentTon();
      if (ton > 0 && ton < minimumGram) ton = minimumGram;
      const usd = ton >= minimumGram ? tonToUsdt(ton, exchange) : exchange.minUsd;
      if (editingField !== 'usd') {
        amountEl.value = ton >= minimumGram ? String(usd) : '';
      }
      updatePayAndBtn(ton >= minimumGram ? usd : 0, ton >= minimumGram ? ton : usdtToTon(exchange.minUsd, exchange));
    }

    function updatePayAndBtn(usd, ton) {
      if (rateLine) rateLine.textContent = `$${exchange.minUsd} → ${formatTon(minimumGram)} GRAM · базовая оплата + курс`;
      const validAmount = Number.isSafeInteger(usd) && usd >= exchange.minUsd && usd <= 1_000_000;
      const payLabel = document.getElementById('payBoxTonLabel');
      const effectiveTon = validAmount ? usdtToTon(usd, exchange) : minimumGram;
      if (payLabel) payLabel.textContent = formatTon(effectiveTon);
      const box = document.getElementById('tonPayAmount');
      if (box) box.textContent = formatTon(effectiveTon);
      if (selectedNet) {
        buyBtn.disabled = !validAmount;
        buyBtn.textContent = validAmount ? `Обменять · ${formatTon(effectiveTon)} → USDT ${selectedNet}` : (usd > 1_000_000 ? 'Максимум $1 000 000' : `Минимум $${exchange.minUsd}`);
        if (pairLine) pairLine.textContent = `GRAM → USDT (${selectedNet})`;
        if (recvBadge) recvBadge.textContent = `USDT · ${selectedNet}`;
        if (recvHint) recvHint.textContent = selectedNet + ' · от $' + exchange.minUsd;
      } else {
        buyBtn.disabled = true;
        buyBtn.textContent = 'Выберите пару';
        if (pairLine) pairLine.textContent = 'Пара не выбрана';
        if (recvBadge) recvBadge.textContent = 'USDT';
        if (recvHint) recvHint.textContent = 'выберите сеть пары';
      }
    }

    function updateUsdtPrice() {
      // legacy name — keep for net buttons etc.
      if (editingField === 'ton') syncFromTon();
      else syncFromUsd();
    }

    walletEl.addEventListener('input', refreshWalletValidation);
    walletEl.addEventListener('paste', () => setTimeout(refreshWalletValidation, 0));
    walletEl.addEventListener('blur', refreshWalletValidation);

    amountEl.addEventListener('input', () => {
      editingField = 'usd';
      amountEl.value = amountEl.value.replace(/\D/g, '');
      syncFromUsd();
    });
    amountEl.addEventListener('blur', () => {
      editingField = null;
      let usd = getCurrentUsd();
      if (usd > 0 && usd < exchange.minUsd) {
        amountEl.value = String(exchange.minUsd);
        syncFromUsd();
      }
    });

    sendTonEl.addEventListener('input', () => {
      editingField = 'ton';
      // разрешаем цифры и одну точку/запятую
      let v = sendTonEl.value.replace(',', '.').replace(/[^\d.]/g, '');
      const parts = v.split('.');
      if (parts.length > 2) v = parts[0] + '.' + parts.slice(1).join('');
      if (parts[1] && parts[1].length > 2) v = parts[0] + '.' + parts[1].slice(0, 2);
      sendTonEl.value = v;
      syncFromTon();
    });
    sendTonEl.addEventListener('blur', () => {
      editingField = null;
      let ton = getCurrentTon();
      if (ton > 0 && ton < minimumGram) {
        sendTonEl.value = String(minimumGram);
        syncFromTon();
      } else if (ton >= minimumGram) {
        // нормализуем до 2 знаков
        const t = Math.round(ton * 100) / 100;
        sendTonEl.value = String(t);
        syncFromTon();
      }
    });

    document.querySelectorAll('.usdt-net').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.usdt-net').forEach(b => {
          b.classList.remove('btn-primary');
          b.classList.add('btn-outline');
        });
        btn.classList.remove('btn-outline');
        btn.classList.add('btn-primary');
        selectedNet = btn.dataset.net;
        updateUsdtPrice();
        refreshWalletValidation();
      });
    });

    bindCopyTonAddr();
    syncFromUsd();
    refreshWalletValidation();

    buyBtn.addEventListener('click', async () => {
      if (!currentUser) { navigateTo('account'); showToast('Войдите или зарегистрируйтесь, чтобы оформить заказ', 'error'); return; }
      if (!selectedNet) {
        showToast('Выберите пару (сеть USDT)', 'error');
        return;
      }
      let usd = getCurrentUsd();
      let ton = getCurrentTon();
      // если пользователь ввёл GRAM — берём USD из формулы, и наоборот
      if (ton >= minimumGram && (usd < exchange.minUsd || Math.abs(usdtToTon(usd, exchange) - ton) > 0.02)) {
        usd = tonToUsdt(ton, exchange);
        amountEl.value = String(usd);
      }
      if (!Number.isSafeInteger(usd) || usd < exchange.minUsd || usd > 1_000_000) {
        showToast(`Минимум от $${exchange.minUsd} (${formatTon(minimumGram)} GRAM)`, 'error');
        return;
      }
      ton = usdtToTon(usd, exchange);
      const wallet = (walletEl.value || '').trim();
      if (!wallet) {
        showToast('Укажите адрес получателя USDT', 'error');
        return;
      }
      if (!isValidAddressForNetwork(wallet, selectedNet)) {
        showToast('Не похоже на адрес сети ' + selectedNet, 'error');
        refreshWalletValidation();
        return;
      }
      const buyerContact = requestBuyerContact(); if (!buyerContact) return;
      let order;
      try { order = await createUsdtOrder({ usd, network: selectedNet, wallet, buyerContact }); }
      catch (error) { showToast(error.message, 'error'); return; }
      const payAddr = getTonAddress();
      const shortRecv = wallet.length > 14 ? wallet.slice(0, 6) + '…' + wallet.slice(-4) : wallet;
      body.innerHTML = `
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:14px;">
          <button type="button" id="payBackBtn" class="btn btn-outline" style="padding:6px 10px;font-size:0.85rem;">← Обмен</button>
          <h2 style="margin:0;font-family:'Orbitron',sans-serif;font-size:1.15rem;flex:1;">Оплата <span style="color:var(--text-muted);font-weight:500;font-size:0.9rem;">#${escapeHtml(order.id.replace(/^ORD-/, ''))}</span></h2>
        </div>

        <div style="background:rgba(255,255,255,0.04);border:1px solid var(--border);border-radius:14px;padding:16px;margin-bottom:12px;">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;margin-bottom:10px;">
            <div style="font-size:0.8rem;color:var(--text-muted);">Отправьте</div>
            <div style="font-size:0.75rem;color:var(--text-muted);">Курс зафиксирован</div>
          </div>
          <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px;">
            <div style="width:36px;height:36px;border-radius:50%;background:rgba(0,136,204,0.25);display:flex;align-items:center;justify-content:center;font-weight:700;color:#0098ea;">◆</div>
            <div style="font-size:1.45rem;font-weight:700;letter-spacing:0.02em;">${formatTon(ton)} <span style="font-size:0.95rem;font-weight:600;color:var(--text-muted);">GRAM</span></div>
          </div>
          <div style="font-size:0.85rem;color:var(--text-muted);">
            Получите <strong style="color:#fff;">$${formatPrice(usd)} USDT</strong>
            <span style="color:var(--accent);">· ${escapeHtml(selectedNet)}</span>
            на <code style="font-size:0.8rem;">${escapeHtml(shortRecv)}</code>
          </div>
        </div>

        <div style="margin-bottom:12px;">
          <div style="font-size:0.8rem;color:var(--text-muted);margin-bottom:6px;">Кошелёк для оплаты (сеть GRAM)</div>
          <div style="display:flex;gap:8px;align-items:center;">
            <code id="payTonAddr" style="flex:1;min-width:0;word-break:break-all;font-size:0.8rem;background:rgba(255,255,255,0.06);padding:10px 12px;border-radius:10px;border:1px solid var(--border);">${escapeHtml(payAddr)}</code>
            <button type="button" class="btn btn-outline" id="copyTonAddrBtn" style="white-space:nowrap;padding:10px 12px;" title="Копировать">⧉</button>
          </div>
        </div>

        <div style="margin-bottom:12px;">
          <div style="font-size:0.8rem;color:var(--text-muted);margin-bottom:6px;">Комментарий к переводу <span style="color:#f0a020;">(обязательно)</span></div>
          <div style="display:flex;gap:8px;align-items:center;">
            <code id="payMemoCode" style="flex:1;font-size:1rem;font-weight:700;letter-spacing:0.06em;background:rgba(255,255,255,0.06);padding:10px 12px;border-radius:10px;border:1px solid var(--border);color:#fff;">${escapeHtml(order.memo)}</code>
            <button type="button" class="btn btn-outline" id="copyMemoBtn" style="white-space:nowrap;padding:10px 12px;" title="Копировать">⧉</button>
          </div>
        </div>

        <div style="background:rgba(240,160,32,0.12);border:1px solid rgba(240,160,32,0.35);border-radius:12px;padding:12px 14px;margin-bottom:14px;font-size:0.85rem;line-height:1.45;color:#f5d9a0;">
          <strong style="color:#f0a020;">⚠ Комментарий (MEMO) к переводу обязателен.</strong><br>
          Отправляйте GRAM строго с этим комментарием — без него платёж может не зачислиться автоматически.
        </div>

        <div id="payStatusBlock" style="text-align:center;padding:18px 12px;margin-bottom:12px;">
          <div class="pay-spinner" id="paySpinner" aria-hidden="true"></div>
          <div id="payStatus" style="margin-top:12px;color:var(--text-muted);font-size:0.95rem;">
            Ожидаем поступление GRAM
          </div>
          <div id="payStatusSub" style="margin-top:4px;font-size:0.8rem;color:var(--text-muted);opacity:0.85;">
            Как только платёж придёт с этим комментарием, статус обновится
          </div>
        </div>

        <button type="button" class="btn btn-outline" style="width:100%;margin-top:4px;" id="cancelPayBtn">Отменить заказ</button>
        <div style="text-align:center;margin-top:14px;font-size:0.85rem;">
          <a href="https://t.me/kesoidik" target="_blank" rel="noopener noreferrer" style="color:var(--text-muted);text-decoration:none;">
            Вопрос по заявке? <span style="color:var(--accent);text-decoration:underline;">Поддержка</span>
          </a>
        </div>
      `;
      bindCopyTonAddr();
      const copyMemoBtn = document.getElementById('copyMemoBtn');
      if (copyMemoBtn) {
        copyMemoBtn.addEventListener('click', async () => {
          try {
            await navigator.clipboard.writeText(order.memo);
            showToast('Комментарий скопирован', 'success');
          } catch {
            showToast(order.memo, 'success');
          }
        });
      }
      document.getElementById('payBackBtn')?.addEventListener('click', () => {
        stopPaymentPoll();
        updateOrder(order.id, { status: 'cancelled' });
        closeModal();
      });
      const statusEl = document.getElementById('payStatus');
      const statusSub = document.getElementById('payStatusSub');
      const spinnerEl = document.getElementById('paySpinner');
      let paymentConfirmed = false;
      document.getElementById('cancelPayBtn').addEventListener('click', () => {
        if (paymentConfirmed) {
          closeModal();
          return;
        }
        stopPaymentPoll();
        updateOrder(order.id, { status: 'cancelled' });
        closeModal();
        showToast('Заказ отменён', 'error');
      });
      startPaymentPoll(order.id, (hit) => {
        paymentConfirmed = true;
        if (spinnerEl) {
          spinnerEl.classList.remove('pay-spinner');
          spinnerEl.classList.add('pay-check');
          spinnerEl.innerHTML = '✓';
        }
        if (statusEl) {
          statusEl.innerHTML = `<span style="color:#2ecc71;font-weight:600;">Оплата получена</span>`;
        }
        if (statusSub) {
          statusSub.textContent = `Получено ${formatTon(hit.valueTon)} GRAM. Продавцу нужно вручную отправить USDT в сети ${selectedNet} на указанный адрес. Для связи используйте поддержку.`;
        }
        const cancelBtn = document.getElementById('cancelPayBtn');
        if (cancelBtn) {
          cancelBtn.textContent = 'Закрыть';
        }
        showToast('GRAM получен. Нужна ручная отправка токена продавцом.', 'success');
      }, (tries, err) => {
        if (!statusSub) return;
        if (err) {
          statusSub.textContent = `Проверка #${tries}: ${err}`;
        } else {
          statusSub.textContent = `Проверка #${tries} · обновляем каждые 5 сек`;
        }
      });
    });

return;
  }

  // Default product modal
  const tonPay = p.priceTon != null && p.priceTon > 0 ? formatTon(p.priceTon) + ' GRAM' : null;
  body.innerHTML = `
    <div style="text-align:center;margin-bottom:20px;font-size:3rem;">
      ${p.image ? `<img src="${escapeHtml(p.image)}" style="max-width:100%;max-height:200px;border-radius:8px;" onerror="this.parentElement.innerHTML='${getCategoryEmoji(p.category)}'">` : getCategoryEmoji(p.category)}
    </div>
    <div class="product-category">${getCategoryName(p.category)}</div>
    <h2 style="margin:8px 0 12px;font-family:'Orbitron',sans-serif;">${escapeHtml(p.title)}</h2>
    <div class="product-price" style="margin-bottom:16px;">
      ${p.price > 0 ? formatPrice(p.price) + ' <span>₽</span>' : ''}
      ${tonPay ? (p.price > 0 ? ' · ' : '') + tonPay : (p.price > 0 ? '' : 'Цена по запросу')}
    </div>
    <p style="color:var(--text-muted);line-height:1.6;margin-bottom:12px;">${escapeHtml(p.description || 'Нет описания')}</p>
    ${tonPay ? paymentBoxHtml('К оплате: <strong>' + tonPay + '</strong>') : paymentBoxHtml('Оплата в GRAM (сумма по договорённости)')}
    <button class="btn btn-primary" style="width:100%;margin-top:14px;" id="defaultBuyBtn">Я оплатил / связаться</button>
  `;
  document.getElementById('productModal').classList.add('open');
  bindCopyTonAddr();
  document.getElementById('defaultBuyBtn').addEventListener('click', async () => {
    const buyerContact = requestBuyerContact(); if (!buyerContact) return;
    try {
      const order = await createServiceOrder({ product: p, buyerContact, details: tonPay ? `Клиент нажал «Я оплатил / связаться». Цена: ${tonPay}` : 'Покупатель просит связаться для уточнения оплаты' });
      showToast(`Заявка ${order.id} отправлена продавцу`, 'success');
      closeModal();
    } catch (error) { showToast(error.message, 'error'); }
  });
}

function closeModal() {
  stopPaymentPoll();
  document.getElementById('productModal').classList.remove('open');
}

// ===================== TOAST =====================
function showToast(msg, type = 'success') {
  const toast = document.getElementById('toast');
  toast.textContent = msg;
  toast.className = `toast show ${type}`;
  setTimeout(() => toast.classList.remove('show'), 2800);
}

// Make functions global for onclick
window.editProduct = editProduct;
window.quickPrice = quickPrice;
window.toggleActive = toggleActive;
window.deleteProduct = deleteProduct;
window.showDepositInstructionsBeforeDeposit = showDepositInstructionsBeforeDeposit;
