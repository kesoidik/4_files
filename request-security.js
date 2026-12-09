'use strict';

const FORBIDDEN_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
const MAX_JSON_DEPTH = 32;
const MAX_JSON_NODES = 20_000;

function clientError(message, status = 400) {
  return Object.assign(new Error(message), { status });
}

function validateDeclaredContentLength(rawLength, maxBytes) {
  if (rawLength === undefined) return null;
  const lengthText = String(rawLength);
  if (!/^[0-9]+$/.test(lengthText)) throw clientError('Некорректный Content-Length');
  const length = Number(lengthText);
  if (!Number.isSafeInteger(length) || length < 0) throw clientError('Некорректный Content-Length');
  if (length > maxBytes) throw clientError('Слишком большой запрос', 413);
  return length;
}

function parseSafeJsonObject(input) {
  let value;
  try {
    value = JSON.parse(Buffer.isBuffer(input) ? input.toString('utf8') : String(input ?? ''));
  } catch {
    throw clientError('Некорректный JSON');
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw clientError('JSON-тело должно быть объектом');
  }

  const pending = [{ value, depth: 0 }];
  let visited = 0;
  while (pending.length) {
    const current = pending.pop();
    visited++;
    if (visited > MAX_JSON_NODES) throw clientError('Слишком сложная структура JSON');
    if (current.depth > MAX_JSON_DEPTH) throw clientError('Слишком большая вложенность JSON');
    if (!current.value || typeof current.value !== 'object') continue;
    if (Array.isArray(current.value)) {
      for (const child of current.value) pending.push({ value: child, depth: current.depth + 1 });
      continue;
    }
    for (const key of Object.keys(current.value)) {
      if (FORBIDDEN_KEYS.has(key)) throw clientError('JSON содержит недопустимое имя поля');
      pending.push({ value: current.value[key], depth: current.depth + 1 });
    }
  }
  return value;
}

function parseSafeFormBody(input) {
  const params = new URLSearchParams(Buffer.isBuffer(input) ? input.toString('utf8') : String(input ?? ''));
  const parsed = Object.create(null);
  let count = 0;
  for (const [key, value] of params) {
    count++;
    if (count > 32 || key.length > 128 || FORBIDDEN_KEYS.has(key)) {
      throw clientError('Форма содержит недопустимые поля');
    }
    if (Object.prototype.hasOwnProperty.call(parsed, key)) {
      throw clientError('Повторяющиеся поля формы запрещены');
    }
    parsed[key] = value;
  }
  return parsed;
}

function createBoundedRateLimiter({ maxEntries = 5_000, cleanupEvery = 128 } = {}) {
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || !Number.isSafeInteger(cleanupEvery) || cleanupEvery < 1) {
    throw new TypeError('Invalid rate limiter bounds');
  }
  const buckets = new Map();
  let callsSinceCleanup = 0;

  function consume(key, max, windowMs, now = Date.now()) {
    if (!Number.isSafeInteger(max) || max < 1 || !Number.isSafeInteger(windowMs) || windowMs < 1 || !Number.isFinite(now)) {
      throw new TypeError('Invalid rate limit parameters');
    }
    const bucketKey = String(key);
    let bucket = buckets.get(bucketKey);
    if (!bucket || now >= bucket.resetAt) bucket = { count: 0, resetAt: now + windowMs };
    bucket.count++;
    buckets.delete(bucketKey);
    buckets.set(bucketKey, bucket);

    callsSinceCleanup++;
    if (callsSinceCleanup >= cleanupEvery || buckets.size > maxEntries) {
      callsSinceCleanup = 0;
      for (const [storedKey, storedBucket] of buckets) {
        if (now >= storedBucket.resetAt) buckets.delete(storedKey);
      }
      while (buckets.size > maxEntries) {
        const oldestKey = buckets.keys().next().value;
        if (oldestKey === undefined) break;
        buckets.delete(oldestKey);
      }
    }

    if (bucket.count > max) {
      throw Object.assign(new Error('Слишком много запросов. Попробуйте позже.'), {
        status: 429,
        retryAfterSeconds: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000))
      });
    }
    return { remaining: Math.max(0, max - bucket.count), resetAt: bucket.resetAt };
  }

  return Object.freeze({ consume, get size() { return buckets.size; } });
}

function normalizeSafeLink(input, maxLength = 500) {
  const value = typeof input === 'string' ? input.trim() : '';
  if (!value || value.length > maxLength || /[\u0000-\u001f\u007f]/.test(value)) {
    throw clientError('Недопустимый адрес ссылки');
  }

  let parsed;
  try { parsed = new URL(value); }
  catch { throw clientError('Некорректный адрес ссылки'); }

  if (!['https:', 'http:', 'mailto:', 'tel:'].includes(parsed.protocol)) {
    throw clientError('Недопустимый протокол ссылки');
  }
  if (['https:', 'http:'].includes(parsed.protocol)) {
    if (!parsed.hostname || parsed.username || parsed.password) {
      throw clientError('Недопустимый HTTP-адрес ссылки');
    }
  } else if (parsed.protocol === 'mailto:') {
    if (!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(parsed.pathname)) {
      throw clientError('Некорректный адрес электронной почты в ссылке');
    }
  } else {
    let phone;
    try { phone = decodeURIComponent(parsed.pathname); }
    catch { throw clientError('Некорректный телефон в ссылке'); }
    if (!/^\+?[0-9(). -]{3,30}$/.test(phone)) {
      throw clientError('Некорректный телефон в ссылке');
    }
  }
  return value;
}

function createBoundedConcurrencyLimiter({ maxTotal = 200, maxPerKey = 32 } = {}) {
  if (!Number.isSafeInteger(maxTotal) || maxTotal < 1 ||
      !Number.isSafeInteger(maxPerKey) || maxPerKey < 1 || maxPerKey > maxTotal) {
    throw new TypeError('Invalid concurrency limiter bounds');
  }
  const activeByKey = new Map();
  let activeTotal = 0;

  function acquire(key) {
    const normalizedKey = String(key == null || key === '' ? 'unknown' : key);
    const activeForKey = activeByKey.get(normalizedKey) || 0;
    if (activeTotal >= maxTotal || activeForKey >= maxPerKey) return null;

    activeByKey.set(normalizedKey, activeForKey + 1);
    activeTotal++;
    let released = false;
    return function release() {
      if (released) return;
      released = true;
      activeTotal = Math.max(0, activeTotal - 1);
      const current = activeByKey.get(normalizedKey) || 0;
      if (current <= 1) activeByKey.delete(normalizedKey);
      else activeByKey.set(normalizedKey, current - 1);
    };
  }

  return Object.freeze({
    acquire,
    get activeTotal() { return activeTotal; },
    get keyCount() { return activeByKey.size; }
  });
}

function normalizeImageSource(input, maxLength = 2_500_000) {
  const image = typeof input === 'string' ? input.trim() : '';
  if (!image) return '';
  if (image.length > maxLength) throw clientError('Ссылка или изображение слишком большого размера');

  if (/^data:image\/(?:png|jpeg|webp|gif);base64,[A-Za-z0-9+/]+={0,2}$/i.test(image)) return image;

  let parsed;
  try { parsed = new URL(image); } catch { throw clientError('Укажите HTTPS/HTTP-ссылку или растровое изображение'); }
  if (!['https:', 'http:'].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) {
    throw clientError('Недопустимый адрес изображения');
  }
  return image;
}

module.exports = { validateDeclaredContentLength, parseSafeJsonObject, parseSafeFormBody, createBoundedRateLimiter, createBoundedConcurrencyLimiter, normalizeSafeLink, normalizeImageSource };
