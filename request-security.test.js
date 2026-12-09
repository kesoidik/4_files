'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { validateDeclaredContentLength, parseSafeJsonObject, parseSafeFormBody, createBoundedRateLimiter, normalizeImageSource } = require('./request-security');

test('Content-Length parser accepts bounded decimal lengths and rejects malformed or oversized values', () => {
  assert.equal(validateDeclaredContentLength(undefined, 100), null);
  assert.equal(validateDeclaredContentLength('42', 100), 42);
  for (const raw of ['-1', '1.5', '1e2', 'abc', '']) assert.throws(() => validateDeclaredContentLength(raw, 100), { status: 400 });
  assert.throws(() => validateDeclaredContentLength('101', 100), { status: 413 });
});

test('safe JSON parser accepts plain object payloads', () => {
  assert.deepEqual(parseSafeJsonObject(Buffer.from('{"account":{"enabled":true},"items":[1,2]}')), { account: { enabled: true }, items: [1, 2] });
});
test('safe JSON parser rejects malformed, primitive, null and array payloads', () => {
  for (const raw of ['{', 'null', 'true', '123', '"text"', '[]']) assert.throws(() => parseSafeJsonObject(raw), { status: 400 });
});
test('safe JSON parser rejects prototype-pollution property names at every depth', () => {
  for (const raw of ['{"__proto__":{"polluted":true}}', '{"nested":{"constructor":{"prototype":{"polluted":true}}}}', '{"prototype":{}}']) {
    assert.throws(() => parseSafeJsonObject(raw), { status: 400 });
  }
  assert.equal({}.polluted, undefined);
});
test('safe JSON parser bounds nesting and node counts', () => {
  const deep = '{"a":'.repeat(34) + '0' + '}'.repeat(34);
  assert.throws(() => parseSafeJsonObject(deep), /вложенность/);
  const many = '{' + Array.from({ length: 20_010 }, (_, i) => `"k${i}":0`).join(',') + '}';
  assert.throws(() => parseSafeJsonObject(many), /сложная структура/);
});
test('safe form parser keeps unique form fields', () => {
  const parsed = parseSafeFormBody('token=abc&password=123456789012');
  assert.equal(parsed.token, 'abc');
  assert.equal(parsed.password, '123456789012');
});
test('safe form parser rejects duplicate and dangerous field names', () => {
  assert.throws(() => parseSafeFormBody('token=one&token=two'), { status: 400 });
  assert.throws(() => parseSafeFormBody('constructor=x'), { status: 400 });
});
test('rate limiter rejects requests beyond a window and resets after expiry', () => {
  const limiter = createBoundedRateLimiter({ maxEntries: 10, cleanupEvery: 2 });
  limiter.consume('ip:a', 2, 1_000, 100);
  limiter.consume('ip:a', 2, 1_000, 200);
  assert.throws(() => limiter.consume('ip:a', 2, 1_000, 300), { status: 429 });
  limiter.consume('ip:a', 2, 1_000, 1_100);
});
test('rate limiter bounds stored keys', () => {
  const limiter = createBoundedRateLimiter({ maxEntries: 2, cleanupEvery: 1 });
  limiter.consume('a', 10, 10_000, 0);
  limiter.consume('b', 10, 10_000, 0);
  limiter.consume('c', 10, 10_000, 0);
  assert.equal(limiter.size, 2);
});
test('image source allows HTTPS, HTTP and raster data URLs only', () => {
  assert.equal(normalizeImageSource('https://cdn.example/image.webp'), 'https://cdn.example/image.webp');
  assert.equal(normalizeImageSource('http://localhost/image.png'), 'http://localhost/image.png');
  assert.equal(normalizeImageSource('data:image/jpeg;base64,SGVsbG8='), 'data:image/jpeg;base64,SGVsbG8=');
  for (const value of ['javascript:alert(1)', 'data:image/svg+xml;base64,PHN2Zz4=', '//cdn.example/image.png', 'https://user:pass@example.com/a.png']) {
    assert.throws(() => normalizeImageSource(value), { status: 400 });
  }
});
test('image source rejects oversized values and accepts empty input', () => {
  assert.equal(normalizeImageSource(''), '');
  assert.throws(() => normalizeImageSource('https://e.test/' + 'a'.repeat(20), 10), { status: 400 });
});

test('safe link validator allows supported schemes and rejects script or ambiguous URLs', () => {
  const { normalizeSafeLink } = require('./request-security');
  assert.equal(normalizeSafeLink('https://support.example/help'), 'https://support.example/help');
  assert.equal(normalizeSafeLink('http://support.example/help'), 'http://support.example/help');
  assert.equal(normalizeSafeLink('mailto:support@example.com?subject=Help'), 'mailto:support@example.com?subject=Help');
  assert.equal(normalizeSafeLink('tel:+1 (555) 123-4567'), 'tel:+1 (555) 123-4567');
  const controlCharacterUrl = 'https://example.com/' + String.fromCharCode(10) + 'header';
  for (const value of [
    'javascript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    '//evil.example/path',
    'https://trusted.example@evil.example/',
    'https://user:pass@example.com/',
    'mailto:not-an-email',
    'tel:javascript:alert(1)',
    controlCharacterUrl
  ]) {
    assert.throws(() => normalizeSafeLink(value), { status: 400 });
  }
  assert.throws(() => normalizeSafeLink('https://example.com/' + 'a'.repeat(600)), { status: 400 });
});

test('per-client concurrency limiter enforces per-key and global bounds and releases once', () => {
  const { createBoundedConcurrencyLimiter } = require('./request-security');
  const limiter = createBoundedConcurrencyLimiter({ maxTotal: 3, maxPerKey: 2 });
  const a1 = limiter.acquire('ip-a');
  const a2 = limiter.acquire('ip-a');
  assert.equal(typeof a1, 'function');
  assert.equal(typeof a2, 'function');
  assert.equal(limiter.acquire('ip-a'), null, 'one IP cannot exceed its limit');
  const b1 = limiter.acquire('ip-b');
  assert.equal(typeof b1, 'function');
  assert.equal(limiter.activeTotal, 3);
  assert.equal(limiter.keyCount, 2);
  assert.equal(limiter.acquire('ip-c'), null, 'global concurrency is bounded');
  a1();
  a1();
  assert.equal(limiter.activeTotal, 2, 'release is idempotent');
  const a3 = limiter.acquire('ip-a');
  assert.equal(typeof a3, 'function');
  a2();
  b1();
  a3();
  assert.equal(limiter.activeTotal, 0);
  assert.equal(limiter.keyCount, 0);
});
