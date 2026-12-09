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
