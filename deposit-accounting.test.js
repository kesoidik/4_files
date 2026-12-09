'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { canonicalBalanceAtomic, randomIncrementAtomic, formatCanonicalBalance, normalizeDecimalInput } = require('./deposit-accounting');

test('canonical balances normalize chain-specific decimals to 18 places', () => {
  assert.equal(canonicalBalanceAtomic(1_250_000n, 6), 1_250_000_000_000_000_000n);
  assert.equal(canonicalBalanceAtomic(1_000_000_000n, 9), 1_000_000_000_000_000_000n);
  assert.equal(canonicalBalanceAtomic(1n, 18), 1n);
});
test('canonical balance formatter displays exact decimal values', () => {
  assert.equal(formatCanonicalBalance('1250000000000000000'), '1.25');
  assert.equal(formatCanonicalBalance('1'), '0.000000000000000001');
  assert.equal(formatCanonicalBalance('0'), '0');
});
test('random no-memo increments stay strictly below 0.001 at every supported precision', () => {
  for (let decimals = 4; decimals <= 18; decimals++) {
    const limit = 10n ** BigInt(decimals - 3);
    for (let i = 0; i < 20; i++) { const increment = randomIncrementAtomic(decimals); assert.ok(increment > 0n && increment < limit); }
  }
});
test('random increments reject unsupported precisions', () => {
  for (const decimals of [-1, 0, 1, 2, 3, 19, 6.5]) assert.throws(() => randomIncrementAtomic(decimals), RangeError);
});

test('decimal input normalizer expands exponent notation without floating-point rounding', () => {
  assert.equal(normalizeDecimalInput(1e-8), '0.00000001');
  assert.equal(normalizeDecimalInput('1e-6'), '0.000001');
  assert.equal(normalizeDecimalInput('.5'), '0.5');
  assert.equal(normalizeDecimalInput('001.2300'), '1.2300');
  assert.equal(normalizeDecimalInput('1.'), '1');
  assert.equal(normalizeDecimalInput('1e-19'), '0.0000000000000000001');
});
