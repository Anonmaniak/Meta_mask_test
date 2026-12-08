import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ethToWei, weiToEth, yearlyFromMonthlyEth } from '../src/services/ethAmount.ts';

test('yearly price is exactly 12 x the monthly ETH price (no floating point)', () => {
  assert.equal(yearlyFromMonthlyEth('0.1'), '1.2');
  assert.equal(yearlyFromMonthlyEth('0.05'), '0.6');
  assert.equal(yearlyFromMonthlyEth('1'), '12');
  assert.equal(yearlyFromMonthlyEth('0'), '0');
  assert.equal(yearlyFromMonthlyEth('0.000000000000000001'), '0.000000000000000012');
});

test('only plain ETH amounts with at most 18 decimals are accepted', () => {
  for (const bad of ['', '-1', 'abc', '1e3', '0.0000000000000000001', '1,5', ' . ']) {
    assert.equal(ethToWei(bad), null, bad);
    assert.equal(yearlyFromMonthlyEth(bad), null, bad);
  }
  assert.equal(ethToWei(' 0.25 '), 250000000000000000n);
});

test('wei and ETH convert both ways exactly', () => {
  assert.equal(weiToEth(1n), '0.000000000000000001');
  assert.equal(weiToEth(10n ** 18n), '1');
  assert.equal(weiToEth(ethToWei('123.456')!), '123.456');
});
