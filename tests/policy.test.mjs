import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import test from 'node:test'
import { DEFAULT_MODEL, isZeroPriceModel, modelPriceLabel, selectInitialModel, serviceOrigins } from '../src/policy.mjs'

const paid = { id: 'paid/model', dollarsPer1M: 1, outputDollarsPer1M: 2 }
const zero = { id: 'free/current', dollarsPer1M: 0, outputDollarsPer1M: 0 }

test('missing defaults never silently fall back to a paid or unknown-price model', () => {
  assert.throws(() => selectInitialModel([paid], null, 'removed'), /explicitly choose/)
  assert.throws(() => selectInitialModel([{ id: 'unknown' }], null, 'removed'), /No verified zero-price/)
  assert.equal(selectInitialModel([paid, zero], null, 'removed'), zero.id)
  assert.equal(selectInitialModel([paid], paid.id, null), paid.id)
  assert.equal(selectInitialModel([paid], null, paid.id), paid.id)
  assert.throws(() => selectInitialModel([zero], 'typo', null), /Unknown APInex model/)
  assert.throws(() => selectInitialModel([], null, null), /explicitly choose/)
})

test('zero-price labels require both input and output prices and mention account quotas', () => {
  assert.equal(isZeroPriceModel(zero), true)
  assert.equal(isZeroPriceModel({ dollarsPer1M: '0', outputDollarsPer1M: '0' }), true)
  for (const value of [null, undefined, '', ' ', false, 'unknown']) {
    assert.equal(isZeroPriceModel({ dollarsPer1M: 0, outputDollarsPer1M: value }), false)
  }
  assert.equal(isZeroPriceModel({ dollarsPer1M: 0, outputDollarsPer1M: 1 }), false)
  assert.match(modelPriceLabel(zero), /account quotas apply/)
  assert.match(modelPriceLabel(paid), /\$1\/1M in · \$2\/1M out/)
  assert.match(modelPriceLabel({}), /unknown/)
})

test('service origins allow official HTTPS only outside isolated test fixtures', () => {
  assert.deepEqual(serviceOrigins({}), { api: 'https://api.apinex.bond', site: 'https://apinex.bond' })
  assert.throws(() => serviceOrigins({ APINEX_API_URL: 'https://example.com' }), /disabled/)
  assert.throws(() => serviceOrigins({ APINEX_API_URL: 'http://127.0.0.1:12345' }), /disabled/)
  assert.equal(serviceOrigins({ NODE_ENV: 'test', APINEX_API_URL: 'http://127.0.0.1:12345', APINEX_TEST_CONFIG_DIR: tmpdir() }).api, 'http://127.0.0.1:12345')
})
