import assert from 'node:assert/strict'
import test, { after } from 'node:test'
import { spawn } from 'node:child_process'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { guardOfflineTest, isolateEnvironment, projectRoot, temporaryDirectory, testEnvironment } from './helpers.mjs'

isolateEnvironment({ after })
guardOfflineTest({ after }, { allowSubprocesses: true })
const { availableSubscriptionPlans, findSubscriptionPlan, formatCompactCap, formatPlanQuota, formatSubscriptionPlanTag, main } = await import('../src/index.mjs')

const plans = [
  { key: 'day10', label: '10 days', listPriceCents: 500, finalPriceCents: 500 },
  { key: 'day20', label: '20 days', listPriceCents: 1000, finalPriceCents: 1000 },
  { key: 'day30_ultra', label: '30 days', listPriceCents: 3000, finalPriceCents: 2400, discountLabel: '20% off' },
  { key: 'day30_mega', label: '30 days', listPriceCents: 10000, finalPriceCents: 8000, discountLabel: '20% off', isFeatured: true, tokenLimit: 20_000_000_000, rpmIncluded: 200 },
]
const standard = { key: 'day30_standard', label: '30 days', listPriceCents: 2000, finalPriceCents: 2000 }
const disabled = { ...standard, enabled: false }

function writeTestAuth(env) {
  const base = process.platform === 'win32' ? env.APPDATA : env.XDG_CONFIG_HOME
  mkdirSync(join(base, 'apinex'), { recursive: true })
  writeFileSync(join(base, 'apinex', 'auth.json'), JSON.stringify({ accessToken: 'test-token', expiresAt: Date.now() + 3600000 }))
}

test('selection uses unique live list prices and exact keys, not partial labels or discounts', () => {
  const reversed = [...plans].reverse()
  assert.equal(findSubscriptionPlan(reversed, '5')?.key, 'day10')
  assert.equal(findSubscriptionPlan(reversed, '10')?.key, 'day20')
  assert.equal(findSubscriptionPlan(reversed, '$30')?.key, 'day30_ultra')
  assert.equal(findSubscriptionPlan(reversed, '$100.00')?.key, 'day30_mega')
  assert.equal(findSubscriptionPlan(reversed, 'DAY30_MEGA')?.key, 'day30_mega')
  assert.equal(findSubscriptionPlan(reversed, '10 days')?.key, 'day10')
  for (const value of ['20', '$24', '30 days', 'days', 'day30', '', '!!!']) {
    assert.equal(findSubscriptionPlan(reversed, value), null, value)
  }
  assert.equal(findSubscriptionPlan(null, '30'), null)
  assert.equal(findSubscriptionPlan([...plans, { ...plans[2], key: 'duplicate' }], '30'), null)
  assert.equal(findSubscriptionPlan([...plans, { ...plans[2] }], 'day30_ultra'), null)
  assert.equal(findSubscriptionPlan([...plans, { ...plans[2], listPriceCents: 2400, enabled: false }], '24'), null)
})

test('enabled server plans are offered and disabled plans stay hidden', () => {
  assert.deepEqual(availableSubscriptionPlans([...plans, standard, disabled]), [...plans, standard])
  assert.equal(findSubscriptionPlan([...plans, standard], 'day30_standard')?.key, 'day30_standard')
  assert.equal(findSubscriptionPlan([...plans, standard], '20')?.key, 'day30_standard')
  assert.equal(findSubscriptionPlan([...plans, disabled], 'day30_standard'), null)
  assert.equal(findSubscriptionPlan([...plans, disabled], '20'), null)
  assert.equal(findSubscriptionPlan([...plans, { key: '', listPriceCents: 100 }], '1'), null)
})

test('featured and discount tags coexist, and existing subscriptions keep their stored quota', () => {
  assert.equal(formatSubscriptionPlanTag(plans[3]), '[Best Value] [20% off]')
  assert.equal(formatSubscriptionPlanTag(plans[2]), '[20% off]')
  assert.equal(formatSubscriptionPlanTag(plans[0]), '')
  assert.equal(formatCompactCap(plans[3].tokenLimit), '20B')
  assert.equal(plans[3].rpmIncluded, 200)
  assert.equal(formatPlanQuota({ subscription: { label: 'Legacy $20', tokensUsed: 123456, tokenLimit: 2500000000 } }), 'Legacy $20 · 123 456/2.5B')
})

test('CLI resolves against billing options and never posts an ambiguous or missing choice', async (t) => {
  const { env } = isolateEnvironment(t)
  guardOfflineTest(t)
  writeTestAuth(env)
  const requests = []
  t.mock.method(globalThis, 'fetch', async (url, options = {}) => {
    requests.push({ url, options })
    if (url.endsWith('/api/cli/billing/options')) {
      return new Response(JSON.stringify({ subscriptions: { plans: [...plans, standard, disabled] } }))
    }
    if (url.endsWith('/api/cli/billing/subscription')) {
      return new Response(JSON.stringify({ error: 'mock invoice refusal' }), { status: 400 })
    }
    throw new Error(`Unexpected request: ${url}`)
  })
  await assert.rejects(main(['subscriptions']), /Specify a plan/)
  assert.equal(requests.length, 0)
  for (const choice of ['30 days', '24']) {
    await assert.rejects(main(['subscriptions', choice]), /not found or ambiguous/)
  }
  assert.equal(requests.filter((r) => r.url.endsWith('/subscription')).length, 0)
  for (const [choice, key] of [['30', 'day30_ultra'], ['DAY30_MEGA', 'day30_mega'], ['10', 'day20'], ['20', 'day30_standard'], ['day30_standard', 'day30_standard']]) {
    await assert.rejects(main(['subscriptions', choice]), /mock invoice refusal/)
    const request = requests.at(-1)
    assert.ok(request.url.endsWith('/api/cli/billing/subscription'))
    assert.equal(JSON.parse(request.options.body).planKey, key)
  }
  assert.ok(requests.every((r) => ['https://api.apinex.bond/api/cli/billing/options', 'https://api.apinex.bond/api/cli/billing/subscription'].includes(r.url)))
})

test('TUI shows the mega offer and does not pay for an invalid selection', { timeout: 15000 }, async (t) => {
  let child
  let closed
  let server
  t.after(async () => {
    if (child) {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
      await closed
    }
    if (server?.listening) {
      server.closeAllConnections()
      await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()))
    }
  })
  const tmp = temporaryDirectory(t, 'apinex-tui-test-')
  const seen = []
  const options = [...plans, standard, disabled].map((p) => ({
    ...p,
    kind: 'custom',
    tokenLimit: p.tokenLimit ?? 500000000,
    finalPriceUsd: p.finalPriceCents / 100,
    bonusTokens: 0,
  }))
  server = createServer((req, res) => {
    seen.push(req.url)
    res.setHeader('Content-Type', 'application/json')
    if (req.url === '/api/cli/account') {
      res.end(JSON.stringify({ account: { user: { email: 'test@example.com' }, balanceUsd: 0 } }))
    } else if (req.url === '/api/public/models') {
      res.end(JSON.stringify({ models: [] }))
    } else if (req.url === '/api/cli/billing/options') {
      res.end(JSON.stringify({ subscriptions: { plans: options, activeOffer: { label: '20% off' } } }))
    } else {
      res.statusCode = 400
      res.end(JSON.stringify({ error: 'Unexpected request' }))
    }
  })

  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${server.address().port}`
  const fixtureConfig = join(tmp, 'fixture-config')
  const env = testEnvironment(tmp, { APINEX_API_URL: origin, APINEX_TEST_CONFIG_DIR: fixtureConfig })
  mkdirSync(fixtureConfig, { recursive: true })
  writeFileSync(join(fixtureConfig, 'auth.json'), JSON.stringify({ accessToken: 'test-token', expiresAt: Date.now() + 3600000 }))
  writeFileSync(join(fixtureConfig, 'config.json'), JSON.stringify({ defaultModel: 'test/model' }))
  const code = `
    import { offlineGuards } from ${JSON.stringify(new URL('./helpers.mjs', import.meta.url).href)};
    const guards = offlineGuards({
      allowedOrigin: ${JSON.stringify(origin)},
      onViolation: (operation) => process.stderr.write('Offline test blocked: ' + operation + '\\n'),
    });
    setInterval(() => {
      if (guards.violations.length) throw new Error(guards.violations.join('; '));
    }, 20).unref();
    const { main } = await import('./src/index.mjs');
    Object.defineProperty(process.stdin, 'isTTY', { value: true });
    process.stdin.setRawMode = () => {};
    Object.defineProperty(process.stdout, 'isTTY', { value: true });
    process.stdout.columns = 100;
    process.stdout.rows = 24;
    await main([]);
  `
  child = spawn(process.execPath, ['--input-type=module', '-e', code], {
    cwd: projectRoot,
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  let spawnError
  child.on('error', (error) => { spawnError = error })
  closed = new Promise((resolve) => child.once('close', resolve))
  let output = ''
  let stderr = ''
  child.stdout.setEncoding('utf8')
  child.stderr.setEncoding('utf8')
  child.stdout.on('data', (data) => { output += data })
  child.stderr.on('data', (data) => { stderr += data })
  const wait = async (predicate) => {
    for (let i = 0; i < 400; i += 1) {
      if (spawnError) throw spawnError
      if (stderr.includes('Offline test blocked')) throw new Error(stderr)
      if (child.exitCode !== null || child.signalCode !== null) {
        throw new Error(`TUI exited early: ${child.exitCode ?? child.signalCode}\n${stderr}\n${output}`)
      }
      if (predicate()) return
      await new Promise((resolve) => setTimeout(resolve, 20))
    }
    throw new Error(`Timed out waiting for TUI output\n${stderr}\n${output}`)
  }
  await wait(() => output.includes('/help'))
  child.stdin.write('/subscriptions 30 days\r')
  await wait(() => output.includes('Plan not found or ambiguous'))
  assert.match(output.replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, ''), /20B tokens · 200 RPM/)
  assert.match(output, /key: day30_mega/)
  assert.match(output, /key: day30_standard/)
  assert.match(output, /\[Best Value\] \[20% off\]/)
  assert.equal(seen.filter((url) => url === '/api/cli/billing/subscription').length, 0)
  assert.ok(seen.every((url) => ['/api/cli/account', '/api/public/models', '/api/cli/billing/options'].includes(url)), JSON.stringify(seen))
  assert.doesNotMatch(stderr, /Offline test blocked/)
})
