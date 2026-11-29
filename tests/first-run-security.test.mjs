import assert from 'node:assert/strict'
import test, { after } from 'node:test'
import { existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { DEFAULT_MODEL, selectInitialModel, serviceOrigins } from '../src/policy.mjs'
import { isSecretFile } from '../src/security.mjs'
import { guardOfflineTest, isolateEnvironment, temporaryDirectory } from './helpers.mjs'

isolateEnvironment({ after })
guardOfflineTest({ after })
const cli = await import('../src/index.mjs')

const paid = { id: 'paid/model', dollarsPer1M: 1, outputDollarsPer1M: 2 }
const zero = { id: 'zero/model', dollarsPer1M: 0, outputDollarsPer1M: 0 }
const paidDefault = { ...paid, id: DEFAULT_MODEL }

function writeAuth(directory, token) {
  mkdirSync(directory, { recursive: true })
  writeFileSync(join(directory, 'auth.json'), JSON.stringify({ accessToken: token, expiresAt: Date.now() + 3600000 }))
}

function normalConfigDir(env) {
  return join(process.platform === 'win32' ? env.APPDATA : env.XDG_CONFIG_HOME, 'apinex')
}

function setTty(t, stream) {
  const descriptor = Object.getOwnPropertyDescriptor(stream, 'isTTY')
  Object.defineProperty(stream, 'isTTY', { configurable: true, value: true })
  t.after(() => {
    if (descriptor) Object.defineProperty(stream, 'isTTY', descriptor)
    else delete stream.isTTY
  })
}

function createLink(t, target, alias, directory = false) {
  try {
    symlinkSync(target, alias, directory ? (process.platform === 'win32' ? 'junction' : 'dir') : 'file')
    return true
  } catch (err) {
    if (process.platform !== 'win32' || !['EPERM', 'EACCES', 'ENOTSUP'].includes(err.code)) throw err
    t.skip(`Symlinks unavailable on this Windows runner: ${err.code}`)
    return false
  }
}

test('first run selects only a verified zero-price model and preserves explicit choices', () => {
  for (const models of [[], [paidDefault], [{ id: DEFAULT_MODEL }], [{ id: DEFAULT_MODEL, dollarsPer1M: 0, outputDollarsPer1M: 1 }]]) {
    assert.throws(() => selectInitialModel(models, null, null), /apinex models --refresh.*apinex use <model-id>/)
  }
  assert.equal(selectInitialModel([paidDefault, zero], null, null), zero.id)
  const zeroDefault = { ...zero, id: DEFAULT_MODEL }
  assert.equal(selectInitialModel([zero, zeroDefault], null, null), DEFAULT_MODEL)
  for (const models of [[], [paid, zero]]) {
    assert.equal(selectInitialModel(models, paid.id, null), paid.id)
    assert.equal(selectInitialModel(models, null, paid.id), paid.id)
  }
  assert.equal(selectInitialModel([], 'explicit/unknown', 'saved/model'), 'explicit/unknown')
  assert.equal(selectInitialModel([paid, zero], null, 'removed'), zero.id)
  assert.throws(() => selectInitialModel([paid], null, 'removed'), /No verified zero-price/)
  assert.throws(() => selectInitialModel([zero], 'typo', null), /Unknown APInex model/)
})

test('TUI with no saved configuration rejects a paid built-in default or empty catalogue', async (t) => {
  const { env } = isolateEnvironment(t)
  const directory = normalConfigDir(env)
  writeAuth(directory, 'DUMMY_NORMAL_TOKEN')
  setTty(t, process.stdin)
  setTty(t, process.stdout)
  const requests = []
  let models = [paidDefault]
  t.mock.method(globalThis, 'fetch', async (url) => {
    requests.push(String(url))
    if (url.endsWith('/api/cli/account')) return new Response('{}')
    if (url.endsWith('/api/public/models')) return new Response(JSON.stringify({ models }))
    throw new Error(`Unexpected mocked request: ${url}`)
  })
  await assert.rejects(cli.main([]), /No model has been explicitly selected.*No verified zero-price/)
  assert.equal(existsSync(join(directory, 'config.json')), false)
  // Remove the populated catalogue from consideration without touching user state.
  writeFileSync(join(directory, 'models.json'), JSON.stringify({ models: [], updatedAt: 0 }))
  models = []
  await assert.rejects(cli.main([]), /apinex models --refresh.*apinex use <model-id>/)
  assert.ok(requests.every((url) => url.endsWith('/api/cli/account') || url.endsWith('/api/public/models')))
})

test('credential directories take precedence over environment template exceptions', () => {
  for (const directory of ['.ssh', '.aws', '.azure', '.kube']) {
    for (const suffix of ['example', 'sample', 'template']) {
      assert.equal(isSecretFile(`${directory}/.env.${suffix}`), true)
      assert.equal(isSecretFile(`nested\\${directory.toUpperCase()}\\.env.${suffix}`), true)
      assert.equal(isSecretFile(`.env.${suffix}`), false)
    }
  }
})

test('all guarded file tools require the literal boolean true and preserve denied contents', async (t) => {
  const workspace = temporaryDirectory(t)
  const previousCwd = process.cwd()
  try {
    process.chdir(workspace)
    writeFileSync('credentials.json', 'DUMMY_ORIGINAL\n')
    const operations = [
      ['read_file', { path: 'credentials.json' }],
      ['grep_search', { path: 'credentials.json', query: 'DUMMY_ORIGINAL' }],
      ['write_file', { path: 'credentials.json', content: 'DUMMY_CHANGED\n' }],
      ['edit_file', { path: 'credentials.json', old_str: 'ORIGINAL', new_str: 'CHANGED' }],
    ]
    for (const [name, args] of operations) {
      await assert.rejects(cli.executeTool(name, args), /requires interactive approval/)
      for (const approval of [false, undefined, null, 0, 1, '', 'true', {}]) {
        await assert.rejects(cli.executeTool(name, args, { requestPermission: async () => approval }), /access denied/)
        assert.equal(readFileSync('credentials.json', 'utf8'), 'DUMMY_ORIGINAL\n')
      }
      await assert.rejects(cli.executeTool(name, args, { requestPermission: async () => { throw new Error('DUMMY_USER_DENIAL') } }), /DUMMY_USER_DENIAL/)
    }
    mkdirSync('.aws')
    writeFileSync('.aws/.env.example', 'DUMMY_TEMPLATE_SECRET\n')
    await assert.rejects(cli.executeTool('read_file', { path: '.aws/.env.example' }), /requires interactive approval/)
    await assert.rejects(cli.executeTool('grep_search', { path: '.aws/.env.example', query: 'DUMMY_TEMPLATE_SECRET' }), /requires interactive approval/)
  } finally {
    process.chdir(previousCwd)
  }
})

test('file aliases retain lexical and canonical secret or integrity classifications', async (t) => {
  const pairs = [
    ['ordinary.txt', '.env', true],
    ['credentials.json', 'ordinary.txt', true],
    ['ordinary.txt', 'package.json', false],
    ['package.json', 'ordinary.txt', false],
  ]
  for (const [targetName, aliasName, secret] of pairs) {
    await t.test(`${aliasName} -> ${targetName}`, async (t) => {
      const workspace = temporaryDirectory(t)
      const target = join(workspace, targetName)
      const alias = join(workspace, aliasName)
      writeFileSync(target, 'DUMMY_ORIGINAL\n')
      if (!createLink(t, target, alias)) return
      const previousCwd = process.cwd()
      try {
        process.chdir(workspace)
        const operations = [
          ...(secret ? [['read_file', { path: aliasName }], ['grep_search', { path: aliasName, query: 'DUMMY_ORIGINAL' }]] : []),
          ['write_file', { path: aliasName, content: 'DUMMY_WRITTEN\n' }],
          ['edit_file', { path: aliasName, old_str: 'DUMMY_', new_str: 'APPROVED_' }],
        ]
        for (const [name, args] of operations) {
          const before = readFileSync(target, 'utf8')
          await assert.rejects(cli.executeTool(name, args), /requires interactive approval/)
          await assert.rejects(cli.executeTool(name, args, { requestPermission: async () => false }), /access denied/)
          assert.equal(readFileSync(target, 'utf8'), before)
          const approvals = []
          const result = await cli.executeTool(name, args, { requestPermission: async (action) => { approvals.push(action); return true } })
          assert.equal(approvals.length, 1)
          assert.ok(approvals[0].endsWith(`: ${aliasName}`))
          if (name === 'read_file' || name === 'grep_search') assert.match(result.output, /DUMMY_ORIGINAL/)
        }
      } finally {
        process.chdir(previousCwd)
      }
    })
  }
})

test('directory aliases protect credential ancestors and new files in both directions', async (t) => {
  for (const [targetName, aliasName] of [['ordinary', '.aws'], ['.aws', 'ordinary']]) {
    await t.test(`${aliasName} -> ${targetName}`, async (t) => {
      const workspace = temporaryDirectory(t)
      const target = join(workspace, targetName)
      mkdirSync(target)
      writeFileSync(join(target, '.env.example'), 'DUMMY_DIRECTORY_SECRET\n')
      if (!createLink(t, target, join(workspace, aliasName), true)) return
      const previousCwd = process.cwd()
      try {
        process.chdir(workspace)
        const path = join(aliasName, '.env.example')
        for (const [name, args] of [['read_file', { path }], ['grep_search', { path, query: 'DUMMY_DIRECTORY_SECRET' }]]) {
          await assert.rejects(cli.executeTool(name, args), /requires interactive approval/)
          const result = await cli.executeTool(name, args, { requestPermission: async () => true })
          assert.match(result.output, /DUMMY_DIRECTORY_SECRET/)
        }
        const args = { path: join(aliasName, 'new.txt'), content: 'DUMMY_NEW_SECRET\n' }
        await assert.rejects(cli.executeTool('write_file', args), /requires interactive approval/)
        assert.equal(existsSync(join(target, 'new.txt')), false)
        await cli.executeTool('write_file', args, { requestPermission: async () => true })
        assert.equal(readFileSync(join(target, 'new.txt'), 'utf8'), args.content)
      } finally {
        process.chdir(previousCwd)
      }
    })
  }
})

test('recursive grep excludes ordinary aliases whose canonical targets are secret', async (t) => {
  const workspace = temporaryDirectory(t)
  writeFileSync(join(workspace, 'credentials.json'), 'DUMMY_RECURSIVE_SECRET\n')
  if (!createLink(t, join(workspace, 'credentials.json'), join(workspace, 'ordinary.txt'))) return
  const previousCwd = process.cwd()
  try {
    process.chdir(workspace)
    const result = await cli.executeTool('grep_search', { query: 'DUMMY_RECURSIVE_SECRET' })
    assert.equal(result.meta.matchCount, 0)
    assert.ok(!result.output.includes('DUMMY_RECURSIVE_SECRET\n'))
  } finally {
    process.chdir(previousCwd)
  }
})

test('only accepted loopback origins require and expose an absolute fixture config directory', (t) => {
  const root = temporaryDirectory(t)
  const official = { api: 'https://api.apinex.bond', site: 'https://apinex.bond' }
  for (const NODE_ENV of ['production', 'test']) {
    assert.deepEqual(serviceOrigins({ NODE_ENV, APINEX_TEST_CONFIG_DIR: 'ignored-relative-path' }), official)
  }
  for (const variable of ['APINEX_API_URL', 'APINEX_SITE_URL']) {
    const env = { NODE_ENV: 'test', [variable]: 'http://127.0.0.1:32123' }
    for (const directory of [undefined, '', 'relative-fixtures', 'C:relative', `${root}\0bad`]) {
      assert.throws(() => serviceOrigins({ ...env, APINEX_TEST_CONFIG_DIR: directory }), /absolute APINEX_TEST_CONFIG_DIR/)
    }
    assert.equal(serviceOrigins({ ...env, APINEX_TEST_CONFIG_DIR: join(root, 'fixture', '..', 'fixture') }).fixtureConfigDir, resolve(root, 'fixture'))
    assert.throws(() => serviceOrigins({ ...env, NODE_ENV: 'production', APINEX_TEST_CONFIG_DIR: root }), /disabled/)
  }
  assert.throws(() => serviceOrigins({ NODE_ENV: 'test', APINEX_API_URL: 'https://example.invalid' }), /disabled/)
})

test('loopback API or site fixtures ignore normal credentials and use the validated directory directly', async (t) => {
  for (const variable of ['APINEX_API_URL', 'APINEX_SITE_URL']) {
    await t.test(variable, async (t) => {
      const { root, env } = isolateEnvironment(t, { [variable]: 'http://127.0.0.1:32123', APINEX_NO_SESSION_SAVE: '0' })
      const fixture = join(root, 'fixture-config')
      process.env.APINEX_TEST_CONFIG_DIR = fixture
      const normal = normalConfigDir(env)
      writeAuth(normal, 'DUMMY_NORMAL_TOKEN_MUST_NOT_BE_USED')
      writeFileSync(join(normal, 'config.json'), JSON.stringify({ defaultModel: 'normal/model' }))
      const isolatedCli = await import(`../src/index.mjs?fixture=${variable}`)
      const requests = []
      t.mock.method(globalThis, 'fetch', async (url, options) => {
        requests.push({ url: String(url), authorization: options?.headers?.Authorization })
        return new Response('{}')
      })
      await assert.rejects(isolatedCli.createTopupInvoice(5), /Not signed in/)
      assert.deepEqual(requests, [])
      writeAuth(fixture, 'DUMMY_FIXTURE_TOKEN')
      // The validated import-time directory must not follow later environment changes.
      process.env.APINEX_TEST_CONFIG_DIR = normal
      await isolatedCli.createTopupInvoice(5)
      assert.deepEqual(requests, [{
        url: `${variable === 'APINEX_API_URL' ? 'http://127.0.0.1:32123' : 'https://api.apinex.bond'}/api/cli/billing/topup`,
        authorization: 'Bearer DUMMY_FIXTURE_TOKEN',
      }])
      const file = isolatedCli.saveSessionFile('fixture', { dummy: true })
      assert.equal(file, join(fixture, 'sessions', 'fixture.json'))
      assert.deepEqual(isolatedCli.loadSessionFile('fixture'), { dummy: true })
      assert.equal(existsSync(join(normal, 'sessions')), false)
      assert.equal(existsSync(join(fixture, 'apinex')), false)
      assert.match(readFileSync(join(normal, 'auth.json'), 'utf8'), /DUMMY_NORMAL_TOKEN_MUST_NOT_BE_USED/)
    })
  }
})
