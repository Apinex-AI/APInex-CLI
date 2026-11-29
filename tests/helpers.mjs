import assert from 'node:assert/strict'
import childProcess from 'node:child_process'
import dns from 'node:dns'
import http from 'node:http'
import https from 'node:https'
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const projectRoot = fileURLToPath(new URL('../', import.meta.url))

export function temporaryDirectory(t, prefix = 'apinex-test-') {
  const root = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }))
  return root
}

export function testEnvironment(root, overrides = {}) {
  const env = { ...process.env }
  // Do not inherit endpoint overrides, preload scripts, or real npm credentials/config.
  for (const key of Object.keys(env)) {
    if (/^(?:APINEX_|npm_config_|NODE_OPTIONS$|NODE_ENV$|DEBUG$|HOME$|USERPROFILE$|XDG_CONFIG_HOME$|APPDATA$|LOCALAPPDATA$)/i.test(key)) delete env[key]
  }
  return {
    ...env,
    HOME: join(root, 'home'),
    USERPROFILE: join(root, 'home'),
    XDG_CONFIG_HOME: join(root, 'xdg'),
    APPDATA: join(root, 'appdata'),
    LOCALAPPDATA: join(root, 'localappdata'),
    NODE_ENV: 'test',
    APINEX_NO_UPDATE_CHECK: '1',
    APINEX_NO_SESSION_SAVE: '1',
    npm_config_cache: join(root, 'npm-cache'),
    npm_config_userconfig: join(root, 'npmrc'),
    npm_config_globalconfig: join(root, 'global-npmrc'),
    npm_config_offline: 'true',
    npm_config_audit: 'false',
    npm_config_fund: 'false',
    npm_config_update_notifier: 'false',
    ...overrides,
  }
}

export function isolateEnvironment(t, overrides = {}) {
  const root = temporaryDirectory(t)
  const previous = { ...process.env }
  const env = testEnvironment(root, overrides)
  for (const key of ['HOME', 'USERPROFILE', 'XDG_CONFIG_HOME', 'APPDATA', 'LOCALAPPDATA']) {
    mkdirSync(env[key], { recursive: true })
  }
  for (const key of Object.keys(process.env)) {
    if (!(key in env)) delete process.env[key]
  }
  Object.assign(process.env, env)
  t.after(() => {
    for (const key of Object.keys(process.env)) {
      if (!(key in previous)) delete process.env[key]
    }
    Object.assign(process.env, previous)
  })
  return { root, env }
}

// Install before importing the CLI, including in child processes. Mocked fetch
// alone is insufficient: the CLI also performs DNS lookups and DNS-over-HTTPS.
export function offlineGuards({ allowedOrigin = null, allowSubprocesses = false, onViolation } = {}) {
  if (allowedOrigin) {
    const url = new URL(allowedOrigin)
    assert.equal(url.hostname, '127.0.0.1')
    assert.equal(url.protocol, 'http:')
    assert.ok(url.port)
    assert.equal(url.origin, allowedOrigin)
  }
  const restore = []
  const violations = []
  const replace = (object, key, value) => {
    const original = object[key]
    restore.push(() => { object[key] = original })
    object[key] = value
    return original
  }
  const forbidden = (operation) => {
    violations.push(operation)
    onViolation?.(operation)
    throw new Error(`Offline test blocked: ${operation}`)
  }
  const originalFetch = globalThis.fetch
  replace(globalThis, 'fetch', async (input, options) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url)
    if (allowedOrigin && url.origin === allowedOrigin) return originalFetch(input, options)
    return forbidden(`fetch ${url}`)
  })
  // A deterministic, synthetic public answer prevents the DNS-over-HTTPS path
  // during mocked API tests. No resolver is contacted.
  replace(dns.promises, 'lookup', async (_hostname, options) => {
    const row = { address: '104.21.49.53', family: 4 }
    return options?.all ? [row] : row
  })
  replace(dns, 'lookup', (hostname, options, callback) => {
    if (typeof options === 'function') {
      callback = options
      options = {}
    }
    // net.Server.listen calls lookup even for a literal IP. Answer directly;
    // never delegate to the system resolver, including for this local fixture.
    if (hostname === '127.0.0.1') {
      queueMicrotask(() => options?.all
        ? callback(null, [{ address: hostname, family: 4 }])
        : callback(null, hostname, 4))
      return
    }
    return forbidden(`DNS lookup ${hostname}`)
  })
  replace(http, 'request', () => forbidden('http.request'))
  replace(http, 'get', () => forbidden('http.get'))
  replace(https, 'request', () => forbidden('https.request'))
  replace(https, 'get', () => forbidden('https.get'))
  if (!allowSubprocesses) {
    for (const method of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) {
      replace(childProcess, method, (command) => {
        // Windows secret-file writes call icacls; don't execute it in tests.
        if (method === 'execFileSync' && command === 'icacls') return Buffer.alloc(0)
        return forbidden(`subprocess ${method}: ${command}`)
      })
    }
  }
  syncBuiltinESMExports()
  return {
    violations,
    restore() {
      for (const undo of restore.reverse()) undo()
      syncBuiltinESMExports()
    },
  }
}

export function guardOfflineTest(t, options) {
  const guards = offlineGuards(options)
  t.after(() => {
    guards.restore()
    assert.deepEqual(guards.violations, [], 'Unexpected external I/O attempted')
  })
  return guards
}
