import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { projectRoot, temporaryDirectory, testEnvironment } from './helpers.mjs'

// npm.cmd requires a shell on Windows. Invoke npm's JS entrypoint with Node
// instead, so archive paths (including spaces) are always individual arguments.
function npmEntrypoint() {
  if (process.env.npm_execpath && existsSync(process.env.npm_execpath)) return process.env.npm_execpath
  const require = createRequire(import.meta.url)
  try {
    return require.resolve('npm/bin/npm-cli.js')
  } catch {
    const nodeDir = dirname(process.execPath)
    const candidates = [
      join(nodeDir, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
      resolve(nodeDir, '../lib/node_modules/npm/bin/npm-cli.js'),
    ]
    const entrypoint = candidates.find((candidate) => existsSync(candidate))
    assert.ok(entrypoint, 'Cannot locate npm-cli.js beside Node; run this smoke test via npm test')
    return entrypoint
  }
}

function runNode(args, options) {
  const result = spawnSync(process.execPath, args, {
    ...options,
    encoding: 'utf8',
    timeout: 60000,
    maxBuffer: 4 * 1024 * 1024,
    windowsHide: true,
  })
  assert.ifError(result.error)
  assert.equal(result.status, 0, `node ${args.join(' ')}\n${result.stdout}\n${result.stderr}`)
  return result.stdout
}

test('packed archive installs offline and its installed bin needs no login for version/help', { timeout: 150000 }, (t) => {
  const npm = npmEntrypoint()
  const root = temporaryDirectory(t, 'apinex pack smoke-')
  const packs = join(root, 'packs')
  const prefix = join(root, 'installed')
  const cwd = join(root, 'unrelated-workspace')
  for (const directory of [packs, prefix, cwd]) mkdirSync(directory)
  const env = testEnvironment(root)
  for (const key of ['HOME', 'USERPROFILE', 'XDG_CONFIG_HOME', 'APPDATA', 'LOCALAPPDATA']) {
    mkdirSync(env[key], { recursive: true })
  }
  writeFileSync(env.npm_config_userconfig, '')
  writeFileSync(env.npm_config_globalconfig, '')

  const metadata = JSON.parse(runNode([
    npm, 'pack', '--offline', '--ignore-scripts', '--json', '--pack-destination', packs,
  ], { cwd: projectRoot, env }))
  assert.equal(metadata.length, 1)
  const [packed] = metadata
  const manifest = JSON.parse(readFileSync(join(projectRoot, 'package.json'), 'utf8'))
  assert.equal(packed.name, manifest.name)
  assert.equal(packed.version, manifest.version)
  const files = new Set(packed.files.map((file) => file.path))
  for (const file of ['package.json', 'bin/apinex.mjs', 'src/index.mjs', 'src/security.mjs', 'src/policy.mjs', 'README.md', 'LICENSE']) {
    assert.ok(files.has(file), `Archive is missing ${file}`)
  }
  assert.ok([...files].every((file) => !file.startsWith('tests/') && !file.startsWith('.github/')))
  assert.deepEqual([...files].filter((file) => file.startsWith('assets/')).sort(), [
    'assets/apinex-mascot-animation.gif', 'assets/apinex-mascot.svg', 'assets/cli-demo.svg',
    'assets/social-preview.png', 'assets/social-preview.svg',
  ], 'Only approved production assets may enter the npm archive; local drafts and uploads stay private')
  const archive = join(packs, packed.filename)
  assert.ok(existsSync(archive))
  runNode([
    npm, 'install', archive, '--prefix', prefix, '--offline', '--ignore-scripts', '--no-audit', '--no-fund',
  ], { cwd, env })
  const installedRoot = join(prefix, 'node_modules', manifest.name)
  const installed = JSON.parse(readFileSync(join(installedRoot, 'package.json'), 'utf8'))
  assert.equal(installed.version, manifest.version)
  assert.deepEqual(installed.bin, manifest.bin)
  const bin = join(installedRoot, installed.bin.apinex)
  assert.ok(existsSync(bin))

  const preload = join(root, 'offline-preload.mjs')
  writeFileSync(preload, `
    import { offlineGuards } from ${JSON.stringify(new URL('./helpers.mjs', import.meta.url).href)};
    const guards = offlineGuards();
    process.on('exit', () => {
      if (guards.violations.length) {
        process.stderr.write(guards.violations.join('; ') + '\\n');
        process.exitCode = 1;
      }
    });
  `)
  const version = runNode(['--import', pathToFileURL(preload).href, bin, '--version'], { cwd, env })
  assert.equal(version.trim(), `apinex v${manifest.version}`)
  for (const args of [['--help'], []]) {
    const help = runNode(['--import', pathToFileURL(preload).href, bin, ...args], { cwd, env })
    assert.match(help, /apinex login/)
    assert.match(help, /apinex subscriptions/)
  }
  for (const key of ['XDG_CONFIG_HOME', 'APPDATA']) {
    assert.deepEqual(readdirSync(env[key]), [], `${key} should remain empty for version/help`)
  }
  assert.deepEqual(readdirSync(cwd), [], 'Smoke commands should not write into the working directory')
})
