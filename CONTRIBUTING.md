# Contributing to APInex CLI

Thanks for helping improve APInex CLI. Keep changes focused, describe the behavior you are changing, and include regression coverage where practical.

## Local development

Requirements: Node.js 20+ and Git. The project uses native Node.js ESM and built-in modules; there are currently **no npm dependencies or devDependencies**. You do not need to install packages or generate a lock file to develop or test it.

```sh
git clone https://github.com/Apinex-AI/APInex-CLI.git
cd APInex-CLI
node bin/apinex.mjs --help
npm test
```

`npm test` runs syntax checks and the Node.js test runner. Tests are designed to run **offline, without login, an APInex account, API keys, or paid model calls**. Network behavior should be covered with mocks or an ephemeral literal `127.0.0.1` test server, not calls to production. Do not use `npm ci` while the project has no dependency lock file.

For a manual interactive check, run `node bin/apinex.mjs` from an interactive terminal. Login and model-driven actions require internet, an account, and any applicable billing/access. They are not part of the offline test workflow. Use a disposable workspace; the agent can edit files and run commands.

## Project layout

- `bin/apinex.mjs`: executable entry point.
- `src/index.mjs`: CLI commands, OAuth, account/billing, agent tools, and terminal UI.
- `src/security.mjs`: path, command, and terminal-output safety helpers.
- `src/policy.mjs`: service-origin validation, fixture isolation, and model-selection/pricing policy.
- `tests/`: tests using `node:test` and `node:assert/strict`.
- `assets/`: mascot and UI illustrations; do not present illustrations as recorded runs.
- `docs/DEMOS.md`: reproducible scenarios and instructions for capturing genuine demos.

## Making a change

1. Start with a minimal reproduction or a clear description of the desired behavior.
2. Follow the existing ESM style and prefer Node.js built-ins to new dependencies.
3. Keep unrelated formatting and refactors out of the patch.
4. Add or update tests for changed behavior, especially filesystem paths, permissions, endpoint validation, parsing, and platform-specific logic.
5. Update user-facing commands, documentation, and changelog entries when their behavior changes.
6. Run `npm test` and report the actual result in your pull request. If a platform-specific behavior was not checked, say so.

Tests must isolate local state in temporary directories, clean up created files, and restore environment variables or mocked globals. Do not read a contributor's real token files or use live credentials. Keep ordinary tests offline; describe any manual live check separately, including whether it can incur charges.

The v1.0.10 test-only endpoint exception requires `NODE_ENV=test`, literal `http://127.0.0.1:<port>` URLs, and an absolute `APINEX_TEST_CONFIG_DIR` pointing to disposable fixture storage (used directly, without an `apinex` subdirectory). It is not support for arbitrary providers or development origins. Production API/site origins remain fixed to APInex.

## Pull requests

Include:

- What changed and why, plus a linked non-sensitive issue if available.
- Reproduction steps and expected behavior for bug fixes.
- Tests run, their results, and any untested platforms or limitations.
- A screenshot or recording for UI changes when useful, labeled with the version and environment.

Do not commit OAuth tokens, account details, payment links, `.env` files, private code, or recordings containing them. Redact sensitive output from issues and pull requests. Keep any new asset self-contained and appropriately licensed.

## Reporting problems

For ordinary bugs, use [GitHub issues](https://github.com/Apinex-AI/APInex-CLI/issues). Include `apinex --version`, Node.js version, OS/shell/terminal, minimal reproduction steps, and sanitized errors. Never attach `auth.json` or an entire saved session without reviewing its contents.

**Security vulnerabilities must be reported privately** to `info@apinex.bond`; see [SECURITY.md](SECURITY.md). Do not open a public issue with exploit details or credentials.
