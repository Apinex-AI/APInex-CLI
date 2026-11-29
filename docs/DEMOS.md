# Reproducible demo scenarios

These are **scenarios to run**, not recorded results, benchmarks, or promises that a model will complete them correctly. No live model run or recording is supplied here. `assets/cli-demo.svg` and `assets/social-preview.svg` are UI illustrations.

## Before you start

- Install Node.js 20+ and APInex CLI, then run `apinex login`.
- Run `apinex models` and select an exact catalogue ID with `apinex use <model-id>` (replace the placeholder). Model availability, tool/image support, and charges depend on the live service and account.
- Use a new disposable folder with no credentials or private code. The interactive agent can edit files and run commands; its permission guard is not a sandbox.
- Record the installed CLI version, model ID, OS, terminal, and prompt alongside a real recording. Do not expose login callbacks, tokens, billing data, private file paths, or clipboard contents.

The setup below uses POSIX shell commands on macOS/Linux. On Windows, create the same files in an editor and use the same Node.js/Git commands and prompts. Each scenario uses a separate folder so you do not overwrite a previous run.

## Scenario 1: fix a buggy function and test it

**Purpose:** demonstrate a TUI task involving file inspection, a focused edit, and a test command. The one-shot prompt mode cannot perform these actions.

Create a fixture:

```sh
mkdir apinex-demo-bug
cd apinex-demo-bug
cat > average.mjs <<'EOF'
export function average(values) {
  return values.reduce((sum, value) => sum + value, 0) / (values.length - 1)
}
EOF
cat > average.test.mjs <<'EOF'
import test from 'node:test'
import assert from 'node:assert/strict'
import { average } from './average.mjs'

test('average of several values', () => {
  assert.equal(average([2, 4, 6]), 4)
})
test('average of one value', () => {
  assert.equal(average([7]), 7)
})
test('empty input has no average', () => {
  assert.equal(average([]), null)
})
EOF
node --test average.test.mjs
```

The fixture is intentionally inconsistent with its tests. Show the actual baseline output rather than substituting a success/failure graphic. Then launch `apinex` and enter:

> Read `average.mjs` and `average.test.mjs`. Fix `average` so it returns the arithmetic mean for non-empty numeric arrays and `null` for an empty array. Make a minimal change, do not weaken the tests, and run `node --test average.test.mjs`. Report the actual result. Do not commit or install anything.

Review any requested shell permission before approving it. After exiting, independently run `node --test average.test.mjs` and inspect the edited file. Publish the observed result, including errors or an incomplete run; do not assume success from the assistant's summary.

## Scenario 2: small refactor with a reviewable diff

**Purpose:** demonstrate a behavior-preserving edit and a diff, without claiming measured speed or productivity gains.

In a separate folder:

```sh
mkdir apinex-demo-refactor
cd apinex-demo-refactor
git init
cat > labels.mjs <<'EOF'
export function formatLabel(value) {
  if (typeof value !== 'string') return 'unknown'
  const trimmed = value.trim()
  if (!trimmed) return 'unknown'
  return trimmed.toLowerCase()
}

export function formatOwner(value) {
  if (typeof value !== 'string') return 'unknown'
  const trimmed = value.trim()
  if (!trimmed) return 'unknown'
  return trimmed.toLowerCase()
}
EOF
cat > labels.test.mjs <<'EOF'
import test from 'node:test'
import assert from 'node:assert/strict'
import { formatLabel, formatOwner } from './labels.mjs'

test('both formatters preserve normalization and fallback behavior', () => {
  for (const format of [formatLabel, formatOwner]) {
    assert.equal(format('  HELLO  '), 'hello')
    assert.equal(format('  '), 'unknown')
    assert.equal(format(null), 'unknown')
    assert.equal(format(42), 'unknown')
  }
})
EOF
node --test labels.test.mjs
git add labels.mjs labels.test.mjs
```

Staging the baseline makes `git diff` show subsequent agent edits **without requiring a commit or configured Git identity**. Launch `apinex` and enter:

> Read `labels.mjs` and its test. Extract the duplicated string normalization into a private helper while keeping both named exports and their existing behavior. Only edit `labels.mjs`. Run `node --test labels.test.mjs`, then show the focused diff. Do not stage, commit, or install anything.

In the TUI use `/diff` to inspect changes, then exit and independently run:

```sh
git diff -- labels.mjs
node --test labels.test.mjs
```

Check the diff for unrelated edits and verify the test output. If the model staged files despite the prompt, use `git diff --cached` as well and disclose that behavior. A small diff alone is not proof of correctness.

## Scenario 3: pipe a diff into a commit-message draft

**Purpose:** demonstrate Unix text-only mode. This command sends the diff to the model; it does **not** execute agent tools, stage files, or create a Git commit.

Use the refactor workspace above with an unstaged change. Inspect the diff before sending it:

```sh
git diff -- labels.mjs
git diff -- labels.mjs | apinex commit-msg
```

To add an instruction to the commit-message prompt:

```sh
git diff -- labels.mjs | apinex commit-msg "Use a refactor scope and keep the subject concise"
```

If there is no unstaged diff, use a non-empty staged diff with `git diff --staged | apinex commit-msg`. Review the generated text yourself; it may be inaccurate or fail to follow the requested format.

**Do not substitute `/commit` for this demonstration.** `/commit` stages all changes with `git add -A` and actually commits, including unrelated/untracked files.

## Capture a real recording

1. Prepare a clean fixture and log in **before** recording. Check that no secrets or account details will appear; the TUI header can show account information.
2. Note `apinex --version`, `node --version`, the exact model ID, OS, and terminal. Use a readable terminal size and font.
3. Use your OS screen recorder (for example, macOS Screenshot with Shift+Command+5) or a terminal recorder. A screen recorder usually captures the full-screen alternate-buffer TUI more faithfully than a transcript.
4. If using [asciinema](https://asciinema.org/) and it is already installed, start `asciinema rec apinex-demo.cast`, run the chosen scenario, then exit the recording shell. A local recording need not be uploaded; review it first. That optional recorder is not a CLI dependency.
5. Keep permission prompts, actual commands, relevant test output, and the final diff visible. Independently validate after the agent exits. Do not add fabricated test-success overlays or latency numbers.
6. Review every frame before publishing. Prefer re-recording a clean run over trying to redact a raw recording that still contains secrets. Remove private metadata as well as visible text.
7. Label the asset as a **recorded run**, include version/model/environment/date, and disclose edits, cuts, failures, and limitations. Claim timing or benchmark results only if you actually measured and documented a repeatable methodology.

Uploading to a recording host shares the recording with that service according to its policies; review privacy settings and content first. Until an actual reviewed recording is added, keep the README preview labeled **UI illustration**.
