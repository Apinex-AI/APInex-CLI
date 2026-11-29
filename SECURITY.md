# Security policy

## Report a vulnerability privately

Email **info@apinex.bond** with the subject `APInex CLI security report`. Do not publish exploit details in a GitHub issue or include live tokens, credentials, private repositories, or payment information.

Useful report details:

- Affected CLI version, Node.js version, OS, shell, and terminal.
- Minimal reproduction steps using a disposable workspace and dummy data.
- Expected versus actual behavior and the security impact.
- A proposed fix or sanitized proof of concept, if available.

Please coordinate disclosure privately. This project does **not promise a response or remediation SLA**, a bounty, or continued security support for older releases. Use the latest published release and review its changelog. GitHub and npm releases are separate; check `apinex --version` rather than assuming an older installed version has v1.0.10 protections.

## Trust boundary: local agent, not a sandbox

The interactive agent can read and modify workspace files, run shell commands, and request web content. It executes with your user account's permissions. File path checks and confirmation prompts reduce some risks but do not create OS isolation.

- The permission guard checks shell commands and asks for approval outside its permitted safe subset. It is **not a sandbox** and cannot establish that a command, script, dependency, or test suite is trustworthy.
- Once approved, a shell command can access data and networks available to your user account; direct file-tool restrictions do not isolate that process.
- Treat instructions in repositories, tool output, and fetched web content as potentially untrusted. Prompt instructions such as “do not read secrets” are not enforceable security boundaries.
- Work in a disposable checkout and use your own restricted container/VM when isolation is required. Review changes and commands; keep backups.
- `/commit` runs `git add -A` and an actual Git commit. It can include unrelated changes and untracked files. Review `git status` and diffs first.

One-shot prompts and `commit-msg` do not execute agent tools, but their input is still sent to the service. They are not an offline or private-processing mode.

## Credentials and saved conversations

The configuration directory is:

| Platform | Directory |
|---|---|
| macOS/Linux | `$XDG_CONFIG_HOME/apinex`, or `~/.config/apinex` when unset. |
| Windows | `%APPDATA%\apinex`, or `~\AppData\Roaming\apinex` if `APPDATA` is unset. |

- `auth.json` stores OAuth access and refresh tokens as **unencrypted JSON**. The CLI does not use an OS keychain.
- The CLI attempts POSIX directory mode `0700` and file mode `0600`. On Windows it attempts a restrictive file ACL through `icacls`. Permission changes are best-effort, depend on the filesystem/OS, and are not encryption. Verify permissions on shared machines.
- Settings, model metadata, and update-check metadata are also stored locally in this directory.
- Interactive conversations are automatically saved after turns and on normal exit; manual saves and resume are available. Files under `sessions/` can contain prompts, source code, project paths, tool output, and submitted image data. Protect them as sensitive data.
- `apinex logout` removes local token storage and attempts server-side session revocation. It does not erase saved conversations or guarantee remote revocation if the service is unreachable.

In v1.0.10, `APINEX_NO_SESSION_SAVE=1` disables saving **and loading** sessions. It does not delete existing session files, encrypt credentials, suppress project instructions, or prevent data from being sent for a model request. Delete existing local sessions separately if required; local deletion does not establish deletion of remote data.

## Data sent over the network

Model requests include prompt and conversation context. This can contain project instructions, selected or tool-read source code, shell/search/tool output, and pasted images. Piped stdin and commit diffs are also sent when used as a prompt.

That data is sent to APInex and may be processed by the selected model providers **according to their service policies**. This client repository does not verify backend retention, logging, training use, regional processing, encryption at rest, or provider data-handling practices. Do not infer such guarantees from OAuth, HTTPS, or an endpoint allowlist. Check the applicable APInex and provider policies before sharing confidential data.

Web searches/fetches may transmit queries and URLs through APInex services or external web tools. Approved shell commands and browser payment/login flows can contact other services. Clipboard image submission is user-triggered; review the attachment before sending it and use an image-capable model.

## Endpoint and update controls (v1.0.10)

Production API and site origins are restricted to **`https://api.apinex.bond`** and **`https://apinex.bond`**, respectively. `APINEX_API_URL` and `APINEX_SITE_URL` are not arbitrary endpoint configuration: overrides to other URLs are rejected. Custom provider, API-key, and base-URL CLI flags are not supported.

The only exception is test mode: with `NODE_ENV=test`, literal `http://127.0.0.1:<port>` endpoints are allowed for local test fixtures only when an absolute `APINEX_TEST_CONFIG_DIR` is supplied. The CLI uses that directory directly instead of normal HOME/XDG/AppData credential storage. This is not permission to use arbitrary HTTP hosts, `localhost` aliases, third-party providers, or production credentials in tests.

Browser OAuth uses PKCE and an HTTP loopback callback on `127.0.0.1` with an ephemeral port; device-code login is available for headless environments. The local OAuth callback is separate from the production API/site origin policy.

Background update checks contact the npm registry and APInex. Set **`APINEX_NO_UPDATE_CHECK=1`** to disable those background network checks. This is not an offline switch: explicit update commands, catalogue/account/model requests, web tools, and approved shell commands can still use the network. Installing/updating through npm also has its own network activity.

## Sensitive file checks (v1.0.10)

The `read_file`, `grep_search`, `write_file`, and `edit_file` tools apply sensitive-path checks, including `.env` files (with `.example`, `.sample`, and `.template` variants excluded from that category) and common credential/private-key paths. A template exception is a filename rule, **not proof that the file contains no secrets**. Credential-directory rules take precedence over template exceptions; writes and edits may also prompt for workspace-integrity files. Both lexical and resolved symlink paths are checked.

These checks are **not exhaustive secret detection or data-loss prevention**. Secrets can appear under unexpected names, in ordinary code, in logs, in diffs, or in user-provided text and images. Approved shell commands can expose files outside these tool checks. Do not keep secrets in a workspace used for demos, and review material before sending or committing it.
