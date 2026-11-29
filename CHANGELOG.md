# Changelog

User-facing changes are listed below. GitHub releases and npm publication are separate: check the npm version badge for the current registry release. Older entries summarize versioned commits in this repository; dates are commit dates, not verified npm publication dates.

## 1.0.10 — 2026-11-29

### Safety and validation

- Never implicitly select a paid or unknown-price model on first run or when replacing an unavailable configured model; require an explicit choice when no verified zero-token-price fallback exists.
- Show zero-token pricing only when both input and output prices are zero, with an account-quota caveat.
- Use a text-only system prompt in one-shot mode instead of claiming agent tool access.

- Safer handling of sensitive paths in file read/search/write/edit tools, including environment and common credential/key files. This is not exhaustive secret detection or a sandbox.
- Validate API and site origins against the production APInex HTTPS endpoints. Reject other environment overrides except literal `http://127.0.0.1:<port>` endpoints in test mode with an explicit isolated fixture-config directory.
- Add `APINEX_NO_UPDATE_CHECK=1` to disable background network update checks.
- Add `APINEX_NO_SESSION_SAVE=1` to disable session saving and loading without deleting existing sessions.
- Keep automated tests and CI offline, without login, production API access, or paid model calls.

### Documentation

- Use-case-led quick start with OAuth login, catalogue-based model selection, and the correct `npx --package=apinex-cli apinex` invocation.
- Explain interactive agent versus text-only one-shot behavior and that `/commit` stages all changes and actually commits.
- Correct configuration paths and document unencrypted credentials, local sessions, data-sharing boundaries, and live billing authority.
- Add contributing guidance, private security-report instructions, reproducible demo scenarios, and a labeled social-preview illustration.

## 1.0.9 — 2026-11-17

- Add a public-DNS fallback when the API resolves to a private/sinkholed address, addressing affected login connections.

## 1.0.8 — 2026-11-13

- Follow live enabled subscription plans, including current plan metadata, rather than a fixed plan list.
- Use IPv4 for Windows API calls.

## 1.0.7 — 2026-11-13

- Preserve the full Windows browser OAuth URL so shell interpretation of `&` does not truncate sign-in parameters.

## 1.0.6 — 2026-10-31

- Harden path handling and terminal-output sanitization, and correct UI selection behavior.

For earlier changes and full commit details, see the [repository history](https://github.com/Apinex-AI/APInex-CLI/commits/main/).
