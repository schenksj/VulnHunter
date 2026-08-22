# VULN-083 — Anthropic auth token and GitHub tokens placed on the subprocess command line

- **Severity:** Medium
- **CWE:** CWE-214 (Invocation of Process Using Visible Sensitive Information) / CWE-522
- **Phase 2b origin:** SD-07 (phase2b_output.md:407) — CONFIRMED

## Static Data Flow Trace

### Step 1 — ENTRY (concrete secret VALUES)
Operator-supplied credentials loaded into config:

- Anthropic/Bedrock bearer: `auth_token = "eyJhbGciOiJIUzI1NiJ9.OPERATOR-BEDROCK-BEARER.sig"`
- GitHub reports token: `ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`

(The "attacker" here is any unprivileged local process/user on the operator host —
process listings are world-readable on stock Linux and macOS.)

### Step 2 — PROPAGATION: token embedded in a settings JSON string
`vulnhunter-agent/agent/build_settings.py:115-153` — `build_claude_settings()` places
the raw bearer into the settings env map at `:145`:

```python
"ANTHROPIC_AUTH_TOKEN": auth_token,
```

and returns the whole thing as a JSON **string** (not a file path).

### Step 3 — PROPAGATION: settings string handed to the SDK options
Three consumers, all passing `settings=settings_json`:
- `vulnhunter-agent/agent/runner.py:677-693` (scan sessions)
- `vulnhunter-agent/agent/verify_runner.py:264-273` (verify sessions)
- `vulnhunter-agent/agent/_llm.py:268-275` (helper LLM calls)

### Step 4 — PROPAGATION: SDK passes the JSON straight through
`claude_agent_sdk/_internal/transport/subprocess_cli.py:367-383` —
`_build_settings_value()` returns `self._options.settings` verbatim when no sandbox
is set (`:382-383`).

### SINK A
`claude_agent_sdk/_internal/transport/subprocess_cli.py:545-547`

```python
settings_value = self._build_settings_value()
if settings_value:
    cmd.extend(["--settings", settings_value])
```

The literal reaching the sink is an argv element containing
`{"env":{...,"ANTHROPIC_AUTH_TOKEN":"eyJhbGciOiJIUzI1NiJ9.OPERATOR-BEDROCK-BEARER.sig",...}}`,
visible for the whole multi-hour scan in `ps auxww` and `/proc/<pid>/cmdline`.

### SINK B — tokenized git URLs in argv
- `vulnhunter-agent/agent/clone.py:118-122` —
  `[git, "clone", "--progress", "--depth", "1", "--", effective_url, str(target)]`
  where `effective_url` is `https://ghp_AAAA...@github.com/acme/target.git`
- `vulnhunter-agent/agent/issues_remote_report.py:112-124` and `:212-231` — the
  `authed_url` produced by `inject_token(...)` is element 7 of the `git clone` argv.

### Step 5 — the existing redaction does NOT cover this
`vulnhunter-agent/agent/_url.py:16-48` — `redact()` runs four passes
(`_BASIC_AUTH_RE`, `_BEARER_RE`, `_QUERY_TOKEN_RE`, `_RAW_TOKEN_RE`) over *log and
audit strings only*. It is never applied to argv, and cannot be: `ps` reads the
kernel's copy. Moreover `_BEARER_RE` requires a literal `authorization:` header
prefix and `_RAW_TOKEN_RE` only matches `ghp_`/`sk-ant-`-style prefixes — a bare
Bedrock/JWT bearer inside a JSON blob matches none of the four passes.

### IMPACT
Any local account (or any process able to read `/proc`, a compromised dependency in a
build step, a shared CI runner, a `ps`-scraping monitoring agent) can lift the
operator's Anthropic/Bedrock bearer token and GitHub push token in cleartext for the
entire duration of a scan. The GitHub token carries write access to the publish
destination repo and issue-write on the scanned repo; the Anthropic token is billable
API access.

## Expected verdict
**PASS** — the test reimplements `_build_settings_value` + the `cmd.extend(["--settings", ...])`
construction and asserts the literal secret appears in argv, and that `redact()`'s four
passes leave a bare bearer inside a JSON blob untouched.

## Fix strategy
**Strategy:** Never put secrets on a command line. Write the settings JSON to a
`0600` temp file for the session's lifetime and pass its *path* as `settings=` (the SDK
already supports the path form at `subprocess_cli.py:381-383`), or pass the bearer via
the child's environment instead of the settings blob; for git, replace token-in-URL with
a credential helper / `-c http.extraHeader=...` sourced from a file or stdin.

**Files to change:**
- `vulnhunter-agent/agent/build_settings.py:115-145` — return a path to a
  `tempfile.NamedTemporaryFile(mode="w", ...)` written with `os.chmod(..., 0o600)`,
  instead of the JSON string; keep the token out of the returned value.
- `vulnhunter-agent/agent/runner.py:677`, `vulnhunter-agent/agent/verify_runner.py:264`,
  `vulnhunter-agent/agent/_llm.py:268` — consume the path form and clean it up.
- `vulnhunter-agent/agent/clone.py:118-122` and
  `vulnhunter-agent/agent/issues_remote_report.py:112-124`, `:212-231` — drop
  `inject_token` from the argv URL; supply credentials via `GIT_ASKPASS`/credential
  helper env instead.

**Why this works:** It fixes the root cause — the secret is placed in a
kernel-readable, unredactable channel — at the single choke point every consumer goes
through (`build_claude_settings` / `inject_token`), so no per-call-site audit is needed
and future consumers inherit the safe behaviour. `redact()` stays as defence-in-depth
for logs, where it actually applies.

---

**Exploit test:** [../exploit_tests/test_vuln_083_credentials_in_argv.py](../exploit_tests/test_vuln_083_credentials_in_argv.py)
**Report:** [../README.md](../README.md) — see the [VULN-083 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
