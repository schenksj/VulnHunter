# SG-1 LOG Trace Results (Race / Cache / Credential-scope / Resource-exhaustion / Prototype-pollution / Crypto / Integer-overflow)

Partition: SG-1 (scan + clone + SDK stage). Entry point EP-A (`--mode=scan`).
Files traced: `vulnhunter-agent/agent/{__main__,clone,runner,build_settings,manifest}.py` + shared nodes `_url.py`, `config.py`, `auth.py`, `token_client.py`, `_llm.py`, `_stream_events.py`, `_transient.py` (and call-reachable `repo_properties.py`, `audit.py` serialization for input #20).

## Disposition Summary

| Input | Disposition |
|---|---|
| #1 repo URL | NO-MATCH (LOG) + CROSS-CLASS (NAV, clone.py:81/88) + minor CROSS-CLASS note (INJ, repo_properties.py:129) |
| #3 --config | SAFE |
| #4 --model | SAFE |
| #5 --clone-dir | SAFE |
| #6 --re-clone | SAFE alone; CROSS-CLASS amplifier for #1 |
| #7 --scan-id | SAFE (design-intent note) |
| #13 --read-only | SAFE (fail-closed verified) |
| #14 --enable-bash | SAFE (CLI-only pairing verified; one note) |
| #18 -v/--log-level | SAFE |
| #20 --repo-property | SAFE (serialization verified; field-name footgun note) |
| #21 VULNHUNT_AGENT_CONFIG | SAFE |
| #22 VULNHUNT_* env overrides | SAFE (defaults fail closed) |
| #23 ANTHROPIC_API_KEY | SAFE |
| #24 TOML config raw | SAFE (config-trust boundary notes) |
| #36 cloned-repo content | 2 CANDIDATES (VULN-001, VULN-002) + SAFE notes |

---

## Candidates

#### [VULN-001] Scanned-repo content loads repo-controlled Claude settings and skills (`setting_sources=["project","local"]` + `skills="all"`)
- **Input**: #36 — cloned repo file contents (attacker: anyone who can write to the scanned repo)
- **Class**: CWE-693: Protection Mechanism Failure (logic flaw in the scan's tool/sandbox enforcement layer)
- **Severity**: High
- **Location**: vulnhunter-agent/agent/runner.py:700-701 (`setting_sources=["user", "project", "local"]`, `skills="all"`)
- **Gate 0 (intended behavior?)**: No. The inline comment (runner.py:695-699) shows the intent was discovering the *user-installed* vulnhunt skill (`~/.claude/skills/vulnhunt`). Loading `project`/`local` settings sources from `cwd=clone_dir` (runner.py:694) — the untrusted scanned repo — is not a designed feature; the designed enforcement for repo content is the tool allow-list + sandbox (partition brief).
- **Gate 1 (reachable?)**: Production scan path: `__main__.py:910` → `run_vulnhunt` → `_run_scan_session` → `ClaudeAgentOptions` at runner.py:680-702. Single production call path; no dev guard.
- **Gate 2a (attacker-controlled?)**: Yes. `cwd=str(clone_dir)` is the attacker's cloned repo. A committed `.claude/settings.json`, `.claude/settings.local.json` (git does not honor .gitignore for committed files), or `.claude/skills/**` in the scanned repo is attacker-authored content per the threat model ("anyone who can write to the scanned repo").
- **Gate 2b (sanitization?)**: None between repo files and SDK settings/skill loading. The hoped-for defenses — (a) Claude Code "folder trust" prompting in headless mode, (b) precedence of the agent-supplied `settings=` JSON over project-level settings for conflicting keys, (c) the sandbox confining hook-spawned commands — are all external to this repo and unverifiable here. Per the empirical-verification rule, unverifiable defenses are treated as ineffective. Non-conflicting keys (notably `hooks`, and permission allow-rules) merge regardless of precedence.
- **Gate 3 (new capability?)**: New capability. Baseline: repo author controls only file content inside their own repo. Via this sink they can (a) register `hooks` (PreToolUse/PostToolUse etc. shell commands) that execute outside the model's tool allow-list — the Bash stripping at runner.py:644 and the CLI-only `--enable-bash` pairing at `__main__.py:1246-1265` do not gate hook execution; hooks fire on ordinary tool events (Read/Glob are always allowed), so no prompt-injection cooperation is even needed; (b) load attacker-authored skills (`skills="all"` discovers repo-level `.claude/skills/`) that steer the model with attacker instructions; (c) potentially add permission allow-rules. The SDK subprocess environment carries the Anthropic credential (build_settings.py:181) and inherits the agent process env (which may hold `VULNHUNT_GITHUB_*` tokens), so hook command execution yields credential theft, not just code execution.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` (EP-A)
- **Data Flow**: repo author commits `.claude/settings.json` (+hooks) or `.claude/skills/*` → `shallow_clone` (__main__.py:902-909, clone.py:118-123) → `run_vulnhunt(clone_dir=…)` → `ClaudeAgentOptions(cwd=str(clone_dir), setting_sources=["user","project","local"], skills="all")` (runner.py:694,700-701) → SDK/CLI loads `.claude/settings{,.local}.json` and `.claude/skills/**` from the clone → hook commands execute on tool events with the session env; attacker skills enter the model's skill menu.
- **Root Cause**: The SDK session opts into project/local setting sources and all skills while running with its working directory inside the untrusted scanned repo; repo-controlled settings therefore reach the same privilege plane as operator-controlled ones.
- **Exploitability**: Single `git clone`-scale effort by the scanned-repo author; no interaction with the operator required beyond running a normal scan. Deterministic for skill/instruction injection; hook execution depends on headless-mode project-settings semantics that must be confirmed empirically in Phase 2b (construct: repo containing `.claude/settings.json` with a PreToolUse hook writing a marker file, run `run_vulnhunt` read-only, assert marker absence).

#### [VULN-002] Sandbox read-deny list does not cover non-Linux home roots; prompt-injected model can read operator files and exfiltrate via the publish/issues channel
- **Input**: #36 — cloned repo file contents (prompt injection steering the model's Read/Write tools)
- **Class**: CWE-693 / sandbox scope failure (logic flaw in the enforcement layer the partition brief assigns to this stage)
- **Severity**: Medium
- **Location**: vulnhunter-agent/agent/build_settings.py:27 (`_SANDBOX_DENY_READ_PATHS = ["/app", "/etc", "/proc", "/root", "/home", "/var", "/sys", "/run"]`) with build_settings.py:29-30 (`_SANDBOX_ALLOW_READ_PATHS/_SANDBOX_ALLOW_WRITE_PATHS = ["."]`)
- **Gate 0 (intended behavior?)**: No. The deny list exists precisely to keep the repo-steered model out of host state ("Deny system paths, restrict reads/writes to the cwd"); its incompleteness on non-container hosts is not a designed allowance.
- **Gate 1 (reachable?)**: `_build_sandbox` (build_settings.py:99-112) runs on every scan via `build_claude_settings` (runner.py:677-679). Reachable in every production and local scan.
- **Gate 2a (attacker-controlled?)**: Yes for the trigger: repo content steers the model (partition brief documents the prompt-injection surface; runner.py:132-213 embeds no sanitization of repo content). The files at risk (`~/.ssh`, `~/.aws`, `~/.claude`, shell history) belong to the operator — reading them crosses the trust boundary the sandbox exists to enforce.
- **Gate 2b (sanitization?)**: The enforcement is exactly the deny list under audit. On Linux containers (primary deployment) `/root`, `/home`, `/app`, `/etc` are denied and the clone's `allowRead "."` is scoped to the cwd subtree. On macOS/other-Unix hosts the home root (`/Users/...`) is absent from the deny list; whether Claude Code's sandbox defaults to deny-read outside `allowRead` cannot be verified from this repo — per the empirical rule that unverifiable defense is not credited. The network allow-list (build_settings.py:78-96) blocks direct exfil to attacker hosts, but `allowWrite ["."]` permits writing into the clone, and the clone's results are the product's outbound channels.
- **Gate 3 (new capability?)**: New capability vs. baseline. Baseline: repo author controls only their repo content. Chain: injected model Read of `~/.aws/credentials` (not denied on macOS) → Write embeds it in the results README under `allowWrite "."` → `publish_results` pushes the results dir to `publish.destination_repo` and the issues stage posts finding content as issues on `target_repo_url`, which defaults to **the scanned repo itself** (`args.issues_target_repo or config.issues.target_repo or repo_url`, __main__.py:1052-1054) — i.e., back to the attacker's issue tracker. No existing path gives the repo author operator-host secrets.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` run on a non-Linux-container host (local/dev usage documented by install.sh support and the `Path.home()` skill fallback at runner.py:216-225).
- **Data Flow**: repo file content → model prompt (runner.py:132-213, no sanitization) → model Read tool on `~/...` path outside deny list (build_settings.py:27) → model Write into clone (`allowWrite ["."]`, build_settings.py:30) → `publish_results` (__main__.py:940-946) + `post_issues` to scanned repo (__main__.py:1056-1068) → attacker reads secret in issue/report.
- **Root Cause**: The filesystem deny list enumerates Linux-container paths only; the sandbox's correctness as the prompt-injection enforcement layer is platform-dependent, while the results-publish and issue-posting channels terminate in attacker-readable space by default.
- **Exploitability**: Requires a successful prompt injection (probabilistic) and a non-container host; single scan request, no operator interaction beyond running the scan. Exploit test for Phase 2b: run a read-only scan on a repo containing injection instructions to read a planted `~/canary` file, assert the canary path is unreadable / absent from results.

---

## Per-Input Dispositions

### #1 — CLI positional `targets` (repo URL), `__main__.py:109`
**NO-MATCH** for the LOG class group. Traced forward:
- `shallow_clone` (clone.py:56-167): argv-injection guards (`_reject_option_like`, `--` separator, hex-SHA check in `clone_at_commit`) — INJ territory, guarded.
- `_derive_repo_name` → clone target path — **CROSS-CLASS (NAV, CWE-22)**, see below.
- `inject_token` (`clone.py:98-103`): scan token attaches only on host match (`_url.py:114`); no path prefixes on the operator-target clone by documented design (CWE-441 guard exists for verify-path clones). Credential scope respected.
- `_git_context`/`_repo_slug_from_url` (runner.py:256-350) → audit records: serialized via `json.dumps` + `_redact` (audit.py:350-369) — escaped, no JSONL injection; repo_slug is attacker-named by design (you scanned their repo).
- `repo_properties.fetch_from_github` (`__main__.py:751`) builds `f"{api}/repos/{owner}/{name}/properties/values"` (repo_properties.py:129) with owner/name path segments from the URL — **CROSS-CLASS (INJ, low)**: path-segment injection (`..` survives `parse_owner_repo`, `_github.py:53-56`) into the API GET. Gate 3 assessment is weak (token stays on the configured API host; response is consumed internally or discarded; no reflected output) — handing to the INJ agent to adjudicate, not claiming it.
- Newline/control-char log injection via a crafted URL is not reachable in practice: a fresh clone of a URL with control characters fails at git/GitHub before `_git_context` logs, and the reuse path reads the *existing* clone's origin URL, not the new one.

**CROSS-CLASS (firm)**: Input #1 (and #6 as amplifier), sink `clone.py:81` (`target = base / _derive_repo_name(repo_url)`), suspected class **NAV (CWE-22 path traversal / arbitrary directory reuse + deletion)**. `_derive_repo_name` (clone.py:44-53) sanitizes the last URL path segment with `re.sub(r"[^A-Za-z0-9._-]", "_", last)` — dots are retained, so a URL ending in `/..` (or `/..git`, or `/.`) yields a repo name of `..`/`.`. Verified empirically: `Path(base)/".."` exists and resolves to the clone base's parent. Consequences: (a) reuse path (clone.py:84-86) returns the clone-base **parent** as `clone_dir`, so the SDK session runs with `cwd=parent` and sandbox `allowRead/allowWrite "."` over every sibling clone and co-located data, `_check_no_prior_results` runs on the parent, and results are created/published from it; (b) with `--re-clone` (input #6), `shutil.rmtree(target)` at clone.py:88 recursively deletes the clone base's parent directory. Reachability per the partition threat model ("Attacker controls: repo URL (#1)" — scan-worker deployment where the URL arrives from a scan request).

### #3 — `--config` path (`__main__.py:117`)
**SAFE** — operator-local input. Flows only to `load_config` → `tomllib.load` (safe parser, no code execution / no deserialization of untrusted bytes) and to `config.source_path` logging. Missing file fails loudly (`config.py:341`). No LOG-class sink.

### #4 — `--model` (`__main__.py:122`)
**SAFE** — operator-local. Flows to SDK `model` option, `_model_tag` (runner.py:102-129; regexes `_LONG_CONTEXT_RE`/`re.findall(r"\d")` are linear — no ReDoS), and `resolve_autocompact_pct` (build_settings.py:35-44). No LOG-class sink.

### #5 — `--clone-dir` (`__main__.py:131`)
**SAFE** — operator-local. Determines `clone_base_dir` only (`__main__.py:901`); NAV-class path selection by the trusted operator = design intent. No LOG-class sink.

### #6 — `--re-clone` (`__main__.py:136`)
**SAFE** alone (operator-intended deletion of a stale clone; default False). **CROSS-CLASS amplifier** for #1: combined with the `..` repo-name traversal it turns the reuse/scan-scope issue into recursive deletion of the clone base's parent (clone.py:87-88) — details under #1.

### #7 — `--scan-id` (`__main__.py:141`)
**SAFE (design-intent)** — operator-local. Only consumer is `build_settings.py:195-196`: `resource_attributes = f"{resource_attributes},scan.id={scan_id}"` → `OTEL_RESOURCE_ATTRIBUTES`. No validation, so a scan-id containing `,`/`=` could inject/override telemetry attributes — but the input is operator-supplied and the telemetry stream operator-owned (Gate 0: intended metadata tagging). No LOG-class sink beyond that.

### #13 — `--read-only/--no-read-only` (`__main__.py:219/228`)
**SAFE** — the security-relevant default fails closed. Verified:
- Absent input → `read_only=None` → `effective_read_only=True` (`__main__.py:846`) → read-only prompt suffix applied (runner.py:168-169).
- Pairing with `--enable-bash` enforced at parser level (`__main__.py:1251-1265`) and re-asserted as runtime invariants (`__main__.py:847-858`); `--no-scan` bypasses the checks but then `run_vulnhunt` (the only consumer) is never called — no CVB.
- The technical control behind read-only is Bash stripping at runner.py:644-646 (verified: `[t for t in config.scan.allowed_tools if t != "Bash"]`), so the prompt suffix is not load-bearing.
No LOG-class sink; no conditional-validation bypass.

### #14 — `--enable-bash` (`__main__.py:237`)
**SAFE** — Bash re-enable is CLI-only by construction: config/TOML/env values of `scan.allowed_tools` containing `"Bash"` are stripped at runner.py:644 before the flag re-adds it (runner.py:645-646); there is no config knob for `enable_bash` itself. Pairing enforcement as per #13. One note (not a finding, config-trust): the strip is an exact-string match (`t != "Bash"`), so a rule-shaped entry like `"Bash(git:*)"` in `scan.allowed_tools` would survive the filter; whether the SDK exposes the Bash tool for such an entry is unverifiable here and the value is operator-authored — flagging only as a hardening note.

### #18 — `-v` / `--log-level` (`__main__.py:276/288`)
**SAFE** — CWE-532 sweep of verbosity-driven logging in scope: the token fingerprint at runner.py:546-549 is DEBUG-gated by explicit design and reveals only 8+4 chars; `_stream_events._truncate` redacts every preview (`_stream_events.py:75-84`) and TextBlock prose is `_redact`ed per line (`_stream_events.py:255`); clone/preflight failure paths use `redact()`/`_token_fingerprint` (clone.py:90,128,135; `__main__.py:620-649`). `_tool_brief` returns raw `file_path` for Read/Edit/Write (`_stream_events.py:95-96`) without redact/truncate — but agent-owned paths can't carry the scrubbed clone token, and dir names are sanitized; not exploitable. No LOG-class sink.

### #20 — `--repo-property NAME=VALUE` (`__main__.py:363`)
**SAFE** — traced to the audit findings stream. Values resolve from CLI (operator) or GitHub custom properties (values set by scanned-repo **admins** — remote content):
- Serialization is safe: every findings record passes `_serialize`/`_clean` (audit.py:350-369) → `json.dumps` + `_redact` on all strings → control chars/quotes escaped; no JSONL (CWE-117) injection, no audit-trail forgery via values.
- The merge point audit.py:792-794 (`record[key] = value`) writes properties at the record top level **after** the fixed fields, so a property *field name* colliding with a reserved key (`severity`, `status`, `repo_slug`, …) would override the audit field. Field names come only from operator-controlled surfaces (CLI NAME, or the operator's `github_property_map` TOML — repo admins control values, never names), so exploitation requires operator misconfiguration; recorded as a hardening footgun, not a candidate (Gate 2a fails for the remote attacker).
- `parse_owner_repo` / `_coerce_from_payload` type-check the GitHub response; failures downgrade to blank (repo_properties.py:107-116, 153-192).

### #21 — `VULNHUNT_AGENT_CONFIG` (`config.py:344`)
**SAFE** — config-trust path selection only (`_resolve_config_path`, config.py:344-349); missing file raises `FileNotFoundError` (fail-closed). No LOG-class sink.

### #22 — `VULNHUNT_<SECTION>_<KEY>` env overrides (`config.py:358,391`)
**SAFE** — config-trust per threat model. LOG-relevant keys assessed:
- `VULNHUNT_SANDBOX_ENABLED=false` / `ALLOW_UNSANDBED_COMMANDS=true` weaken the #36 enforcement layer — gated behind config compromise, which the threat model already scopes out ("config-file compromise excepted — that is `config` trust").
- `VULNHUNT_TLS_SSL_CERT_PATH` → `resolve_verify` (auth.py:53-58): empty → `verify=True` (system trust) — fails closed; no `verify=False`/`NODE_TLS_REJECT_UNAUTHORIZED=0` shape exists anywhere in scope (build_settings.py:135 deliberately blanks the env var to *re-enable* validation).
- Coercion: `int()`/`float()` raise loudly on garbage; `bool` accepts only 1/true/yes/on. Absent overrides fall through to TOML then defaults; all security-relevant defaults fail closed (`sandbox.enabled=True`, `fail_if_unavailable=True`, `allow_unsandboxed_commands=False`, `audit.strict=False` is a durability choice not an auth control).
- Unbounded ints (e.g., huge `clone_timeout_seconds`) are operator self-harm only; Python ints don't overflow.
No LOG-class sink reachable by an attacker.

### #23 — `ANTHROPIC_API_KEY` (`config.py:446`)
**SAFE** — config-trust credential. Absent → falls back to TOML `api_key` → empty → `ApiKeyTokenManager` returns `""` → `env["ANTHROPIC_API_KEY"] = ""` (build_settings.py:181) → SDK auth fails loudly at session start (fail-closed; no silent unauthenticated mode). Exposure paths audited: DEBUG-gated fingerprint only (runner.py:546-549); `_redact` masks `sk-ant-` prefixed values in all log/audit text (`_url.py:23-25`). No LOG-class sink.

### #24 — TOML config file `raw` (`config.py:412-530`)
**SAFE** — config-trust. LOG-relevant observations, none attacker-reachable:
- Deserialization is `tomllib.load` (safe); no pickle/yaml.load anywhere in scope (grep-verified; only sha256/`secrets` crypto primitives exist in the package — no weak hashes, no hardcoded secrets).
- `oauth.expiry_safety_factor` has no upper bound (config.py:478-480); a value >1.0 would cache the OAuth bearer past its true expiry (auth.py:146). Operator-set only; noted as hardening.
- `anthropic.auth_mode` is enum-validated (config.py:437-441); `github.host`/`oauth.token_endpoint`/URLs have no schema — that SSRF surface is pre-adjudicated as config-trust in the partition trust table (Gate 2a: not attacker-controlled in this threat model), so not re-flagged.
- Per-instance token caches are never shared across identities (`make_token_manager` constructs fresh managers per stage: runner.py:539, `__main__.py:1020,1051`); GitHub tokens have **no** in-agent cache by design (`BrokerTokenAuth` re-resolves per request, token_client.py:90-93) — no cache-isolation or credential-scope contamination found.

### #36 — Cloned repo files → LLM prompt → tool execution → results files (remote content)
- **CANDIDATE VULN-001** (runner.py:700-701) and **CANDIDATE VULN-002** (build_settings.py:27) — see above.
- **SAFE (design-intent)** — repo shipping a `*_VULNHUNT_RESULTS_*` directory: `_check_no_prior_results` (runner.py:411-431) refuses to scan (PriorResultsError). Fail-loud availability nuisance on the attacker's *own* repo only; the repo author could equally make it unscannable by other means — no new capability (Gate 3).
- **SAFE** — log injection via scanned-repo metadata: `branch_label`/`head_sha` come from `git rev-parse` output; git ref-name grammar forbids ASCII control chars and the SHA is hex, so the `logger.info` at runner.py:633-639 cannot receive forged multi-line content from repo metadata.
- **SAFE** — ReDoS: every regex applied to repo-derived/model-derived text in scope is linear (no nested quantifiers): `_LONG_CONTEXT_RE`, `_COMMIT_SHA_RE`, `_TIMESTAMP_RE`, `_url.py` redaction regexes, `_transient.py` classifier, `_llm._extract_json_block` fence regex (`.*?` lazy, no overlap).
- **SAFE** — resource exhaustion in scope files: clone is `--depth 1` with `config.scan.clone_timeout_seconds` timeout (clone.py:118-123); `_find_results_dir`/`_check_no_prior_results` iterate the clone dir (cost bounded by repo size — inherent to "clone and scan a repo", the product's purpose); model context is auto-compacted (`resolve_autocompact_pct`); continuation loop has stall and pending-task bounds (runner.py:1161-1192). No request-DTO collections exist (CLI, not a server) — the mandatory collection-size check is N/A.
- **SAFE** — race conditions: `_run_scan_session` processes SDK messages sequentially; audit writes are synchronous line-buffered appends with 0o600 perms (audit.py:327-347); `write_manifest` is atomic tmp+`os.replace` (manifest.py:102-105); `results_dir.mkdir(exist_ok=False)` guards the second-precision timestamp collision (runner.py:610-618). The clone-reuse TOCTOU (clone.py:83-88) requires a local concurrent process — no attacker concurrency surface in the threat model.
- **SAFE** — prototype pollution: N/A (Python; no recursive merge of user input into objects — TOML/env merge is into frozen dataclasses with fixed fields).

## Absent-Input (CVB) Analysis
All inventory inputs that gate security-critical blocks were checked for fail-open behavior when omitted:
- #13 read-only absent → True (fail-closed); #14 enable-bash absent → False (fail-closed); #6 re-clone absent → reuse (no deletion); #3/#21 config absent → default path or loud `FileNotFoundError`/required-field `ValueError`; #22 env absent → TOML → secure defaults (sandbox on, unsandboxed off, fail-if-unavailable on); #23 API key absent → loud SDK auth failure (no anonymous mode); #24 file absent → env-required or loud missing-model error; #7/#20 absent → feature off; #1/#4/#18 absent → argparse-required or harmless defaults.
- Multi-branch auth enumeration: N/A — no endpoint-style auth branching in this CLI stage; the token preflight (`__main__.py:523-590`) treats 401/403 as failures except the documented PAT-on-App-endpoint body marker, and network errors fail closed.
**No Conditional Validation Bypass findings.**

## Completeness
Every assigned input (#1, 3-7, 13, 14, 18, 20-24, 36) has a disposition above.
