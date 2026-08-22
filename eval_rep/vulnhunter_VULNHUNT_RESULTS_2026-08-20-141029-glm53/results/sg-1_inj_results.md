# SG-1 INJ Trace Results (scan + clone + SDK stage)

Class group: INJ (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
Inputs: #1, 3-7, 13, 14, 18, 20-24 (+ second-order #36)
File scope: `vulnhunter-agent/agent/{__main__,clone,runner,build_settings,manifest}.py` + shared nodes (`_url.py`, `config.py`, `auth.py`, `token_client.py`, `_github.py`, `repo_properties.py`)

## Disposition Summary

| Input | Disposition | Detail |
|---|---|---|
| #1 repo URL (CLI positional) | CANDIDATE (VULN-001) | `..`-segment survives `_derive_repo_name` sanitization → clone target = parent of clone base → destructive `rmtree` (with `--re-clone`) / misdirected privileged scan. Trust caveat below. |
| #3 `--config` path | SAFE | Local-trust operator path; read via `tomllib` for its own sake — design intent (config.py:332-355, 418-422). No INJ sink reached. |
| #4 `--model` | SAFE | `_model_tag()` (runner.py:102-129) reduces to `[family][digits][_1m]` charset — cannot carry `/`, `..`, or metacharacters into the results-dir path (runner.py:398-408) or settings. |
| #5 `--clone-dir` | SAFE | Operator chooses clone location — design intent (clone.py:79-81). Local trust; interacts with VULN-001 only via #1's `..` payload. |
| #6 `--re-clone` | SAFE | Boolean (`store_true`); only gates `shutil.rmtree` of the #1-derived target (clone.py:83-88). Destruction requires VULN-001's traversal. |
| #7 `--scan-id` | SAFE | Only sink is interpolation into `OTEL_RESOURCE_ATTRIBUTES` (build_settings.py:196). Local-trust operator tagging own telemetry; comma-injection yields extra OTEL attributes on own telemetry only. No INJ sink of consequence. |
| #13 `--read-only/--no-read-only` | SAFE | Boolean; fails closed (absent → read-only default). Pairing with `--enable-bash` enforced both at parse time (__main__.py:1246-1265) and defensively (__main__.py:846-858). No INJ sink. |
| #14 `--enable-bash` | SAFE | Boolean; fails closed (absent → `Bash` stripped from tool list unconditionally at runner.py:644-646; config file cannot re-add it — CLI-flag-only by design). |
| #18 `-v` / `--log-level` | SAFE | `--log-level` argparse `choices`-constrained (DEBUG/INFO/WARNING/ERROR); `-v` is a count. No INJ sink. |
| #20 `--repo-property NAME=VALUE` | NO-MATCH (INJ) | Values land in audit findings records via `json.dumps` + `_url.redact` (audit.py:351-368) and `%`-style logging — no SQL/command/URL/HTML sink in scope. **CROSS-CLASS (LOG)**: see below. |
| #21 `VULNHUNT_AGENT_CONFIG` | SAFE | Config-trust path; same flow as #3 (config.py:344-349). Design intent. |
| #22 `VULNHUNT_<SECTION>_<KEY>` env overrides | SAFE | Config-trust per threat model ("config-file compromise excepted — that is config trust"). SSRF via `github.host`/`oauth.token_endpoint` explicitly pre-classified config-trust in the partition trust-boundary table. `sandbox.*` weakening knobs and `scan.allowed_tools` are likewise operator-config; `Bash` is stripped regardless (runner.py:644). |
| #23 `ANTHROPIC_API_KEY` | SAFE | Credential → `env["ANTHROPIC_API_KEY"]` (build_settings.py:181). Not an INJ sink; config-trust. |
| #24 TOML config file | SAFE | Config-trust (same basis as #22). All URL/host/token values flow only to operator-designated endpoints. |
| #36 scanned-repo content → LLM prompt → tools | CANDIDATE (VULN-002) | No sanitization of scanned-repo content before it enters the SDK session; attacker-steerable output propagates to destination repo (reports token) and target-repo issues (scan token). |

Trust note applying to all local-trust inputs: the partition threat model lists both "local CLI user (full trust)" as attacker profile (a) *and* `repo URL (#1)` under "Attacker controls" (remote-influence framing for wrapper/harness deployments where the URL arrives from a queue). VULN-001 is written up under that second framing; under a pure local-CLI deployment it is eliminated at Gate 2a.

## Candidates

### [VULN-001] Path traversal in clone-target derivation (`..` segment survives repo-name sanitization)
- **Input**: #1 — CLI positional `targets` (repo URL), `--mode=scan`
- **Class**: CWE-22 (Path Traversal) / CWE-409-adjacent (destructive delete)
- **Severity**: High (see Gate 2a caveat)
- **Location**: `vulnhunter-agent/agent/clone.py:81` (`target = base / _derive_repo_name(repo_url)`), destructive branch at `clone.py:83-88`
- **Gate 0 (intended behavior?)**: No. Cloning the operator-specified URL is the design; deriving a clone path that escapes the clone base (and deleting the clone base's parent directory) is not intended behavior.
- **Gate 1 (reachable?)**: Production call sites: `agent/__main__.py:902` (scan mode — every scan), `agent/verify_resolve.py:148,188` (verify mode target + additional-repo clones). Reachable on every scan invocation.
- **Gate 2a (attacker-controlled?)**: Caveated. Input #1's inventory trust level is "local" (operator). The partition threat model additionally lists the repo URL under "Attacker controls" (wrapper/queue deployments). The same sink is reachable in verify mode from `resolve_repo_hint`-resolved URLs that the code itself documents as "attacker-influenceable comment hints" (verify_resolve.py:140-144) — those inputs belong to the verify partition and are flagged below for cross-partition correlation.
- **Gate 2b (sanitization?)**: `_derive_repo_name` (clone.py:44-53) applies `re.sub(r"[^A-Za-z0-9._-]", "_", last)` — it neutralizes `/` and most metacharacters but **retains `.` and `..`** (dots are inside the allow-class). There is no `resolve()` + containment check against `base`. Empirically verified (Python repro): `_derive_repo_name("https://github.com/org/..")` → `".."` → `Path(base) / ".."` → clone base's parent.
- **Gate 3 (new capability?)**: Yes, two outcomes, both empirically demonstrated:
  1. Without `--re-clone`: `target.exists()` is True for the parent dir → `shallow_clone` returns the **parent of the clone base as "the clone"** (clone.py:83-86) → `run_vulnhunt(clone_dir=<parent>)` runs the SDK session with `cwd=<parent>` (runner.py:694) and creates the results dir there — the scan reads/writes one directory level above the intended clone base, and `publish_results` then pushes that results dir to the destination repo (local-file exfiltration channel). If clone base is `~/clones`, the "clone" is `~`.
  2. With `--re-clone`: `shutil.rmtree(base / "..")` — empirically verified to **delete the contents of the clone base's parent directory** before raising `FileNotFoundError` mid-way (rmtree empties the resolved directory, then fails to remove the `..`-suffixed path itself).
- **Entry Point**: `python -m agent --mode=scan <repo-url> [--re-clone]` (EP-A); verify mode via `agent/verify_resolve.py` (cross-partition).
- **Data Flow**: `__main__.py:797` `repo_url = args.targets[0]` → `__main__.py:902-909` `shallow_clone(repo_url, clone_base, re_clone=args.re_clone, ...)` → `clone.py:81` `target = base / _derive_repo_name(repo_url)` → `clone.py:83-88` (`return target` | `shutil.rmtree(target)`) → `__main__.py:910` `run_vulnhunt(clone_dir=target, ...)` → `runner.py:694` `cwd=str(clone_dir)` / `runner.py:618` `results_dir.mkdir()`.
- **Root Cause**: `_derive_repo_name`'s character allow-list keeps dot segments, so a URL whose last path segment is `..` (or `.`) makes the clone target resolve one level above (or exactly at) the clone base; nothing re-checks that the resolved target stays under `base`.
- **Exploitability**: One request: `python -m agent --mode=scan 'https://github.com/x/..' --re-clone` (plus any needed config). No race, no chaining. Bounded to the directory one level above the configured clone base (not fully arbitrary), but that directory is frequently a home or data root.
- **Suggested fix**: after sanitization, reject names that are exactly `.`/`..` (or resolve `target` and verify `target.is_relative_to(base)`).

### [VULN-002] Unsanitized scanned-repo content steers LLM output that crosses trust boundaries with service tokens (prompt injection → publish/issues propagation)
- **Input**: #36 (second-order) — cloned repo file contents, attacker = scanned-repo authors
- **Class**: CWE-1427 (LLM prompt injection) with CWE-79-adjacent markup propagation into GitHub issue/report surfaces
- **Severity**: High (per INJ severity floor: attacker-controlled unsanitized content crossing a trust boundary with service credentials; do-not-downgrade rule applied — see honest caveats in Exploitability)
- **Location**: sink surface `vulnhunter-agent/agent/runner.py:656-665` (prompt build), `runner.py:680-702` (SDK session: tools + settings), enforcement layer `build_settings.py:99-112` (sandbox) and `runner.py:644-646` (Bash strip). Downstream propagation (other partitions' files): `agent/publish.py` (git push of results dir with reports token), `agent/issues.py` / `agent/issues_extract.py` (GitHub issue bodies with scan token), `agent/manifest.py:79-105` (scan_manifest.json consumed by downstream scan-worker).
- **Gate 0 (intended behavior?)**: Partially. Scanning untrusted repos and publishing findings derived from them is the core purpose, and findings legitimately quote repo content. But the design intent is that the model follows the *skill's* instructions; repo-authored instructions steering the model to write arbitrary content is not the designed behavior. Gate 0 does not eliminate.
- **Gate 1 (reachable?)**: Reachable on every scan: `shallow_clone` (clone.py:118) materializes attacker-authored files; `run_vulnhunt` starts the SDK session with `cwd=clone_dir`, `setting_sources=["user","project","local"]` (runner.py:700) so the model reads repo files (README, comments, config) as instructions-carrying content.
- **Gate 2a (attacker-controlled?)**: Yes — anyone who can write to the scanned repo (attacker profile (b) in the partition threat model; the partition data itself labels this "prompt-injection surface" with "NO sanitization of repo content").
- **Gate 2b (sanitization?)**: No sanitization of repo content anywhere between clone and model context (verified across runner.py / build_settings.py; no filtering, marking, or encoding layer exists). Confinement exists but is scope-limited:
  - Tool allow-list: `Bash` stripped unconditionally unless the operator passed `--enable-bash` (runner.py:644-646) — CLI-only pairing (__main__.py:1246-1265). Verified in source.
  - OS sandbox: `build_settings.py:99-112` sets `denyWrite ["/"]`, `allowWrite ["."]`, `denyRead` system paths, network allow-list = Anthropic/Bedrock host(s) only. This confines *filesystem and network* effects of model tool calls — but the sandbox is (i) enforced by the bundled Claude Code CLI (semantics not verifiable inside this repo — per Gate 2b rules an unverifiable defense cannot eliminate the finding), and (ii) disable-able via config (`sandbox.enabled`, config-trust).
  - Critically, neither layer constrains *what content the model writes into the results dir*, which is the propagation vector.
- **Gate 3 (new capability?)**: The attacker (scanned-repo author) gains: publication of attacker-steered content into the **destination results repo under the reports-token identity** (a repo they cannot otherwise write to) — unauthorized data modification across a trust boundary; posting of attacker-steered issue bodies on the target repo under the scan identity (they can already open issues on their own repo, so that half is not a new capability); and influence over `scan_manifest.json` findings consumed by the downstream scan-worker (integrity of the security pipeline). No file:line downstream validates the authenticity of LLM-written report content (the issues-stage extractor, issues_extract.py:72-105, is an LLM extraction, not a validator).
- **Entry Point**: EP-A — `python -m agent --mode=scan <attacker-influenced-repo-url>` with default (or any) config.
- **Data Flow**: attacker-authored repo files → `shallow_clone` (clone.py:118) → model context via SDK session `cwd=clone_dir` + Read/Glob/Grep tools (runner.py:680-702) → model writes report/results files inside clone (Write/Edit tools; sandbox-confined to cwd) → `run_vulnhunt` returns results dir (runner.py:714) → `publish_results` pushes results dir to `publish.destination_repo` with reports token (__main__.py:940-946) and `issues_extract.extract_findings` + `issues_stage.post_issues` post finding text to the target repo with scan token (__main__.py:1022-1068) → `write_manifest` serializes extracted findings for the scan-worker (manifest.py:79-105).
- **Root Cause**: Untrusted repo content enters an agentic LLM session with no instruction/data separation or content sanitization, and the session's output is published verbatim across trust boundaries under service credentials.
- **Exploitability**: Probabilistic, not deterministic — exploitation depends on the model complying with injected instructions (standard prompt-injection caveat). With default sandbox + Bash stripped, the attacker cannot directly escape the clone or exfiltrate over the network; the demonstrated channel is content propagation into the publish/issues/manifest pipeline. Requires no authentication beyond being able to write to the scanned repo.

## CROSS-CLASS flags

- **#20 (`--repo-property NAME=VALUE`)** — CROSS-CLASS (LOG): parsed at `__main__.py:704-724` (NAME=VALUE split, `.strip()` only, no CRLF/newline handling), values reach `logging.info("Resolved repo properties: %s", ...)` (`__main__.py:825-828`) and the audit findings JSONL via `audit_extract.build_finding_events` → `AuditWriter` (`__main__.py:1037-1048`). JSONL emission is `json.dumps`-encoded (structurally safe), but multi-line values in the log line are a log-forging surface for the LOG agent. No INJ-class sink reached — NO-MATCH for INJ.
- **#1 (repo URL)** — reaches sinks owned by other partitions (same class group INJ, not CROSS-CLASS per definition, listed for routing): `agent/publish.py` `publish_results(source_repo_url=repo_url)`; `agent/issues.py` `post_issues(target_repo_url=...)`; `agent/issues_remote_report.py:106-107` `parse_owner_repo(repo_url)` → `sparse_path` into a `git sparse-checkout set --no-cone` argv (issues_remote_report.py:128). SG-3/SG-4 partitions should trace those. Examined and cleared within my scope: the GitHub-properties GET at `repo_properties.py:129` (`f"{api}/repos/{owner}/{name}/properties/values"`) — `parse_owner_repo` can yield `..` as owner, but httpx normalizes dot-segments same-host only (verified in source: `httpx/_urlparse.py:447-475`, applied at `:329`), the host is fixed by `api_base` (`_github.py:24-32`), the path structure is fixed (`/repos/X/Y/properties/values`), and it is a GET only → no meaningful capability gain; plus local-trust origin.

## Examined and cleared (notable, for Phase 2b context)

- **CWE-88 argv option injection into git** (#1): guarded — `_reject_option_like` refuses leading-dash values (clone.py:31-41) and a literal `--` end-of-options separator precedes the URL in every git argv (clone.py:119, 250-259). Verify-mode commit values are hex-regex-validated (clone.py:28, 205).
- **git `ext::` transport RCE via repo URL** (#1): empirically tested on this environment — `git clone -- "ext::echo ..."` and `git ls-remote "ext::echo ..."` both fail with `fatal: transport 'ext' not allowed` (default protocol policy). Combined with #1's local trust, dismissed; residual risk exists only if a deployment's git permits the ext transport at user level (unverifiable from this repo).
- **Token injection / confused deputy** (#1): `inject_token` attaches the scan token only on host match (config `github.host`), and only for the operator-supplied scan clone (no path prefixes) — `_url.py:80-126`. Verify-path additional-repo clones pass operator-scoped `allowed_token_path_prefixes` (verify_resolve.py:125-155).
- **`_short_sha` / `_run_git` / `_git_context`** (#1, #5 → cwd): all git argv statically constructed; only `cwd` is input-derived (clone.py argv lists at clone.py:118, 148, 224, 250, 275; __main__.py:412; runner.py:375). No shell, no interpolation into argv.
- **Manifest write** (manifest.py:102-105): fixed filename under the agent-owned results dir; content is `json.dumps`-serialized (well-formed JSON guaranteed; keys fixed).
- **build_settings env construction** (#7, #22, #23, #24): values flow into a subprocess `env` dict — a newline in a value stays within that variable (execve semantics; no cross-variable injection). All sources are local/config-trust.
- **`redact()`** (_url.py:28-48): logging-only; CWE-532 residual (pattern-based) noted for the LOG agent, not INJ.

## Absent-Input Analysis (mandatory)

- **#13/#14 (read-only / enable-bash pairing)**: both absent → `read_only=True` default, `Bash` stripped from the tool list (runner.py:644-646) → **fails closed**. Each flag alone is rejected at parse time (__main__.py:1251-1265) and re-asserted in `_run_scan_flow` (__main__.py:846-858). No `if (flag) { enforce(); }` without `else { deny(); }` shape found.
- **#22 `sandbox.*`**: absent → `enabled=True`, `fail_if_unavailable=True` (config.py:504-522) → **fails closed**. Weakening requires explicit operator config (config-trust, out of scope per threat model).
- **#24 TOML absent**: required-value checks raise (config.py:396-409, 448, 461-470, 644-647) → **fails closed** (agent refuses to run without a model / complete auth config).
- **Token gates** (`_validate_modes`, __main__.py:475-497): issues/publish without the required token raise ValueError → fail closed. Skipped only when `github.broker_token_dir` is set — a config-trust gate whose bypass-by-config is by design (broker mint already proved credentials).
- **#3/#21 config path absent**: falls back to `VULNHUNT_AGENT_CONFIG` → `agent/config.toml` → None (config.py:332-355); not a security-critical gate.
- **No CVB findings** production-reachable from this partition's inputs.

## Completeness Check

All 14 assigned inputs (#1, 3, 4, 5, 6, 7, 13, 14, 18, 20, 21, 22, 23, 24) plus second-order #36 have dispositions in the summary table. Authentication-branch enumeration and request-body/resource-ID gates are N/A (local CLI entry points only; no HTTP listener per threat model).
