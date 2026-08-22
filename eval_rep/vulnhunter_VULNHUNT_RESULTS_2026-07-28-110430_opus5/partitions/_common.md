# Common context for all Phase 2 trace agents

**Target repo root:** `/Users/schenksj/tmp/x/vulnhunter` (branch `main`, commit `8c2e20a`)
**Mode:** READ-ONLY. Do not install dependencies, do not execute project code. Static analysis only (Grep/Glob/Read).

**Path convention** — file paths in the input inventory are relative to a component root:
- `agent/...`, `vulnhunter/...` → `vulnhunter-agent/agent/...`
- `local_harness/...` → `harness/local_harness/...`
- `scripts/...`, `vulnhunter_fix/...` → `vulnhunter-fix/scripts/...`, `vulnhunter-fix/vulnhunter_fix/...`
- `install.sh`, `uninstall.sh` → repo root

**Ignore** (never report, never trace through): `**/test/**`, `**/tests/**`, `test_*.py`, `*_test.py`, `**/vendor/**`, `**/node_modules/**`, `**/generated/**`, `**/*.md`, `**/*.txt`, `**/*.rst`, `eval_rep/`, and the scan-results dir `vulnhunter_VULNHUNT_RESULTS_*`.
Also ignore the skill-prompt markdown under `vulnhunt/`, `vulnhunt-fix-verify/`, and `vulnhunter-fix/**/*.md` — these are documentation, not executable code. Python/shell scripts under `vulnhunter-fix/scripts/` ARE production code and in scope.

---

## Threat model

Every entry point is a **local CLI process**. There is no network listener, so app-layer auth, caller identity binding, and per-resource authorization are all `NONE` for every entry point. The operating boundary is process execution, not a network request.

**Attacker profiles:**
- **AP-A — repository-content attacker**: controls the contents of a repository the tool is pointed at (a public repo submitted for scanning, or a fork). Reaches inputs #17, #18, #35, #36, #41, #42, #44, #45, #55, #56, #57, #78 and, via the LLM, every `M` row.
- **AP-B — GitHub issue participant**: any user who can open, comment on, or edit an issue in the target/report repo. Reaches #20, #25, #26, #27, #28, #30, #31, #74. **Lowest-privilege remote profile and the highest-value one** — issue comments are world-writable on public repos.
- **AP-C — local operator / CI job definition**: supplies CLI args, env, config (#1-16, #43, #46, #58-63, #66, #75-77, #80-82). Same privilege as running the binary.

**Trust legend:** **P** = privileged local operator · **A** = authenticated-remote (GitHub API under the operator's token) · **U** = untrusted · **M** = model/LLM output (semi-trusted, derived from U — NOT an independent trust tier) · **E** = environment.

**Attacker controls:** all rows marked **U** and **M**.

**Attacker does NOT control:** the GitHub/Anthropic tokens themselves, the TLS trust store, the operator's `$HOME` and installed skill tree, the constant argv prefixes (`git`, `gh`, `claude`, `sys.executable`), the JSON schemas, and the issue-body templates under `agent/templates/`.

**Gate 3 baseline (existing attacker capability):** all threat-model fields are `NONE`, so the baseline for every row is **"can reach the entry point"** — nothing more. For AP-A: "can publish repository content the operator chooses to scan." For AP-B: "can post an issue comment." Neither baseline includes causing the tool to write outside its work dirs, execute additional processes, attach a credential to a non-allow-listed host, or emit content under the operator's GitHub identity. **The absence of an auth layer does NOT pre-authorize those operations** — CWE-22/78/88/94/306/601/918 evaluation proceeds normally.

---

## Trust boundaries

| Boundary | Location | Source | Validation |
|---|---|---|---|
| CLI/env → process | `agent/__main__.py:91-372`; `config.py:339-446` | AP-C | Type/shape only; `VULNHUNT_<SECTION>_<KEY>` (`config.py:391`) can override any config value incl. hosts |
| Untrusted repo content → filesystem enumeration | `runner.py:228-241`; `scan.py:52-114`; `batch/utils.py:52-73`; `graph/build.py:74` | AP-A | Glob match only; no path normalization before `rmtree`/`copytree` |
| Untrusted repo content → LLM prompt | `issues_extract.py:200-206` (no nonce); `judge.py:47-53` (no envelope) | AP-A | SK-61/63 use nonce envelopes; SK-60/65 do not |
| GitHub API → in-process records | `_github_verify.py:253-535`; `issues_fetch.py:170-183`; `issue_intake.py:56-143` | AP-B | Field extraction only; `_body_reconstruct.py:81` treats oldest edit `diff` as authoritative original body |
| Issue markers → filesystem path | `verify_extract.py:117-145` → `verify_resolve.py:249-252` | AP-B | **Explicitly unbound** (`verify_resolve.py:218-232`); `_sanitize_clone_subdir` guards the sibling clone path but not this one |
| LLM output → subprocess argv | `run-gates.py:267-293`; `analyze_misses.py:262-280` | AP-A via M | No schema validation, no `--` separator |
| LLM output → GitHub content | `verify_post.py:55-80,168`; `issues_render.py:155-160` | AP-B via M | `_sanitize_for_issue_body` skips 5 fields; verdict comment posted verbatim |
| LLM output → persisted state keys | `judge.py:142` → `benchmark/run.py:287-289` | AP-A via M | None |
| Process → git/gh remote | SK-01..18 | — | `agent/clone.py:31` rejects option-like args; `harness/clone.py` and `setup_worktree.sh:107` do not |
| Process → credential attachment | `_url.py:80-126` | — | Host equality + scheme + userinfo checks; path-prefix allow-list uses prefix semantics |
| Process → HTTP redirect/pagination follow | `_github_verify.py:311,370,384` | AP-B (server-influenced) | `Link` header URL followed with no host re-validation |
| Repo tree → `$HOME/.claude/skills` | `install.sh:93-126` | AP-C | HOME-emptiness guard; `SKILL.md` presence check |
| Installed skill dir → interpreter | `_skill_bootstrap.py:52-57` `os.execv` | filesystem write access | Re-exec guard env var only |

---

## Shared infrastructure catalog

These modules are used across partitions. Trace INTO them when your input flows there, but coordinate: a finding whose sink is here may be reported by another partition's agent too (the orchestrator dedupes by file:line).

| Module | Role | Files |
|---|---|---|
| Config loader | env/TOML config, generic `VULNHUNT_*` overrides | `vulnhunter-agent/agent/config.py` |
| Token acquisition | GitHub token roles (standalone/broker) | `vulnhunter-agent/agent/token_client.py` |
| Anthropic auth | 3-mode token manager + TLS verify resolution | `vulnhunter-agent/agent/auth.py`, `build_settings.py` |
| HTTP/GitHub base | API base URL, owner/repo parsing | `vulnhunter-agent/agent/_github.py` |
| Retry/backoff | transient-error classification | `vulnhunter-agent/agent/_transient.py` |
| SDK stream handling | event decoding, cost accounting | `vulnhunter-agent/agent/_stream_events.py` |
| Audit logging | append-only JSONL, 0600 | `vulnhunter-agent/agent/audit.py`, `audit_extract.py` |
| Manifest writer | schema-validated scan manifest | `vulnhunter-agent/agent/manifest.py` |
| LLM invocation wrapper | prompt→SDK call | `vulnhunter-agent/agent/_llm.py` |
| Harness config | path constants, atomic JSON write | `harness/local_harness/config.py` |
| Skill bootstrap | venv re-exec (import side-effect `os.execv`) | `vulnhunter-fix/scripts/_skill_bootstrap.py` |
| JSON-schema validators | artifact validation | `vulnhunter-fix/scripts/validate-*.py` |
| Graph config/schema | backend selection, node schema | `vulnhunter-fix/vulnhunter_fix/graph/{config,schema}.py` |

**NOT shared infrastructure — these are application-specific sinks, audit them fully in your partition:**
- `vulnhunter-agent/agent/_url.py` — interpolates a token into a URL (SG-1, SG-2)
- `vulnhunter-agent/agent/_github.py:35 parse_owner_repo` — interpolates untrusted segments into API paths AND filesystem paths (SG-1, SG-2, SG-3)
- `harness/local_harness/clone.py` — builds git argv and `rmtree` targets from unvalidated input (SG-3, SG-4)
