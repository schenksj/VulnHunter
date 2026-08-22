# Partition SG-2 — scan runner

**Entry Point:** `run_vulnhunt` → LLM scan → findings extraction
**App-Specific Files (trace scope):**
- `vulnhunter-agent/agent/runner.py`
- `vulnhunter-agent/agent/issues_extract.py`
- `vulnhunter-agent/agent/build_settings.py`
**Shared nodes used:** `agent/_llm.py`, `agent/config.py`, `agent/manifest.py`, `agent/audit.py`, `agent/clone.py`

## Assigned Inputs

All paths relative to `/Users/schenksj/tmp/x/hunting/vulnhunter/vulnhunter-agent/agent/`.

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| A2 | CLI | `__main__.py:797,862` | `repo_url = args.targets[0]` | `_run_scan_flow` | untrusted |
| A19 | git output | `runner.py:296-350` | `git remote get-url origin` → `_normalize_repo_url`/`_repo_slug_from_url` | `_git_repo_url` | **attacker-influenceable** (origin URL from cloned `.git/config`) |
| A20 | fn args | `runner.py:501-510` | `clone_dir` (contents), `model_override`,`scan_id`,`read_only`,`enable_bash` | `run_vulnhunt` | untrusted (clone contents), operator (flags) |
| A27 | file read | `issues_extract.py:198` | scan `results_dir/README.md` `content` | `extract_findings` | untrusted-derived (reflects target repo) |
| A28 | LLM output | `issues_extract.py:273-288` | `raw_findings` → `Finding.*` | `extract_findings` | semi-trusted (LLM over untrusted README) |

## Known guard status
- Cloned repo → LLM scan prompt (`runner.py:656-702`): f-string (no `.format`); Bash gated by `--enable-bash`.
- **findings extractor prompt** (`issues_extract.py:200-219`): **WEAKEST** framing — full README embedded between plain `BEGIN/END REPORT` markers, no nonce envelope. Phase 2 candidate (prompt injection, data-to-instruction).
- `runner.py:296-350` A19: origin URL re-read from attacker-controlled `.git/config`, normalized via regex then embedded into prompt/slug.

## Threat model
Attacker = malicious scanned repo controlling file names/contents (A20), git `origin` URL (A19), and scan README the extractor reads (A27). Reaches: LLM prompts, findings records. Evaluate prompt-injection framing strength and whether normalized origin/slug can inject into downstream sinks.
