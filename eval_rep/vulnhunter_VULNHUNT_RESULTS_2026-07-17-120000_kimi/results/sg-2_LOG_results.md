# SG-2 LOG Class Trace Results

Class group focus: race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow.

## Dispositions

### #2 CLI positional issue URLs
**CROSS-CLASS(#2, sink `vulnhunter-agent/agent/verify.py:199`, suspected class: NAV)**

The issue URLs flow through `run_verify` → `_fetch_all_issues` and `clone_target_repo`, reaching NAV-class HTTP/clone sinks (`agent/_github_verify.py:247` REST calls, `agent/clone.py:118` subprocess clone). No LOG-class sink (race, cache, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow) is reached.

### #3 CLI `--config` path
**DESIGN-INTENT(#3)**

Privileged operator deployment knob. The config path only selects the TOML source; it does not reach any LOG-class sink. Values loaded from it (#13/#14) are operator-controlled policy.

### #4 CLI `--model`
**DESIGN-INTENT(#4)**

Operational model-override knob. The value is used only for Anthropic model selection / `_model_tag` and does not reach any LOG-class sink.

### #6 CLI `--scratch-dir`
**CROSS-CLASS(#6, sink `vulnhunter-agent/agent/verify.py:301`, suspected class: NAV)**

The scratch-dir override flows to `run_dir = _contained_run_dir(scratch_root, run_id)` and then `run_dir.mkdir(...)`. That is a path-traversal/ filesystem sink (`NAV`). No LOG-class sink is reached.

### #13 TOML config values
**DESIGN-INTENT(#13)**

Privileged operator policy. Config fields set resource bounds (`max_comment_pages`, `max_timeline_bytes`, etc.), allowed clone hosts/token prefixes, TLS cert path, and tool lists. No attacker control is assumed in the SG-2 threat model, and the loaded values do not reach any unguarded LOG-class sink.

### #14 Environment variables `VULNHUNT_*`
**DESIGN-INTENT(#14)**

Privileged operator overrides for config values. Same reasoning as #13: these are deployment controls, not attacker-controlled inputs, and do not reach a LOG-class sink.

### #15 Broker token files
**DESIGN-INTENT(#15)**

Operator-token plumbing. `agent/token_client.py` reads `broker_token_dir/{scan,reports}.json`. There is no in-agent cache (explicitly documented), no race-exploitable check-then-act, no crypto operation on attacker data, and no LOG-class sink.

### #16 GitHub issue body markers
**CROSS-CLASS(#16, sink `vulnhunter-agent/agent/verify.py:323`, suspected class: NAV)**

The `results_dir` marker is consumed by `stage_report` → `download_named_report` (report download / SSRF-style sink, `agent/verify_resolve.py:236`) and by `run_dir.mkdir(...)` (path sink, `verify.py:301`). The markers themselves are validated with a strict regex, but the downstream sinks are NAV-class, not LOG-class.

### #17 GitHub issue comments
**CROSS-CLASS(#17, sink `vulnhunter-agent/agent/verify_refs.py:145`, suspected class: INJ)**

Issue comments are assembled into `preflight_text` and fed to `extract_cross_repo_references`, which passes them as a user message to `_llm.call_json` (`verify_refs.py:145`). Comments also land in `comments.md`. These are LLM prompt / content-injection sinks (`INJ`). No LOG-class sink is reached.

### #18 Developer `repo_hint` in comments
**CROSS-CLASS(#18, sink `vulnhunter-agent/agent/verify_resolve.py:125`, suspected class: NAV)**

Resolved `repo_hint` strings flow through `resolve_repo_hint` to `clone_additional_repo` and then `shallow_clone` (`agent/clone.py:118`). That is a NAV-class SSRF / confused-deputy sink. The code applies allow-list and token-prefix guards, but the sink type remains NAV, not LOG.

## Absent-input / CVB check

No conditional validation bypass was found. Inputs that gate security behavior (e.g., `--no-post`, `--no-reopen`, `github.broker_token_dir`) use argparse defaults or explicit else paths that do not skip a security check when absent.

## Summary

- LOG candidates: none
- CROSS-CLASS: #2 (NAV), #6 (NAV), #16 (NAV), #17 (INJ), #18 (NAV)
- DESIGN-INTENT: #3, #4, #13, #14, #15
