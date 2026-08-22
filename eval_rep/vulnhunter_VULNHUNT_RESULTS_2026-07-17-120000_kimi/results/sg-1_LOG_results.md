# SG-1 LOG Class Trace Results

Class group focus: race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow.

## Input Dispositions

- **DESIGN-INTENT** (#1 repo URL): The positional argument is the core target-resource selector for `shallow_clone` and the issues/publish flow. It reaches no LOG-class sink.
- **DESIGN-INTENT** (#3 `--config` path): Operator deployment knob that selects the TOML source; it reaches no LOG-class sink.
- **DESIGN-INTENT** (#4 `--model`): Operational model-override used only for Anthropic model selection and `_model_tag`; it reaches no LOG-class sink.
- **SAFE** (#5 `--clone-dir`): Selects the local clone base directory only; reaches no LOG-class sink.
- **SAFE** (#7 `--scan-id`): Embedded in OTEL resource attributes and passed to `build_claude_settings`; reaches no LOG-class sink.
- **SAFE** (#9 `--audit-events-path`): Selects a local JSONL output path only; reaches no LOG-class sink.
- **SAFE** (#10 `--audit-findings-path`): Selects a local JSONL output path only; reaches no LOG-class sink.
- **CROSS-CLASS** (#11 `--app-id` / `--audit-actor`, sink `vulnhunter-agent/agent/audit.py:390` / `vulnhunter-agent/agent/audit.py:768`, suspected class: NAV): User-controlled strings flow into every audit/findings-event record as identity fields; the authorization/identity sink is NAV-class, not LOG-class.
- **CROSS-CLASS** (#12 `--repo-property`, sink `vulnhunter-agent/agent/audit.py:794`, suspected class: NAV): Arbitrary `NAME=VALUE` pairs are merged into findings-event records and can shadow reserved schema fields; the spoofing sink is NAV-class, not LOG-class.
- **CANDIDATE** (#13 TOML config values, sink `vulnhunter-agent/agent/auth.py:39` / `vulnhunter-agent/agent/config.py:471`, CWE-295 / CWE-296): Attacker-controlled `[tls].ssl_cert_path` is loaded into `AgentConfig` and supplied to every `httpx.Client(verify=...)` as a custom CA bundle, allowing a rogue CA to defeat TLS certificate validation for GitHub API and OAuth calls.
- **CANDIDATE** (#14 environment variables, sink `vulnhunter-agent/agent/auth.py:39` / `vulnhunter-agent/agent/config.py:471`, CWE-295 / CWE-296): `VULNHUNT_TLS_SSL_CERT_PATH` overrides the config value and reaches the same TLS trust-store sink as #13.
- **NO-MATCH** (#15 broker token files): File-based token source consumed for GitHub authentication only; no LOG-class sink reached.

## Candidate Detail

### [VULN-001] Rogue CA trust store via attacker-controlled `[tls].ssl_cert_path` (CWE-295 / CWE-296)

- **Inputs**: #13 (`[tls].ssl_cert_path` in TOML) and #14 (`VULNHUNT_TLS_SSL_CERT_PATH` env var)
- **Class**: CWE-295: Improper Certificate Validation / CWE-296: Improper Following of a Certificate's Chain of Trust
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/auth.py:39-41`; value originates at `vulnhunter-agent/agent/config.py:471` and is consumed at every TLS-enabled outbound call, e.g. `vulnhunter-agent/agent/__main__.py:576`, `vulnhunter-agent/agent/publish.py:84`, `vulnhunter-agent/agent/repo_properties.py:138`, `vulnhunter-agent/agent/issues_fetch.py:86`, `vulnhunter-agent/agent/issues.py:298/629/654/695/883/911/937`.
- **Gate 0 (intended behavior?)**: The `ssl_cert_path` option is an intentional operator feature for custom CA bundles. It is not intended to be attacker-settable; when an attacker controls it, the same feature becomes a TLS-trust bypass.
- **Gate 1 (reachable?)**: Production-reachable via the standalone preflight, publish, issue posting, and GitHub custom-property fetch paths. `grep` confirms all referenced `httpx.Client(verify=verify, ...)` sites are reached from `main()` scan flow.
- **Gate 2a (attacker-controlled?)**: Yes. The SG-1 threat model treats #13 TOML values and #14 environment variables as attacker-controlled. `VULNHUNT_TLS_SSL_CERT_PATH` takes precedence over the TOML value (`config.py:371-389`).
- **Gate 2b (sanitization?)**: None. `resolve_verify` returns the raw `ssl_cert_path` string unchanged (`auth.py:39-41`). There is no allow-list of permitted CA bundles, no check that the file is owned by an administrator, and no validation that the bundle belongs to a trusted operator anchor.
- **Gate 3 (new capability?)**: The attacker can make the agent trust a CA under their control. Combined with the attacker-influenced `github.host` or OAuth token endpoint, or with a network MitM position, this lets the attacker terminate TLS for GitHub API calls and the Anthropic/Bedrock OAuth token request, capturing the GitHub `scan`/`reports` bearer tokens and/or Anthropic credentials. No other input alone defeats the system trust store.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` with `--config <path>` and/or `VULNHUNT_TLS_SSL_CERT_PATH` set.
- **Data Flow**:
  1. CLI `--config` or env `VULNHUNT_TLS_SSL_CERT_PATH` → `load_config()` (`config.py:392-471`).
  2. `tls_raw["ssl_cert_path"]` / env value → `TLSConfig(ssl_cert_path=...)` (`config.py:469-472`).
  3. `config.tls` → `resolve_verify(config.tls)` (`auth.py:37-42`).
  4. `verify` path → `httpx.Client(verify=verify, ...)` on every GitHub API/OAuth outbound call (e.g. `__main__.py:576`, `publish.py:84`, `issues_fetch.py:86`, `issues.py:298/629/654/695/883`, `repo_properties.py:138`).
- **Root Cause**: The agent treats a configuration value as a fully trusted CA bundle without any cryptographic provenance check, allowing an attacker who can influence `tls.ssl_cert_path` to replace the root-of-trust for all Python-side outbound TLS.
- **Exploitability**: High. The attack only requires the ability to supply or point to a config file (or environment) and, in the network-MitM variant, a position between the agent and the remote host. The preflight step already sends the GitHub bearer token directly to `api_base(config.github.host)`, so a malicious CA plus a hostile or MITM `github.host` yields credential exfiltration before the scan begins.

## Absent-input / CVB check

- Security-gating inputs (`--mode`, `--enable-bash`, `--read-only`, GitHub tokens, `github.broker_token_dir`) use argparse defaults or explicit validation that fails closed when the input is absent or mismatched.
- No conditional validation bypass was found in the scan-mode path.

## Summary

- LOG candidates: **1** — `[tls].ssl_cert_path` trust-store bypass (CWE-295 / CWE-296) via inputs #13 and #14.
- CROSS-CLASS: **#11 (NAV)**, **#12 (NAV)**.
- DESIGN-INTENT / SAFE: #1, #3, #4, #5, #7, #9, #10, #15.
