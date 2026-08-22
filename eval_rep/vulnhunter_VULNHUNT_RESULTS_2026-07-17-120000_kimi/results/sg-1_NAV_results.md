# SG-1 NAV Trace Results

## Input Dispositions

- **DESIGN-INTENT** (#1 repo URL): Operator-supplied target resource; GitHub token scopes actual repository access at clone/issue/publish time.
- **SAFE** (#3 --config path): Resolves a config file on disk; reaches no NAV-class authorization/identity sink.
- **SAFE** (#4 --model): Selects LLM model/tag; reaches no NAV-class sink.
- **SAFE** (#5 --clone-dir): Selects local clone base directory; reaches no NAV-class sink.
- **SAFE** (#7 --scan-id): Embedded in telemetry resource attributes; reaches no NAV-class sink.
- **SAFE** (#9 --audit-events-path): Selects local JSONL output path; reaches no NAV-class sink.
- **SAFE** (#10 --audit-findings-path): Selects local JSONL output path; reaches no NAV-class sink.
- **CANDIDATE** (#11 --app-id, `vulnhunter-agent/agent/audit.py:768`, CWE-290 / Identity Spoofing): User-controlled `app_id` value is copied into every findings-event record without any cross-check against the authenticated session/token.
- **CANDIDATE** (#11 --audit-actor, `vulnhunter-agent/agent/audit.py:390`, CWE-290 / Identity Spoofing): User-controlled `actor` value is copied into every audit event (`_common_scan_fields`) without any cross-check against the authenticated session/token.
- **CANDIDATE** (#12 --repo-property, `vulnhunter-agent/agent/audit.py:794`, CWE-290 / Security Signal Spoofing): Arbitrary operator-supplied `NAME=VALUE` pairs are merged into the findings-event record as first-class fields; no validation against GitHub custom properties or authorized scope.
- **NO-MATCH** (#13 TOML config values): Broad configuration surface controlling operator-level policy knobs; none of these values flow into NAV-class sinks as attacker-controlled inputs.
- **NO-MATCH** (#14 Environment variables): Configuration override source; reaches the same config fields as #13 and does not reach NAV-class sinks.
- **NO-MATCH** (#15 Broker token files): File-based token source consumed for GitHub authentication; no NAV-class sink reached.

## Notes

- **CSRF**: Disposition is `NO-MATCH` across the entire input inventory; the SG-1 surface is a CLI (`python -m agent`) with no HTTP state-changing endpoints that accept browser-form submissions.
- **Conditional Validation Bypass**: Reviewed the broker-token preflight gate (`if not config.github.broker_token_dir:`) and the `--enable-bash` / `--no-read-only` pairing. Both fail closed when preconditions are absent or mismatched; no CVB candidate identified.
- **Mass Assignment / Parameter Pollution**: No request-body/DTO input is present in the inventory. The CLI config overrides are explicit per-flag and do not present a role-confusion or unfiltered DTO-copy pattern.
