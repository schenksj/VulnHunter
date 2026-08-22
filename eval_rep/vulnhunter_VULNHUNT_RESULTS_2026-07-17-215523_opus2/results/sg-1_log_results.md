# Partition SG-1 — LOG class results

Class focus: race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto, integer overflow.

Scope files (`clone.py`, `_url.py`, `_github.py`, runner A19 helpers) contain
NO crypto, deserialization, threading/async, cache, or unbounded-allocation
sinks. All git ops are synchronous, static-argv, depth-1, timeout-bounded.

## Dispositions

- **A1** (`__main__.py:109-116` repo URL) — **NO-MATCH**. Flows to clone argv
  (INJ concern, hardened per guard status). No LOG sink.
- **A2** (`__main__.py:797,862` repo_url) — **NO-MATCH**. Same clone path; no LOG sink.
- **A7** (`clone.py:56-64` shallow_clone args, incl. token) — **SAFE (credential scope,
  design-intent)**. `inject_token` locks attachment to `expected_host` (`_url.py:114`);
  target-repo clone uses `allowed_path_prefixes=None` intentionally (operator-chosen
  trusted target). Token goes only to github.com as auth — never disclosed to the
  attacker's server (host mismatch returns URL unchanged). No new capability (Gate 3):
  attacker already reads their own repo. CWE-441 confused-deputy guard present for the
  attacker-influenceable additional-repo path (empty/iterable prefix).
- **A8** (`clone.py:44-53` `_derive_repo_name` → path) — **NO-MATCH (LOG)**. Filesystem
  path (NAV concern); sanitized `[^A-Za-z0-9._-]→_`, no traversal. No LOG sink.
- **A9** (`clone.py:170-208` commit) — **NO-MATCH**. Hex-validated `_COMMIT_SHA_RE`
  (`:205`); reaches git fetch/checkout argv only (INJ, hardened). No LOG sink.
- **A10** (`_url.py:80-119` `inject_token` URL parse) — **SAFE (credential scope,
  design-intent)**. Host allow-list (`:114`) + early returns on existing userinfo
  (`:110`) and non-http scheme (`:108`) prevent token leak to a foreign host
  (`https://github.com@evil.com/...` → hostname=evil.com → not rewritten). Path-prefix
  scoping (`:116-118`) gates the untrusted path. HARDENED confirmed.
- **A19** (`runner.py:296-350` origin URL via `_normalize_repo_url`/`_repo_slug_from_url`)
  — **CROSS-CLASS (A19, runner.py:571 / __main__.py:1203-1214, suspected INJ)**.
  Attacker-controlled `.git/config` origin flows to repo slug used in audit metadata
  and the agent prompt = prompt/output injection (INJ), not a LOG sink. Regexes
  (`_normalize_repo_url` `^git@([^:]+):(.+)$`, `redact` passes) are linear — no ReDoS.
  Token already scrubbed from origin post-clone (`clone.py:145-155`). No LOG-class sink.

## Summary
No LOG-class candidates. Credential-scope paths (A7/A10) are host-locked and
design-intent for the trusted target repo. A19 routed CROSS-CLASS(INJ).
