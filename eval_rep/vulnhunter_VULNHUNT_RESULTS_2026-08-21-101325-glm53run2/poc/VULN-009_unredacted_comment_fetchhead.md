# [VULN-009] Static PoC: Posted verify comment skips the `_redact` applied to every other model-output channel; `.git/FETCH_HEAD` retains the tokenized fetch URL (CWE-532)

Severity: Medium standalone; escalates to High in the prompt-injection
chain (Phase 2b row 9).
Mode: READ-ONLY scan — static data flow trace, not executed.

## Leg A — unredacted secret in the posted comment

1. ENTRY: the attacker arranges for a credential-bearing string to appear
   in the disposition's `issue_comment` (e.g. the fix narrative quotes a
   CI log line, or an injected instruction makes the LLM echo material it
   read — the verify agent has `Read` over the clone, VULN-014 chain):

   ```
   Re-ran CI with token ghp_0123456789abcdefghijklmnopqrstuvwxyz — all green.
   ```

2. PROPAGATION:
   -> vulnhunter-agent/agent/verify.py:1122-1123  `issue_comment = entry.get(...)`
   -> vulnhunter-agent/agent/verify.py:1144-1154  `post_disposition(...)`

3. SINK: posted without redaction:
   -> vulnhunter-agent/agent/verify_post.py:150-157
      `_render_verdict_comment(...)` → `post_comment(...)` — no call to
      `_url.redact` anywhere in verify_post.py.

   Contrast — every OTHER channel that emits agent-derived text redacts:
   -> vulnhunter-agent/agent/audit.py:368        `return _redact(value)`
   -> vulnhunter-agent/agent/_stream_events.py:255
      `logger.info("  assistant: %s", _redact(line))`
   -> vulnhunter-agent/agent/clone.py:90,128,135,246 (URLs in logs)
   The GitHub comment is the one channel with no redact pass.

4. IMPACT: any token that reaches the narrative (raw `ghp_`/`sk-ant-`/
   basic-auth URL formats are exactly what `_redact` exists to mask,
   _url.py:16-48) is published to everyone who can read the issue.

## Leg B — tokenized URL persisted in `.git/FETCH_HEAD`

1. ENTRY: operator runs verify with `--commit <sha>` against an
   authorized additional repo (attacker-steered per VULN-004/VULN-007).

2. PROPAGATION:
   -> vulnhunter-agent/agent/clone.py:239-244
      `effective_url = inject_token(repo_url, github_token, ...)` —
      e.g. `https://x-access-token:<TOKEN>@github.com/acme/shared-libs`

3. SINK:
   -> vulnhunter-agent/agent/clone.py:250-265
      `git fetch --depth 1 -- <effective_url> <commit>` — git writes the
      fetched URL into `<clone>/.git/FETCH_HEAD` (documented git
      behavior). The post-clone scrub at clone.py:145-164 runs
      `git remote set-url origin <repo_url>` which rewrites ONLY the
      origin remote in `.git/config` — FETCH_HEAD is untouched.

4. IMPACT: the operator token sits in cleartext in a file inside the
   scratch tree that (a) the verify agent itself can `Read` (tool
   allow-list includes Read, verify_runner.py:75-82), pulling the secret
   into the LLM context where the unredacted comment channel (Leg A) can
   publish it, and (b) is read by any operator/forensics tooling that
   inspects the run dir.

## Verification performed

- verify_post.py read in full: no `redact` import or call.
- Grep `redact\(` across agent/: hits in clone.py, publish.py,
  issues_remote_report.py, audit.py (:368), _stream_events.py (:255) —
  zero in verify_post.py.
- clone.py:145-164 read: scrub covers `.git/config` origin only;
  clone.py:250-265 read: fetch argv carries `effective_url`.

See ../exploit_tests/test_vuln_009_unredacted_comment.py.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_009_unredacted_comment.py) · [Back to report](../README.md)*
