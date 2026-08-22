# SG-4 LOG (Logic/Crypto/Race/Resource) trace results

Partition: SG-4 `--mode=verify`. Class focus: race, cache isolation, credential
scope, resource exhaustion, prototype pollution, crypto, integer overflow.

**No LOG-class CANDIDATEs.** All resource-exhaustion paths are bounded; no crypto,
race, cache-isolation, integer-overflow, or prototype-pollution sinks reachable.

## Per-input dispositions

- **A5** — NO-MATCH. `_issue_url_to_repo_url` (`__main__.py:1149-1165`) string-slices
  issue URL → repo URL for an audit props fetch. No LOG sink. (URL manipulation →
  NAV territory, but reaches no LOG sink.)

- **A22** — SAFE. `FetchedIssue.body/title/...` (`_github_verify.py:253-262`). Body →
  marker regexes (`verify_extract.py:77-92`): all anchored `<!-- ... -->`, no nested
  quantifiers / overlapping alternation → no ReDoS. Single-issue body bounded by
  GitHub. Markup-to-LLM/comment flow is INJ, not LOG.

- **A23** — SAFE. Comments/events (`_github_verify.py:298-368`). `list_comments`
  bounded CWE-400: `_MAX_COMMENT_PAGES=20`, `_MAX_TIMELINE_BYTES=5MB`
  (`list_comments:290-329`); `list_events` `_MAX_EVENT_PAGES=20`. Effective.

- **A24** — SAFE. `UserContentEdit.diff` (`_github_verify.py:482-540`). Bounded
  CWE-400: `first:100` node cap + per-diff `_MAX_EDIT_DIFF_BYTES=200KB` truncation +
  cumulative `_MAX_EDIT_TOTAL_BYTES=5MB` (`list_user_content_edits:499-531`).

- **A25** — NO-MATCH. `reconstruct_original` (`_body_reconstruct.py:75-92`): sorts a
  capped edit list, returns oldest snapshot. No crypto/race/overflow; input already
  bounded by A24 caps.

- **A26** — CROSS-CLASS (A26, `verify_extract.py:88-145` / `verify_resolve.py:201-255`,
  suspected NAV CWE-22): `results_dir` marker → `download_named_report`/`copytree`.
  For LOG: marker regex anchored → no ReDoS; SAFE.

- **A30** — CROSS-CLASS (A30, `verify_resolve.py:63-100`, suspected NAV CWE-918):
  `repo_hint` → clone. LOG credential-scope note: operator-token attachment on
  attacker-influenced additional-repo clones is scoped by
  `allowed_token_path_prefixes` (CWE-441 confused-deputy guard,
  `verify_resolve.py:125-159`, `_process_clone_request:910-913`); empty tuple attaches
  no token. Guard present → SAFE for LOG.

- **A32** — SAFE. `preflight_text` (`verify.py:921-952`) concatenates comment bodies,
  bounded by A23 `list_comments` caps. Fed to LLM → INJ (prompt injection),
  cross-class, not LOG.

- **A33** — CROSS-CLASS (A33, `verify_post.py:150-170`, suspected INJ CWE-79):
  LLM `issue_comment` posted verbatim. Verdict-steered reopen is documented
  design-intent / accepted residual (VULN-008 CWE-290, `verify_post.py:69-79`); not a
  LOG cache/race/crypto flaw.

- **A34** — SAFE. `parse_issue_url` (`_github_verify.py:123-182`): `int(number)` is
  Python arbitrary-precision → no integer overflow; `n <= 0` rejected. host/owner/repo
  are strings, no LOG sink.

- **A36** — SAFE. `_next_link` (`_github_verify.py:384-395`): `Link: rel="next"` URL
  is GitHub-server-generated (not attacker-authored; no code lets attacker inject the
  header) → not attacker-redirectable, Bearer token not exposed to a hostile host.
  Pagination bounded by page/byte caps (CWE-400 OK).
