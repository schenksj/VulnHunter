# VULN-009 — Edit-history window clipped at 100 with no detection (CWE-1284)

> **NOT EXECUTED.** Read-only scan. `exploit_tests/test_vuln_009.py` was written
> but not invoked. Static trace over `/Users/schenksj/tmp/x/vulnhunter` @ `8c2e20a`.

| | |
|---|---|
| **Severity** | Low |
| **CWE** | CWE-1284 (Improper Validation of Specified Quantity in Input) |
| **Sink** | `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/_github_verify.py:410` (and `:427`) |
| **Attacker** | Same profile as VULN-008 (triage/write or issue author), plus the ability to make >100 edits |
| **Exploit test** | `exploit_tests/test_vuln_009.py` |

## 1. Attacker payload

Not a string — a **volume**. The attacker:

1. Makes one edit whose pre-edit snapshot is the genuine original body.
2. Makes 100+ further edits, the last of which leaves the body benign-looking.

GitHub's `userContentEdits` connection returns **newest-first**. With
`first: 100` and no cursor, the response window contains only the 100 most recent
nodes — and the genuine oldest node has been pushed out of it. The oldest node
*within the window* is an attacker-authored snapshot, and nothing in the code can
tell that the window was clipped.

A minimal filler edit is any no-op body change, e.g. appending and removing a
trailing space, repeated 100 times.

## 2. Source → sink trace

```
1. SINK: the page size is hardcoded and no pagination metadata is requested.
   -> vulnhunter-agent/agent/_github_verify.py:406-420   (Issue variant)
        query IssueEdits($owner: String!, $name: String!, $number: Int!) {
          repository(owner: $owner, name: $name) {
            issue(number: $number) {
              userContentEdits(first: 100) {     <-- hardcoded, no $after cursor
                nodes { editedAt editor { login } diff }
              }                                   <-- NO pageInfo { hasNextPage endCursor }
                                                  <-- NO totalCount
            }
          }
        }
   -> vulnhunter-agent/agent/_github_verify.py:422-436   (PullRequest variant, identical defect)

   Because `pageInfo`/`hasNextPage`/`totalCount` are not even SELECTED, the
   truncation is not merely unhandled — it is unobservable. A repo-wide grep for
   `pageInfo` / `hasNextPage` across vulnhunter-agent/ returns ZERO hits.

2. The response is materialized with no completeness assertion.
   -> vulnhunter-agent/agent/_github_verify.py:439-459   list_user_content_edits()
      Docstring (:455-458) states: "Bounded per CWE-400: userContentEdits(first:100)
      caps node count" — the cap is framed purely as a resource control. Its
      correctness consequence is not considered.

3. A SECOND, independent silent truncation compounds it.
   -> vulnhunter-agent/agent/_github_verify.py:514-521   per-node diff truncated at max_diff_bytes
   -> vulnhunter-agent/agent/_github_verify.py:523-531   accumulation `break`s once max_total_bytes is exceeded
      This `break` can drop nodes mid-list. Combined with newest-first ordering,
      an attacker who makes the recent edits large forces the break to fire early,
      truncating the list further — again with no signal to the caller.

4. PROPAGATION: the clipped list is treated as the complete history.
   -> vulnhunter-agent/agent/verify.py:517-525   edits = await list_user_content_edits(...)
   -> vulnhunter-agent/agent/verify.py:556-562   reconstruct_original(current_body, edits)

5. SINK CONSEQUENCE: the "oldest" is oldest only within the clipped window.
   -> vulnhunter-agent/agent/_body_reconstruct.py:75  sorted_edits = sorted(edits, key=lambda e: e["editedAt"])
   -> vulnhunter-agent/agent/_body_reconstruct.py:80  oldest = sorted_edits[0]
      Provably not the true oldest at >100 edits. The sort is over a window, not
      over the history.

6. IMPACT: published as the authoritative archival original.
   -> vulnhunter-agent/agent/verify_post.py:168   archival_body = _ARCHIVAL_HEADER + original_body
   -> vulnhunter-agent/agent/verify_post.py:170   await post_comment(...)
```

`list_user_content_edits` is called for every closed issue in a verify run, so
reachability is unconditional.

## 3. Distinct from VULN-008 (not a merge)

VULN-008 is *"the oldest node is trusted without checking its author."* VULN-009 is
*"the node believed to be oldest is not the oldest."* They have different sinks
(`_body_reconstruct.py:80` vs `_github_verify.py:410`) and disjoint fixes: an
editor-identity check does not detect a clipped window, and pagination does not
authenticate an editor. Fixing either one leaves the other fully exploitable —
which is why they are reported separately per the anti-merge rule.

## 4. Observable effect

Attacker-authored text is published under the operator's GitHub identity beneath
the `_ARCHIVAL_HEADER` assertion that it is *"the original ... reconstructed from
GitHub's edit history"*, when the true original was silently outside the fetched
window. The genuine original is never retrieved and never reported as
irretrievable — the failure mode is a confident wrong answer rather than an error.
`extract_markers(original)` at `verify.py:576` also runs against the wrong body,
so the finding ID and results-dir the verify run binds to are attacker-chosen.

---

**Exploit test:** [`exploit_tests/test_vuln_009.py`](../exploit_tests/test_vuln_009.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
