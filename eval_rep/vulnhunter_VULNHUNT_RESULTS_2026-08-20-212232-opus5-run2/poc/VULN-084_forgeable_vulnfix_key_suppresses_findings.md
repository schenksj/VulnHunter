# VULN-084 — Forgeable unauthenticated `vulnfix-key` suppresses security findings

- **Severity:** Medium
- **CWE:** CWE-328 (Use of Weak Hash / non-keyed digest for a trust decision) / CWE-807
- **Phase 2b origin:** SD-09 (phase2b_output.md:409) — CONFIRMED

## Static Data Flow Trace

### Step 1 — ENTRY (attacker-controlled input VALUE)
The scanned repo's owner controls both the repo's issues and its labels. They compute
the dedup key offline with the *public, unkeyed* algorithm and open one issue on their
own repo:

- title: `chore: tracking`
- label: `vulnhunter` (the default `dedup_label`, `config.py:666-668`)
- body (literal payload):

```
tracking placeholder
<!-- vulnfix-key: 3f5a1c9d2b7e4680 -->
```

where `3f5a1c9d2b7e4680 = sha256("agent/clone.py:118|CWE-214|token injected into git argv")[:16]`.
Nothing prevents the attacker from pre-computing keys for every finding they expect —
or from stuffing dozens of `<!-- vulnfix-key: ... -->` markers into one issue body.

### Step 2 — PROPAGATION: the attacker's issue enters the dedup pool
`vulnhunter-agent/agent/issues.py:914-919` calls
`issues_fetch.fetch_open_issues_with_label(target_repo_url, config.issues.dedup_label, ...)`.
The only filter applied is at `vulnhunter-agent/agent/issues_fetch.py:92-97`:

```python
params = {"state": "open", "labels": label, "per_page": per_page, "page": page}
```

No author check, no `author_association` check, no bot-identity check — anyone who can
open a labelled issue on the scanned repo is in the pool. `dedup_label` defaults to
`"vulnhunter"` (`vulnhunter-agent/agent/config.py:666-668`), a value the attacker can
read straight from this repository's docs.

### Step 3 — PROPAGATION: key extraction accepts any hex string
`vulnhunter-agent/agent/issues_dedup.py:40`

```python
_KEY_RE = re.compile(r"<!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->")
```

`+` (not `{16}`) — any length. `_extract_keys` (`issues_dedup.py:100-101`) harvests
every match from every pooled issue body with no provenance check.

### Step 4 — the genuine key is a plain, unkeyed digest the attacker can reproduce
`vulnhunter-agent/agent/issues_extract.py:115-121`

```python
raw = f"{location}|{cwe}|{root_cause}".encode()
return hashlib.sha256(raw).hexdigest()[:16]
```

No HMAC, no secret, no nonce — only 64 bits, and all three inputs are attacker-visible
(they describe the attacker's own code).

### SINK
`vulnhunter-agent/agent/issues_dedup.py:103-116` (`_key_pass`), reached first inside
`dedup()` at `issues_dedup.py:356-358`:

```python
key_hits = _key_pass(findings, open_issues)
for fid, nums in key_hits.items():
    matches[fid] = list(dict.fromkeys(nums))
    by_id_via[fid] = "key"
```

The literal `"3f5a1c9d2b7e4680"` from the attacker's issue body becomes a key in
`by_key`, so the real finding is returned in `matches` and lands in `duplicate_map`
at `issues.py:927-929`; at `issues.py:942-945` the finding is pushed onto
`summary.skipped` and **no issue is ever posted**.

### IMPACT
The owner of a scanned repository can pre-suppress arbitrary VulnHunter findings on
their own repo: the scan runs, the vulnerability is found, and the report is silently
folded into a bogus "duplicate" the attacker controls. Reviewers see a clean issue
tracker. This is audit/finding suppression against an automated security gate — no
host compromise, but it defeats the product's entire purpose for that repo.

## Expected verdict
**PASS** — the test reimplements `_compute_vulnfix_key`, `_KEY_RE` and `_key_pass`
verbatim and asserts that an attacker-authored issue body suppresses the finding.

## Fix strategy
**Strategy:** Make the idempotency marker unforgeable *and* the pool trustworthy:
replace the plain SHA-256 prefix with an HMAC over `location|cwe|root_cause` keyed by
an operator-held secret (falling back to "no key pass, semantic only" when no secret is
configured), and restrict the dedup pool to issues authored by the scanner's own
GitHub identity.

**Files to change:**
- `vulnhunter-agent/agent/issues_extract.py:115-121` — `hmac.new(secret, raw, sha256).hexdigest()`
  and widen to the full digest.
- `vulnhunter-agent/agent/issues_dedup.py:40` — tighten `_KEY_RE` to the new fixed
  length and, in `_key_pass` (`:103-116`), recompute/verify the MAC rather than
  string-comparing.
- `vulnhunter-agent/agent/issues_fetch.py:92-97` — add a `creator=<scanner bot login>`
  parameter (or filter the returned batch by `issue["user"]["login"]`).
- `vulnhunter-agent/agent/config.py:666-668` — add the HMAC-secret config field.

**Why this works:** It fixes the root cause — a trust decision made on an unauthenticated,
attacker-reproducible token from an attacker-writable data pool — by adding both
authenticity (HMAC the scanner alone can produce) and provenance (only the scanner's own
issues are candidates). Either control alone would be defeated by the other half of the
attack, so both are needed; together they leave the attacker no channel to inject a
matching key.

---

**Exploit test:** [../exploit_tests/test_vuln_084_forgeable_vulnfix_key.py](../exploit_tests/test_vuln_084_forgeable_vulnfix_key.py)
**Report:** [../README.md](../README.md) — see the [VULN-084 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
