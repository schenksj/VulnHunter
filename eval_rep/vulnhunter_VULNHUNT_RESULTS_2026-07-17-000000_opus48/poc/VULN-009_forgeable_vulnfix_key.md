# VULN-009 — forgeable offline vulnfix-key suppresses legitimate findings

- Severity: Low — CWE-290 / CWE-345
- Sink: `issues.py dedup()` (unconditional in `post_issues`) consuming the
  `vulnfix-key` marker; `issues_extract.py:115-121 _compute_vulnfix_key`
- Entry point: low-priv insider who can apply the dedup label / craft a marker

## Static Data Flow Trace

```
1. KEY IS OFFLINE-COMPUTABLE: issues_extract.py:115-121
   raw = f"{location}|{cwe}|{root_cause}".encode()
   return hashlib.sha256(raw).hexdigest()[:16]
   -> plain SHA-256 prefix, NO HMAC / server secret. Anyone who knows (or guesses)
      location|cwe|root_cause reproduces the exact key.

2. FORGERY: attacker computes the key for a real finding they want hidden, then
   pre-creates/labels an issue carrying:
     <!-- vulnfix-key: <forged 16-hex> -->
   fetch_open_issues_with_label filters by LABEL ONLY (no author filter), so the
   forged issue is treated as an existing dedup record.

3. SINK: issues.py dedup() sees a matching key -> suppresses (does NOT post) the
   genuine finding on the next scan.

4. IMPACT: silent suppression of a real vulnerability finding (process-integrity /
   finding hiding). Requires label-write / issue-author access (low-priv insider).
```

## Fix
Bind the key with an HMAC over a server-held secret (or sign the marker) so it can't be
recomputed offline, AND filter dedup fetch by trusted bot author. Either alone raises the
bar; both together close it.
