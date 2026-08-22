[VULN-002] Static PoC: Dedup vulnfix-key marker spoofing (CWE-290/345)

READ-ONLY AUDIT — static data flow trace, not executed.

Attack precondition: attacker has issue-write (triage-level) access to the
target repo — the partition threat model's repo-collaborator attacker.

1. ENTRY: Attacker computes the public key algorithm for a finding they want
   to suppress. The algorithm is published in source:
   -> agent/issues_extract.py:115-121
      raw = f"{location}|{cwe}|{root_cause}".encode()
      key = hashlib.sha256(raw).hexdigest()[:16]
   Attacker opens an issue whose body contains:
     <!-- vulnfix-key: <computed 16-hex> -->
   (Attacker learns (location,cwe,root_cause) from a prior scan cycle, a
   closed duplicate, or by guessing the obvious values for a known defect.)

2. PROPAGATION: Issues stage builds the dedup pool including the attacker's
   issue; author is never recorded:
   -> agent/issues_fetch.py:55-129   fetch_open_issues_with_label()
   -> agent/issues_fetch.py:170-183  _coerce() — no author field kept
   -> agent/issues_dedup.py:40       _KEY_RE scans ANY pool body
   -> agent/issues_dedup.py:103-115  _key_pass(): if f.vulnfix_key in by_key:
                                      matches[f.id] = by_key[f.vulnfix_key]
   -> agent/issues_dedup.py:356-359  key pass consumed before semantic pass.

3. SINK: The genuine finding is silently suppressed at post time:
   -> agent/issues.py:928-958  if f.id in duplicate_map: ... continue
   The skip is logged as a routine duplicate ("Skip VULN-NNN — duplicate of
   #N (via key)") — quiet suppression, no close/delete noise.

4. IMPACT: Persistent suppression of a real vulnerability's GitHub issue.
   Every future scan re-computes the same key, re-matches the attacker's
   marker issue, and re-skips — the finding never reaches the tracker.


---

**Exploit test**: [exploit_tests/test_vuln_002_dedup_marker_spoofing.py](../exploit_tests/test_vuln_002_dedup_marker_spoofing.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
