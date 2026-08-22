# VULN-028 — Case-sensitive TLS deny-list lets `InsecureSkipVerify: true` be classified as "approved transport"

> **NOT EXECUTED.** This scan is READ-ONLY. No project code, no dependency
> install, and no exploit test was run. The trace below is static, derived
> from reading the production source at commit `8c2e20a`.

| | |
|---|---|
| **Severity** | Medium |
| **CWE** | CWE-295 (Improper Certificate Validation) — via CWE-184 (incomplete deny-list) |
| **Sink** | `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:319` |
| **Attacker** | AP-A via trust-M (repository content steering the fix-writing LLM) |
| **PoC file** | `poc/VULN-028.md` |
| **Test** | `exploit_tests/test_vuln_028.py` |

## The defect

```python
# crypto-trust-chain-checkers.py:305-320
TRANSPORT_APPROVED = [
    r"\bhttps://", r"\bgrpcs://", r"tls\.Config\{", r"SSLContext\(",
    r"ssl_context\s*=", r"verify=True", r"use_ssl=True",
]

TRANSPORT_DENIED = [
    r"\bhttp://(?!localhost|127\.0\.0\.1)",
    r"\bftp://",
    r"verify=False",
    r"insecure_skip_verify\s*:\s*true",      # <-- :319
]
```

`check_transport_encrypted` (`:323-333`) checks `TRANSPORT_DENIED` first, then
`TRANSPORT_APPROVED`, both with a bare `re.search` — **no `re.IGNORECASE`**.

Three concrete gaps, all in the same sink:

1. Go's real field name is `InsecureSkipVerify`, spelled **CamelCase**. The
   deny pattern is snake_case, so it never matches. Worse, the approve-list
   entry `tls\.Config\{` matches the *container* of that very setting.
2. `verify=False` is a whitespace-exact literal. `requests.get(u, verify = False)`
   and `verify =False` both evade it.
3. Python's other TLS-disabling spellings are absent from the deny-list
   entirely: `ssl._create_unverified_context()`, `ssl.CERT_NONE`,
   `check_hostname = False`.

## Concrete attacker payload

The fix diff the LLM produces for a "fix the TLS" finding (the payload is the
added line — attacker-steerable via repo content per the AP-A/trust-M chain):

```diff
--- a/client.go
+++ b/client.go
@@ -1,3 +1,7 @@
+func newClient() *http.Client {
+	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
+	return &http.Client{Transport: tr}
+}
```

Equivalent Python payload:

```diff
+resp = requests.get(url, verify = False)
+ctx = ssl._create_unverified_context()
```

## Source → sink trace

1. **ENTRY**: fix diff (unified diff text) reaches the checker.
   → `crypto-trust-chain-checkers.py:117-120  _read_diff(args.diff)` (`--diff -` reads stdin)
   → `:123-130  _added_lines(diff)` collects only `+`-prefixed lines
   → added text = `"\ttr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}"`

2. **DENY-LIST PASS (misses)**:
   → `:325  for pat in TRANSPORT_DENIED:` / `:326  re.search(pat, added)`
   - `r"\bhttp://(?!localhost|127\.0\.0\.1)"` — no `http://` literal in the payload → no match
   - `r"\bftp://"` → no match
   - `r"verify=False"` → no match (Go payload has no such token)
   - `r"insecure_skip_verify\s*:\s*true"` (**:319**) → **no match**: source says
     `InsecureSkipVerify`, pattern says `insecure_skip_verify`, and no
     `re.IGNORECASE` flag is passed at `:326`.
   Loop completes without returning `False`.

3. **APPROVE-LIST PASS (hits)**:
   → `:329-332  for pat in TRANSPORT_APPROVED: m = re.search(pat, added)`
   - `r"tls\.Config\{"` matches the literal `tls.Config{` in the payload.
   → returns `(True, "approved transport: tls.Config{")`

4. **PROPAGATION**:
   → `:347  result.transport_encrypted, result.transport_evidence = check_transport_encrypted(diff)`
   → sidecar `crypto_trust_chain.transport_encrypted = true`
   → `compute-completeness-tier.py:131-136` — the `mitigation.crypto_trust_chain_incomplete`
     signal is derived from these booleans; all four true ⇒ signal never fires
   → tier stays `FULL`
   → `run-gates.py:60` selects the FULL required-section set
   → `check-body-completeness.py:111` — no `## Residual Risk` section is required.

5. **IMPACT**: A remediation PR that ships with **certificate verification
   disabled** is mechanically attested as a complete (`FULL`) crypto fix,
   evidence string `approved transport: tls.Config{`, and is merged with no
   Residual Risk disclosure. Per the module docstring (`:9-11`) this checker is
   the *sole* mechanical control for transport security in the pipeline — there
   is no downstream re-check. The attacker's goal (get a
   MITM-able TLS configuration merged under a green "transport_encrypted" gate)
   is achieved.

## Why this is not merely a code smell

The deny-list is the security control. Its failure is not blocked downstream:
`compute-completeness-tier.py` consumes the boolean, it does not re-derive it.
The evidence string returned is affirmatively wrong — it names the container of
the insecure setting as proof of security.

## Related fail-open in the same module (same class, documented for the fix)

- `_weak_key_parameter` (`:198`) enumerates modulus sizes as a literal
  alternation `(512|768|1024|2048|3072|4096|8192)`; a non-listed weak size such
  as `1536` never trips `rsa_min_bits`.
- `check_key_source_approved` (`:266-283`) does **not** call `_strip_line_comment`
  (unlike `check_algorithm_approved`, which does at `:224`), so an approved
  key-source term appearing inside a code comment green-lights
  `key_source_approved`.

---

**Exploit test:** [`exploit_tests/test_vuln_028.py`](../exploit_tests/test_vuln_028.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
