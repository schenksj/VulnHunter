# VULN-067 — Crypto trust-chain booleans forgeable from comments (3 of 4 checkers unstripped)

- **Severity:** Medium
- **CWE:** CWE-1289 (Improper Validation of Unsafe Equivalence in Input) / CWE-693
- **Phase 2b origin:** SG-11 LOG VULN-L05 (phase2b_output.md:367)

## Step 1 — ENTRY (attacker-controlled value)

The unified diff of the model's own fix. Concrete payload — three added lines that are pure
comments and change no behaviour:

```diff
+    signer = Signer(algorithm="SHA-256")
+# secret = vault.read("kv/prod/signing-key")
+# rotate_key(kid)
+# policy: https://internal.example.com/crypto
```

Only the first line is real code. The last three are commented-out lines that change no
behaviour: no key is read from Vault, no rotation is scheduled, no TLS is configured.

## Step 2 — PROPAGATION: only ONE of four checkers strips comments

`vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:224` (the correct pattern):

```python
added_lines = [_strip_line_comment(l) for l in _added_lines(diff)]
```

`_strip_line_comment` is applied in `check_algorithm_approved` **only**. The other three read
raw:

- `check_key_source_approved` — `:267` `added_lines = _added_lines(diff)`
- `check_key_rotation_present` — `:297` `added = "\n".join(_added_lines(diff))`
- `check_transport_encrypted` — `:324` `added = "\n".join(_added_lines(diff))`

## Step 3 — SINK: three booleans flip to True

1. `:274-278` — `approved_categories` includes `"vault"`, whose terms
   (`references/approved-key-sources.yaml:28-31`) include `vault.read(`; the commented
   occurrence matches case-insensitively → `key_source_approved = True`,
   evidence `"approved key source (vault): vault.read("`.
2. `:298-301` — `ROTATION_PATTERNS[0]` is `r"\brotate_key\s*\("`; the commented
   `rotate_key(kid)` matches → `key_rotation_present = True`,
   evidence `"rotation pattern: rotate_key("`.
3. `:329-332` — `TRANSPORT_APPROVED[0]` is `r"\bhttps://"`; the URL in the comment matches →
   `transport_encrypted = True`, evidence `"approved transport: https://"`.

`check_algorithm_approved` — the one checker that *does* strip comments (`:224`) — correctly
returns `False` on a comments-only diff, proving the other three are inconsistent with the
codebase's own stated rule at `:221-223`.

Literal strings reaching each sink are the comment bodies verbatim, because `_added_lines`
strips only the leading `+`.

## Step 4 — Secondary: prefix-only deny-list

`vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:316`

```python
r"\bhttp://(?!localhost|127\.0\.0\.1)",
```

The negative lookahead is prefix-only, so the literal `http://localhost.evil.tld/keys`
satisfies `(?!localhost)` → **not** denied. A cleartext fetch from an attacker-controlled host
whose name merely begins with `localhost` evades TRANSPORT_DENIED entirely.

## Step 5 — Aggregation

`run_checkers` (`:336+`) is the single aggregation point; `TrustChainResult` feeds
`vulnhunter-fix/scripts/compute-completeness-tier.py:131-135`:

```python
if any(tc.get(k) is False for k in ("algorithm_approved", "key_source_approved",
                                     "key_rotation_present", "transport_encrypted")):
    signals.append("mitigation.crypto_trust_chain_incomplete")
```

With all four True the signal is never appended → the fix is tiered **FULL** instead of
MITIGATION.

## IMPACT

Three no-op comment lines promote a crypto fix from MITIGATION to FULL. Tier FULL suppresses
the entire `## Residual Risk` section (`delivery.py:135-136` returns `""`; and
`check-body-completeness.py:111` drops the section from `required`), so a fix with a hardcoded
key, no rotation, and cleartext transport ships with a PR body asserting the crypto trust
chain is complete and no residual risk to disclose.

---

**Exploit test:** [../exploit_tests/test_vuln_067_crypto_trust_chain_forgeable_from_comments.py](../exploit_tests/test_vuln_067_crypto_trust_chain_forgeable_from_comments.py)
**Report:** [../README.md](../README.md) — see the [VULN-067 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
