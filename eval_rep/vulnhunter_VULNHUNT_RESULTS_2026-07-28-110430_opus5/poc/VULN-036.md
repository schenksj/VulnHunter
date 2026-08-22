# VULN-036 — Idempotency key derived from an unescaped `|` join of three attacker-influenced fields

> **NOT EXECUTED.** READ-ONLY scan. No code was run. Static trace only.

| | |
|---|---|
| **Severity** | Low |
| **CWE** | CWE-1023 (Incomplete Comparison with Missing Factors) / CWE-345 |
| **Sink** | `vulnhunter-fix/scripts/parse_results.py:42` |
| **Attacker** | AP-A / AP-B |
| **PoC file** | `poc/VULN-036.md` |
| **Test** | `exploit_tests/test_vuln_036.py` |

## The defect

```python
# parse_results.py:34-43
def compute_vulnfix_key(location: str, cwe: str, root_cause: str) -> str:
    raw = f"{location}|{primary_cwe(cwe)}|{root_cause}".encode()   # <-- :42
    return hashlib.sha256(raw).hexdigest()[:16]
```

Three variable-length, attacker-influenced fields are concatenated with a
separator character that is **not escaped out of, or excluded from, any of
them**. This is the textbook unambiguous-encoding failure: the mapping from
`(location, cwe, root_cause)` to `raw` is not injective, so distinct findings
collide on an identical key.

`primary_cwe` (`:21-31`) normalizes the middle field to `CWE-\d+`, which contains
no `|` — but the **first and third fields are wide open**:

- `location` — a repo-relative `path:line` string derived from a file the
  attacker committed (AP-A) or from an issue body (AP-B). POSIX filenames permit `|`.
- `root_cause` — free-form prose, LLM-authored from attacker-controlled repo
  content, passed through with **no normalization at all**
  (`references/idempotency-key-rule.md`: *"`root_cause` — passed through as-is;
  no normalization. Producers and consumers must feed byte-identical strings."*).

**Three producers share the format** and must all be fixed together
(`references/idempotency-key-rule.md:25`):
- `vulnhunter_fix/delivery.py:compute_idempotency_key` (`delivery.py:329-340`)
- `scripts/parse_results.py:compute_vulnfix_key` (`:34-43`)
- `scripts/issue_intake.py:compute_vulnfix_key`

## Concrete attacker payload — a deliberate collision

Because `raw` carries exactly two *structural* pipes but the fields may contain
arbitrarily many *data* pipes, any `raw` string with ≥ 3 pipes admits more than
one `(location, cwe, root_cause)` pre-image. Constructing a collision requires
no search — just reparse the target string at a different pipe.

**Finding A** — the real, unfixed vulnerability the attacker wants suppressed:
```
location   = "src/auth.py:42"
cwe        = "CWE-89"
root_cause = "unparameterized query|CWE-89|reintroduced"
```
⇒ `raw = b"src/auth.py:42|CWE-89|unparameterized query|CWE-89|reintroduced"`

**Finding B** — the trivial decoy the attacker gets delivered first, in a file
whose committed path contains `|`:
```
location   = "src/auth.py:42|CWE-89|unparameterized query"
cwe        = "CWE-89"
root_cause = "reintroduced"
```
⇒ `raw = b"src/auth.py:42|CWE-89|unparameterized query|CWE-89|reintroduced"`

**Byte-identical.** `sha256(raw).hexdigest()[:16]` is the same 16-hex string for
both, so B's delivered `<!-- vulnfix-key: ... -->` marker suppresses A.

**Minimal form** (no CWE needed on either side — `primary_cwe("n/a") == ""`
because `re.search` finds no `CWE-\d+`):
```
A: location="src/a.py:1",  cwe="n/a", root_cause="|CWE-89|rc"   ->  b"src/a.py:1|||CWE-89|rc"
B: location="src/a.py:1|", cwe="n/a", root_cause="CWE-89|rc"    ->  b"src/a.py:1|||CWE-89|rc"
```

A repository file literally named `a|` (legal on POSIX, and committable to git)
is all AP-A needs to reach form B; free-form `root_cause` prose beginning with
`|` is all that is needed for form A.

## Source → sink trace

1. **ENTRY**: attacker commits a file whose path contains `|`, or steers the
   LLM-authored `root_cause` prose to begin with `|` (AP-A), or posts an issue
   whose parsed location/root-cause carries `|` (AP-B).

2. **PROPAGATION**:
   → `parse_results.py:46-70  parse_summary_table(content)` extracts
     `location` / `cwe` / `root_cause` fields from the results report; the
     table regex at `:56-63` places no character restriction on those groups
   → `parse_results.py:34  compute_vulnfix_key(location, cwe, root_cause)`

3. **SINK**: `parse_results.py:42`
   → `raw = f"{location}|{primary_cwe(cwe)}|{root_cause}".encode()`
   → `:43  hashlib.sha256(raw).hexdigest()[:16]`
   → the two distinct findings above produce the **same 16-hex key**.

4. **IMPACT — the key is a suppression token**:
   The key is embedded as `<!-- vulnfix-key: <16 hex chars> -->` in every PR and
   issue body (`references/idempotency-key-rule.md:8-10`) and is the *sole*
   mechanism by which delivery decides a finding has already been handled.
   `scripts/check-idempotency.py` (Gate 4) verifies only that a marker is
   **present** and matches `[0-9a-f]{16}` — it never re-derives the key from the
   finding, so a collision is undetectable at the gate.

   Once a decoy finding is delivered under the colliding key, the real finding is
   classified as already-delivered: no PR is opened, no issue is filed, and
   delivery exits successfully. The suppression is **permanent and silent** —
   re-running the tool reproduces the same key and the same skip.

5. **SECONDARY IMPACT — cross-tool key confusion**: the marker is documented as
   correlating across `vulnhunter`, `verify`, and `vulnhunter-fix`
   (`idempotency-key-rule.md:25`). A collision therefore also mis-correlates a
   fix PR to the wrong upstream finding, so the wrong GitHub issue is commented
   and closed.

6. **ATTACKER GOAL ACHIEVED**: a real, unfixed vulnerability is marked
   already-delivered and never surfaces to the operator.

## Why this is not merely a code smell

The 16-hex truncation is not the weakness (a 64-bit birthday bound is not the
attack path here) — the **ambiguous encoding** is, and it yields collisions
constructively with no brute force. No downstream consumer re-derives or
disambiguates the key: Gate 4 checks marker *shape* only.

---

**Exploit test:** [`exploit_tests/test_vuln_036.py`](../exploit_tests/test_vuln_036.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
