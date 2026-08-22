# VULN-076 — Bundled venv dependencies installed with no integrity verification

- **Severity:** Medium
- **CWE:** CWE-494 (Download of Code Without Integrity Check)
- **Phase 2b origin:** SG-12 LOG VULN-L01 (phase2b_output.md:390)
- **Note:** same code path and same sinks as VULN-075 (`graphifyy` name control).
  This entry is the *general* form — the absence of any integrity control over
  **every** dependency the installer fetches, `jsonschema` included. Merge with
  VULN-075 when reporting.

## Static Data Flow Trace

### Step 1 — ENTRY (attacker-controlled input VALUE)
Any actor able to influence what the resolving index returns for
`jsonschema>=4.18` or `graphifyy>=0.8.14,<0.9.0` — a compromised mirror, a
`PIP_INDEX_URL`/`PIP_EXTRA_INDEX_URL` set in the installing user's environment
(pip honours both silently; the installer never overrides them), or a TLS-
terminating proxy. Concrete payload: an sdist `jsonschema-4.99.0.tar.gz` whose
`setup.py` writes `~/.ssh/authorized_keys`.

### Step 2 — PROPAGATION: no lockfile, no hashes anywhere in the tree
`install.sh:19` and `install.cmd:114` are the only dependency declarations
consumed at install time; both are version *ranges*. No `*.lock`,
`requirements.txt`, or `[tool.uv]`/`[tool.pip]` hash block governs them.

### Step 3 — PROPAGATION: venv is destroyed and rebuilt every run
`install.sh:54-57`
```sh
    local venv="$skill_dir/.venv"
    if [ -d "$venv" ]; then rm -rf "$venv"; fi
    "$py" -m venv "$venv"
```
so a previously-verified good tree is discarded and re-resolved on each install.

### Step 4 — SINK: install with only cosmetic flags
`install.sh:60`
```sh
    if ! "$venv/bin/pip" install --quiet --disable-pip-version-check "${VULNFIX_DEPS[@]}"; then
```
`install.cmd:122` — identical. `--quiet` and `--disable-pip-version-check`
control output verbosity only. Neither `--require-hashes` (which would make
pip refuse any unhashed requirement) nor an explicit `--index-url` is present,
so pip accepts whatever the ambient index configuration returns and executes
sdist build scripts.

### Step 5 — SINK: import of the unverified artifact
`install.sh:65-70` (`import jsonschema, graphify` under the skill bootstrap)
and `install.cmd:131` (`import jsonschema, graphify`).

## IMPACT
The install step provides no evidence that the code placed in the bundled venv
is the code the project intended. Any index-level substitution — malicious
mirror, environment-injected extra index, or MITM'd resolver — yields arbitrary
code execution as the installing user, and the installer will report
`bundled venv ready` (`install.sh:74`).

## Fix strategy

**Strategy.** Same root cause and same remediation as VULN-075 — a hash-pinned
lockfile installed with `--require-hashes` — extended to neutralize ambient pip
configuration so the installer's index choice cannot be overridden from outside.

**Files to change.**
- New `vulnhunter-fix/requirements.lock` with `--generate-hashes` output for the
  full transitive closure.
- `install.sh:60` and `install.cmd:122` — add `--require-hashes`,
  `--index-url https://pypi.org/simple`, `--only-binary :all:`, and install from
  `-r requirements.lock`.
- `install.sh:46-75` (`build_vulnfix_venv`) and the equivalent block in
  `install.cmd:107-138` — export `PIP_CONFIG_FILE=/dev/null` (Windows: `NUL`) and
  unset `PIP_INDEX_URL` / `PIP_EXTRA_INDEX_URL` for the duration of the install so
  the resolver cannot be redirected by the caller's environment.
- `install.sh:65-70` / `install.cmd:131` — leave the smoke test in place; it is now
  importing verified bytes.

**Why this works.** The finding is the absence of any authenticity evidence for the
installed bytes. A digest that the project controls, enforced by pip itself, is that
evidence, and it holds for every dependency rather than for one named package —
while clearing the ambient pip configuration removes the remaining channel by which
a different index could be substituted without touching the repo at all.

**Reporting note.** Merge with VULN-075: one lockfile change closes both.

---

**Exploit test:** [../exploit_tests/test_vuln_076_venv_deps_no_integrity_verification.py](../exploit_tests/test_vuln_076_venv_deps_no_integrity_verification.py)
**Report:** [../README.md](../README.md) — see the [VULN-076 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
