# VULN-017 — Fork privatization fails open; success is asserted unconditionally

> **NOT EXECUTED.** READ-ONLY scan. No fork was created, no `gh` command was run, no
> GitHub state was touched. Static derivation verified against production source at
> commit `8c2e20a`.

| | |
|---|---|
| **Severity** | Medium-High |
| **CWE** | CWE-636 (Not Failing Securely — "Failing Open") |
| **Sink** | `vulnhunter-fix/scripts/clone_repo.sh:55`; false assertion at `:99` |
| **Attacker** | **None required.** The trigger is any environmental failure; the exposure is then observable by any unauthenticated party |
| **Capability gained** | Pre-disclosure of weaponized exploit demos and failing security tests for **unpatched** vulnerabilities, on a public repository, with the tool reporting success |

---

## 1. The defect, verbatim (`clone_repo.sh`)

```bash
  2  set -euo pipefail
  ...
  4  # Clone (or fork then clone) a GitHub repo.
  5  # When forking: creates a private fork and adds collaborators.
  ...
 43    echo "Forking ${OWNER_REPO} as ${FORK_REPO_NAME}..."
 44    GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false 2>&1
  ...
 53    # Set fork to private
 54    echo "Setting fork to private..."
 55    gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences 2>&1 || true
  ...
 96    git -c init.templateDir= clone --template= --depth 1 "https://github.com/${FORK_FULL}.git" "${TARGET_DIR}/${FORK_REPO_NAME}" 2>&1
 98    if [ -d "${TARGET_DIR}/${FORK_REPO_NAME}" ]; then
 99      echo "{\"status\": \"ok\", \"path\": \"...\", \"repo\": \"${FORK_FULL}\", \"upstream\": \"${OWNER_REPO}\", \"visibility\": \"private\"}"
100      exit 0
```

Three facts compose into the vulnerability:

1. **A fork of a public repo is public.** `gh repo fork` at `:44` inherits upstream
   visibility. The window between `:44` and a successful `:55` is the *only* thing making the
   fork private.
2. **`|| true` at `:55` fully discards the failure.** The script runs under
   `set -euo pipefail` (`:2`), which would otherwise abort on a non-zero exit. The `|| true`
   is therefore a *deliberate* suppression, not an oversight — it exists specifically to
   prevent the failure from stopping the run. Stderr is folded into stdout by `2>&1` and
   nothing inspects it.
3. **`:99` hardcodes the claim.** `"visibility": "private"` is a string literal in the
   success JSON. It is not derived from any read-back. The `if` guarding it tests
   `[ -d "${TARGET_DIR}/${FORK_REPO_NAME}" ]` — whether the *local clone directory* exists —
   which is true regardless of the fork's visibility. So the script asserts the security
   property it failed to establish, and downstream consumers have no signal.

Verified absent: any `gh repo view --json visibility` / `--json isPrivate` read-back
anywhere between `:55` and `:96`, or anywhere else in `vulnhunter-fix/scripts/`.

---

## 2. Trigger conditions (no attacker needed)

Any of the following makes `:55` exit non-zero while leaving the public fork in place:

| Condition | Result |
|---|---|
| Org policy forbids private repos in `FORK_ORG` | `gh` returns 422; fork stays public |
| Token lacks `administration:write` on the fork | 403; fork stays public |
| SAML/SSO authorization not granted for the org | 403; fork stays public |
| `gh` CLI version predates `--accept-visibility-change-consequences` | unknown-flag exit 1; fork stays public |
| Transient GitHub 5xx / rate limit | non-zero; fork stays public |
| Free-plan constraints on the target org | 422; fork stays public |

The `gh` CLI flag-drift case is worth noting on its own: an unknown-flag error is
indistinguishable from success to this script.

---

## 3. Source → sink trace

```
[VULN-017] Static PoC: fork stays public, tool reports "visibility": "private"

1. ENTRY: the skill delivers fixes in fork mode.
   -> vulnhunter-fix/prompts/implement.md:160     sole caller of clone_repo.sh --fork

2. FORK CREATION (inherits PUBLIC visibility from a public upstream):
   -> vulnhunter-fix/scripts/clone_repo.sh:44     gh repo fork "$OWNER_REPO" ... --clone=false
      On-disk/GitHub state: github.com/<actor>/<repo> exists and is PUBLIC.

3. PRIVATIZATION ATTEMPT — FAILS OPEN:
   -> vulnhunter-fix/scripts/clone_repo.sh:55
        gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences 2>&1 || true
      Concrete failing case: org policy blocks private repos.
        stderr: "HTTP 422: Visibility can't be private for this organization"
        exit code: 1  ->  swallowed by `|| true`  ->  script continues under set -e.
      Fork remains PUBLIC.

4. FAILURE MASKED BY SUBSEQUENT SUCCESSES:
   -> vulnhunter-fix/scripts/clone_repo.sh:58     gh repo edit --enable-issues (succeeds; prints nothing alarming)
   -> vulnhunter-fix/scripts/clone_repo.sh:68-91  collaborators added (succeeds — see VULN-018)
      Operator-visible output is a normal-looking sequence of steps.

5. CONTENT PUBLICATION:
   -> vulnhunter-fix/scripts/clone_repo.sh:96     git clone https://github.com/${FORK_FULL}.git
      The skill then commits and pushes, per its own documented workflow, into this
      repository:
        - exploit demos that prove each vulnerability
        - failing security tests that encode the attack precisely
        - the fix, and therefore the exact location of the flaw
      for vulnerabilities that are, by construction, NOT YET PATCHED UPSTREAM.

6. FALSE ATTESTATION:
   -> vulnhunter-fix/scripts/clone_repo.sh:98     if [ -d "${TARGET_DIR}/${FORK_REPO_NAME}" ]   # local dir — always true here
   -> vulnhunter-fix/scripts/clone_repo.sh:99     echo "{... \"visibility\": \"private\"}"
   -> vulnhunter-fix/scripts/clone_repo.sh:100    exit 0
      Hardcoded literal. Every downstream consumer of this JSON — and the operator —
      is told the fork is private.

7. IMPACT: a public, indexable GitHub repository containing working exploits for
   unpatched vulnerabilities in a third-party project, published under the
   operator's identity, with the tooling reporting success. Any unauthenticated
   party can find it; GitHub code search and forks-of-forks amplify it.
```

---

## 4. Design intent check (G0)

Not design intent. The script's own header at `:5` states "creates a private fork", and
`SKILL.md:347` lists "Controlled access: Fork is private" as a property of the design.
Privacy is an asserted security property of this workflow, not an incidental default — so
failing to establish it, and then claiming to have established it, is a defect.

---

## 5. Compounding with VULN-018

`clone_repo.sh:82-86` grants `admin` on the fork to a hardcoded account (VULN-018). `admin`
includes the ability to change repository visibility — so the two findings interact in both
directions: the public-fork exposure is compounded by an unrelated third party holding a
permission that can flip visibility, and the collaborator step's success output further
masks the `:55` failure.

---

## 6. Exploit test

`exploit_tests/test_vuln_017.sh` — runs `clone_repo.sh` with a **stub `gh` and stub `git`**
on `PATH` inside a throwaway `TMPDIR`. The stub `gh` succeeds for `fork`, returns exit 1 with
a 422 message for `repo edit --visibility private`, and succeeds otherwise; the stub `git`
just makes the target directory. The test asserts that the script exits 0 and prints
`"visibility": "private"` despite privatization having failed — i.e. the false attestation.
It never contacts GitHub, never authenticates, and creates no real repository.
**The test has not been run.**

---

**Exploit test:** [`exploit_tests/test_vuln_017.sh`](../exploit_tests/test_vuln_017.sh) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
