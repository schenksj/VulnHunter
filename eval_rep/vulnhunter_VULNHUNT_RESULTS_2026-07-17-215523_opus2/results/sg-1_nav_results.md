# Partition SG-1 — NAV Trace Results

Scope: CLI `--mode=scan <repo_url>` clone path. Threat model: no inbound auth,
single operator runs CLI; attacker controls the scanned repo URL and, post-clone,
`.git/config` origin URL (A19). Existing capability: "get operator to scan their repo."
NAV classes (CSRF/IDOR/auth-bypass/identity-spoof/confused-deputy/mass-assignment/
param-pollution) largely presuppose a web service with multiple principals; this is a
single-operator CLI, so most inputs have no NAV sink.

## Dispositions

### A1 — CLI positional `targets` (repo URL), `__main__.py:109-116`
**NO-MATCH.** Repo URL enters clone/token/slug flow only. No authz/IDOR/identity
sink in the NAV class group. (Injection/traversal aspects handled under A8/A19.)

### A2 — `repo_url = args.targets[0]`, `__main__.py:797,862`
**NO-MATCH.** Same value as A1, forwarded to `shallow_clone`. No NAV sink.

### A7 — `shallow_clone(repo_url, github_token, github_host, clone_base_dir)`, clone.py:56-64
**DESIGN-INTENT** (confused-deputy evaluated). Scan path (`__main__.py:902`) calls
`shallow_clone` with `allowed_token_path_prefixes=None` — intentional for the
operator-supplied TARGET repo (trusted; operator chose to scan it). `inject_token`
attaches the operator token ONLY when `parsed.hostname == github_host` (`_url.py:114`);
non-github hosts get no token. Token is sent to github.com over TLS as basic-auth and
is never disclosed to a repo owner, so a malicious `github.com/attacker/repo` target
gains no credential. Host allow-list guard holds (not absent/weaker). Path-prefix
scoping (`None`) is the documented, correct choice for this call site; the scoped
variant is exercised only by the verify-mode additional-repo clones (out of partition).

### A8 — `_derive_repo_name(repo_url)` → clone target path, clone.py:44-53,79-81
**CROSS-CLASS** (input A8, sink `clone.py:81` `target = base / _derive_repo_name(repo_url)`,
suspected class: INJ — path traversal / CWE-22).
Sanitizer `re.sub(r"[^A-Za-z0-9._-]", "_", last)` PRESERVES `.` and `-`. A URL whose
last path segment is `..` (e.g. `https://github.com/x/..`) yields repo name `".."`, so
`base / ".."` resolves to the clone base's parent. `/` is neutralized (→ `_`) so this is
single-level only and `git clone` into an existing non-empty dir fails, limiting impact,
but the file-path write sink is an INJ-class concern, not NAV. Handing off to INJ.

### A9 — `clone_at_commit(repo_url, commit)`, clone.py:170-208
**NO-MATCH** (NAV). `commit` is hex-validated (`_COMMIT_SHA_RE`, `clone.py:205`);
`repo_url` reuses the A7/A10 clone+token path. No authz/identity sink. (Verify-mode
entry; commit argv-injection guard confirmed present.)

### A10 — `inject_token` URL parse (host/username/path), `_url.py:80-119`
**SAFE.** Confused-deputy / token-leak guard verified in source: token injected only
when scheme is http/https (`:108`), no existing userinfo (`:110`), hostname present
(`:113`), `hostname.lower() == expected_host.lower()` (`:114`), and — when
`allowed_path_prefixes` is not None — path is under an authorized prefix (`:116-118`,
empty iterable denies all). A same-host attacker-chosen owner cannot receive the token
on the scoped call sites; non-matching hosts are returned unchanged. Guard holds as
documented (HARDENED).

### A19 — `git remote get-url origin` → `_normalize_repo_url`/`_repo_slug_from_url`, runner.py:296-350
**CROSS-CLASS** (input A19, primary sink `runner.py:211` repo_url interpolated into the
LLM scan prompt `_build_vulnhunt_prompt`, suspected class: LOG/INJ — prompt injection;
secondary sink `runner.py:571,578` `repo_slug` into audit event `build_scan_started`,
LOG — audit attribution).
Post-clone the attacker controls `.git/config` origin. `_normalize_repo_url` only
strips SSH/userinfo/`.git` and otherwise "falls through unchanged" (`runner.py:324-328`),
so an arbitrary origin string (including newlines / injected directives) flows verbatim
into the model prompt and into the audit `repo_slug`.
NAV angle considered: the audit `repo_slug` is a REPO identifier used for record
labeling, not a user/principal identity feeding a trust or authorization decision, and
there is no cross-principal boundary in this single-operator CLI — so this is not an
identity-spoofing / security-signal-spoofing NAV finding. The dominant risk is prompt/
audit-log injection → routed to LOG/INJ.

## Absent-input analysis
No security-critical validation in this partition is gated on the *presence* of an
input (no auth/session/CSRF/rate-limit inputs exist in the scan-clone path). No
Conditional Validation Bypass candidates.

## Authorization-helper coverage audit
The partition's functions are clone/URL utilities, not multi-handler request
controllers; there are no sibling handlers with divergent authz invocations. No
CWE-306/862 structural-absence candidate.

## Summary
No NAV-class CANDIDATE. A7 DESIGN-INTENT, A10 SAFE (guards verified present/effective).
A8 → CROSS-CLASS(INJ, path traversal). A19 → CROSS-CLASS(LOG/INJ, prompt+audit
injection). A1/A2/A9 NO-MATCH for NAV.
