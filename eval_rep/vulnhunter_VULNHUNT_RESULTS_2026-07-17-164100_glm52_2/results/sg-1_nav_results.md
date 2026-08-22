# Partition SG-1 — NAV Trace Results

**Agent**: NAV (class group: CSRF, IDOR, auth bypass, conditional validation bypass,
identity spoofing, confused deputy, security signal spoofing, mass assignment,
parameter pollution).
**Entry point**: `--mode=scan` via `vulnhunter-agent/agent/__main__.py:82` `_build_parser`.
PRODUCTION (no env gate).
**Threat model**: all-NONE app-layer auth (local CLI tool; operator trusted by virtue
of local execution; no per-repo ownership check; repo URL trusted). Attacker profile:
any party that supplies the repo URL / repo content to an (possibly unattended)
operator. Attacker controls: repo URL (#1), repo file content (#23), GitHub API
responses (#19, #25). Attacker does NOT control: agent GitHub tokens, configured
`destination_repo`, `--enable-bash`, tool allow-list.

---

## Dispositions

### Input #1 — CLI positional `args.targets[0]` (repo URL), `__main__.py:109`
Trust: local (attacker-controllable per threat model).

NAV-reachable sink: `inject_token` at `clone.py:98` (confused-deputy / token-scoping
surface). Traced:

- `__main__.py:902` `shallow_clone(repo_url, ...)` (no `allowed_token_path_prefixes`
  → defaults to `None` = no path restriction).
- `clone.py:98` `effective_url = inject_token(repo_url, github_token, github_host,
  allowed_path_prefixes=None)`.
- `_url.py:107-119`: (1) `if not token: return repo_url` — empty token ⇒ no rewrite;
  (2) scheme must be http/https; (3) `if parsed.username or parsed.password: return
  repo_url` — URLs already carrying userinfo are NOT rewritten (defeats
  `https://github.com:fake@evil.com/` confusion); (4) **host-match gate
  `_url.py:114` `parsed.hostname.lower() != expected_host.lower()`** — token
  attaches ONLY when the URL hostname string equals `config.github.host`
  (case-insensitive). `github.com.evil.com`, `evil.com`, IP literals, etc. all fail
  the equality ⇒ token never attached. The rewritten netloc is
  `x-access-token:<token>@<parsed.hostname>` — i.e. the token is sent to the
  GitHub host, not to an attacker host. Attacker cannot make `github.com` resolve
  to their server (no DNS control over github.com).
- Token scrubbed from the clone's `.git/config` post-clone at `clone.py:148`
  (`git remote set-url origin repo_url`); only a logged warning if scrub fails.

**SAFE (#1)** — confused-deputy token scoping at `_url.inject_token` is effective:
host-match (`_url.py:114-115`) + userinfo pre-check (`_url.py:110-111`) prevent
the agent's GitHub token from attaching to any non-`config.github.host` URL. The
token is only ever sent to GitHub's own host. Cloning an arbitrary repo the token
can already access is the threat-model baseline capability ("clone arbitrary
GitHub repo"), so no NEW capability is gained.

IDOR / missing-authz assessment (Resource ID Gate) for repo_url as resource
identifier: no per-caller ownership check exists, but per the all-NONE Missing
Auth Assessment this is **self-service initiation** — the operator IS the subject
scanning a repo with their own token. Not a CWE-306/639 finding. DESIGN-INTENT.

Cross-class sinks reached by #1 (reported for the INJ agent, not evaluated here):
- CROSS-CLASS (#1, `clone.py:118` `subprocess.run([git,"clone",...,"--",effective_url,target])`,
  suspected INJ / CWE-88 argv option injection).
- CROSS-CLASS (#1, `clone.py:88,126,133` `shutil.rmtree(target)` where
  `target = base / _derive_repo_name(repo_url)`, suspected INJ / CWE-22 path
  traversal; `_derive_repo_name` sanitizes via `re.sub(r"[^A-Za-z0-9._-]","_",...)`
  at `clone.py:52`).

---

### Input #5 — CLI flag `args.clone_dir`, `__main__.py:131`
Trust: local (operator).

Flows to `__main__.py:901` `clone_base = args.clone_dir or config.scan.clone_base_dir`
→ `shallow_clone(..., clone_base, ...)` → `clone.py:79`
`base = Path(clone_base_dir).expanduser().resolve()` → `base.mkdir` and
`target = base / _derive_repo_name(repo_url)`.

**NO-MATCH (#5)** — filesystem path, operator-controlled; does not reach any NAV-class
sink (no auth/identity/header/authorization-decision sink). (Path-traversal angle is
INJ-class and operator-supplied; `expanduser().resolve()` normalizes it.)

---

### Input #6 — CLI flag `args.re_clone`, `__main__.py:136`
Trust: local (operator).

Boolean flag. Gates the `shutil.rmtree(target)` branch at `clone.py:84-88` and the
fetch/checkout re-clone in verify mode.

**NO-MATCH (#6)** — boolean; reaches no NAV-class sink. (The rmtree it gates is
INJ/CWE-22, covered under #1.)

---

### Input #8 — CLI flag `args.issues_target_repo`, `__main__.py:197`
Trust: local (operator; explicitly NOT attacker-controlled per threat model).

Flows to `__main__.py:1052-1054`:
`target_repo_url = args.issues_target_repo or config.issues.target_repo or repo_url`
→ `issues.post_issues(..., target_repo_url=target_repo_url, ...)` →
`issues.py:932` `owner, name = parse_owner_repo(target_repo_url)` → GitHub Issues
API (`f"{api}/repos/{owner}/{name}/issues"`) authenticated via `BrokerTokenAuth`
(scan token from config, `_url`/`token_client.py:91`).

**DESIGN-INTENT (#8)** — operator-chosen repo where findings are filed; the operator
is the subject acting with their own scan token. Self-service initiation under the
all-NONE threat model → not a CWE-306/639 finding. `parse_owner_repo` yields path
segments into a fixed-host (`api_base(config.github.host)`) GitHub API URL; no SSRF
(host fixed) and no per-caller authz to bypass (operator is the principal). The
default branch (`or repo_url`) is covered under #1's self-service assessment.

---

### Input #11 — CLI flag `args.enable_bash`, `__main__.py:237`
Trust: local (operator; CLI-only, deliberately no config equivalent per
`__main__.py:243-247`).

Gates Bash inclusion in the scan-session tool allow-list (`runner.py:644` strips
Bash unless `--enable-bash`). Paired with `--read-only`/`--no-read-only`: enforced
at `__main__.py:1252-1265` (parser.error both directions) and re-asserted at
`__main__.py:847-858` (RuntimeError if the invariant is violated).

**NO-MATCH (#11)** — CLI-only capability toggle; not a NAV-class sink. The
pairing is fail-closed (parser.error / RuntimeError). See CVB audit below for the
absent-input behaviour of this gate.

---

### Input #12 — CLI flag `args.read_only`, `__main__.py:219`
Trust: local (operator).

`--read-only`/`--no-read-only` mutually-exclusive group. `effective_read_only` at
`__main__.py:846` (`True if args.read_only is None else args.read_only`) →
`run_vulnhunt(..., read_only=effective_read_only, ...)` → scan prompt suffix.
Paired with `--enable-bash` (see #11).

**NO-MATCH (#12)** — capability toggle; reaches no NAV sink. Fail-closed pairing.

---

### Input #19 — second-order GitHub API JSON `owner_type`, `publish.py:91,102,108`
Trust: second-order (GitHub API response).

`ensure_destination_repo` (`publish.py:60`) queries the GitHub REST API for the
**configured** `publish.destination_repo` owner (config-controlled, NOT
attacker-controlled): `publish.py:91` `GET /repos/{owner}/{name}`,
`:102` `GET /users/{owner}` → `owner_type = owner_resp.json().get("type")`
(`:108`). `owner_type` selects the create-branch:
- `:118` Organization → `POST /orgs/{owner}/repos`
- `:122-127` User → verifies `GET /user` login equals `owner`, else **refuses**
  (`PublishError "refusing to create repo in user namespace … the configured token
  does not authenticate as that user"`), then `POST /user/repos`.

**SAFE (#19)** — the owner is config-controlled; `owner_type` is GitHub's verifiable
response for that owner, not attacker-influenceable. The User-namespace branch
enforces the token's own login == owner before creating (`publish.py:122-127`) —
an explicit authorization check that prevents cross-user repo creation. No NAV
sink reached from an attacker-controlled source.

---

### Input #23 — second-order scanned repo file content, `runner.py:656`
Trust: second-order (attacker-controlled repo content).

Flows to `_build_vulnhunt_prompt(clone_dir, ...)` (`runner.py:656`) →
`ClaudeSDKClient(cwd=clone_dir)` (`runner.py:680-702`); the model reads repo files
inside the scan session. Bash is stripped from the tool allow-list unless
`--enable-bash` (`runner.py:644`).

**NO-MATCH (#23)** — reaches an LLM prompt-injection surface, not a NAV-class sink
(no auth/identity/authorization/header decision). This is a prompt-injection
concern (not INJ/NAV/LOG-class in the three-group split). No NAV disposition.

---

### Input #25 — second-order owner/name from URL, `_github.py:35` (`parse_owner_repo`)
Trust: second-order (derived from #1 repo URL, attacker-controllable).

`parse_owner_repo` (`_github.py:35-56`) splits the URL path into `(owner, name)`,
taking the first two non-empty path segments. Consumers:

- `publish.py:242` `source_owner, source_name = _parse_owner_repo(source_repo_url)`
  → **filesystem path segments** at `publish.py:327-338`
  (`rel_path = f"{source_owner}/{source_name}/..."`; `target = dest_clone /
  source_owner / source_name / ...`). Path-traversal surface (CWE-22) — see
  CROSS-CLASS below. (Note: `parse_owner_repo` does NOT sanitize `..`/`/` beyond
  path splitting; `shutil.copytree`/`rmtree` operate on the joined path.)
- `issues.py:294,932` and `_create_issue` (`:336`) — `owner, name` interpolated
  into `f"{api}/repos/{owner}/{name}/issues"` etc. Host is fixed
  (`api_base(config.github.host)`); owner/name are URL path segments into the
  GitHub API. The agent posts issues to the repo identified by owner/name using
  its scan token.

NAV assessment (Resource ID Gate) for owner/name as resource identifiers: no
per-caller ownership check. But the agent is the principal acting with its own
operator token (self-service; all-NONE threat model). The default issues target
falls back to `repo_url` (#1), which is design-intent (post findings on the
scanned repo). Per the Missing Auth Assessment this is self-service initiation →
not a CWE-306/639 finding. The threat-model baseline already grants "file issues
… with agent's token", so directing issue-posting at the scanned repo is not a new
capability. DESIGN-INTENT.

CROSS-CLASS (#25, `publish.py:327-338` `shutil.copytree`/`rmtree` on a path built
from `source_owner`/`source_name` derived from the attacker repo URL, suspected
INJ / CWE-22 path traversal — `parse_owner_repo` does not reject `..` segments).

---

## Absent-Input / Conditional Validation Bypass Audit

For each security-critical code block gated on input presence, verified the
missing/null path:

1. **`_url.inject_token` token presence** (`_url.py:104` `if not token: return
   repo_url`): omitting `github_token` ⇒ URL returned unmodified (no token
   attached). **Fails safe** (no credential leak). Host-match still applies on the
   token-present path.
2. **`_url.inject_token` `allowed_path_prefixes`** (`_url.py:116`): `None` (the
   scan-clone default) skips path-scoping, but **host-match at `_url.py:114`
   still enforces** — omitting path prefixes does not bypass the host-scoping
   defense that prevents token leakage. Not a CVB (no security check is skipped
   that would leak the token to a non-GitHub host).
3. **`_validate_modes` token presence** (`__main__.py:483-497`): missing
   `scan_token`/`reports_token` for the enabled stage raises `ValueError` →
   exit 64. **Fails closed.**
4. **`--enable-bash` / `--no-read-only` pairing** (`__main__.py:1252-1265` and
   re-asserted `:847-858`): omitting one of the pair ⇒ `parser.error` /
   `RuntimeError`. **Fails closed.**
5. **`ensure_destination_repo` token check** (`publish.py:72`): missing
   `reports_token` ⇒ `PublishError`. **Fails closed.**
6. **`_post_clean_scan_notice` token check** (`issues.py:618`): missing
   `scan_token` ⇒ `CleanScanOutcome(mode="skipped")`. Receipt not posted. **Fails
   closed** (skips, does not post without auth).

No Conditional Validation Bypass found. No companion-input pattern where credential
A is used unconditionally while validation of A only runs when companion B is
present (the scan flow resolves the token unconditionally via
`get_github_token("scan", config)` at use sites; there is no branch that uses a
token while only validating it conditionally on a second header/cookie).

---

## Authentication Branch Enumeration

`--mode=scan` has a single authentication path: the scan token resolved via
`get_github_token("scan", config)` (`token_client.py:55`), sourced either from
config (`[github].scan_token` / env) or the broker dir
(`[github].broker_token_dir` → `scan.json`). There is no multi-credential
branching (no query-param credential, no unverified-identity branch). The broker
file's `token` field is validated non-empty string (`token_client.py:108-111`).
No weaker-credential branch to enumerate.

Outbound credential analysis (confused deputy): all outbound GitHub calls
(clone, publish push, issues POST, label/list/dedup GETs) attach the agent's own
role token via `BrokerTokenAuth` (`token_client.py:90-93`) or `inject_token`.
**No user identity is forwarded through any channel** (no
`X-Authenticated-User`, `on-behalf-of`, identity-assertion, or session header
derived from request input). Per the NAV class rule, this would normally be a
confused-deputy concern — BUT here there is no separate "user" principal: the
agent IS the principal (local operator tool), and the downstream (GitHub) enforces
the token's own scopes. There is no relying downstream service that trusts the
agent to forward a user identity it failed to forward. Confused-deputy concern
does not apply to a single-principal local tool.

---

## MANDATORY Post-Trace Audit: Authorization Helper Coverage

SG-1 has no HTTP controller/handler module with sibling routes carrying auth
decorators or role guards. The "entry points" are CLI modes dispatched in
`__main__.main()` (`__main__.py:1219-1298`). There is no per-request
authentication/authorization helper layer (`Can*`/`Has*Permission`/`check*Access`/
`require*Role`/`authorize*`) because the tool is a local CLI with all-NONE app-layer
auth — the operator is trusted by virtue of local execution. The structural-absence
check (sibling handlers where some invoke auth helpers and others do not) therefore
has no surface to compare; no CWE-862 gap is emitted. URL path conventions are
irrelevant (no `/protected/` or `/internal/` route mounting).

Grep confirmed the only dynamic outbound header is
`token_client.py:92` `request.headers["Authorization"] = f"Bearer {token}"` where
`token` is resolved from config/broker (operator-controlled), NOT from any attacker
input. No attacker-controlled value is copied into an outbound identity or
security-signal header ⇒ no identity-spoofing / security-signal-spoofing sink.

---

## Summary Table

| # | Disposition | Sink / Reason |
|---|---|---|
| 1 | SAFE (NAV) + CROSS-CLASS (INJ) ×2 | `inject_token` host-match effective (`_url.py:114`); clone+rmtree are INJ class |
| 5 | NO-MATCH | filesystem path, no NAV sink |
| 6 | NO-MATCH | boolean toggle, no NAV sink |
| 8 | DESIGN-INTENT | operator-chosen issues target; self-service (all-NONE) |
| 11 | NO-MATCH | CLI capability toggle; fail-closed pairing |
| 12 | NO-MATCH | CLI capability toggle; fail-closed pairing |
| 19 | SAFE | owner is config-controlled; User-namespace login check enforced (`publish.py:122-127`) |
| 23 | NO-MATCH | LLM prompt-injection surface, not a NAV sink |
| 25 | DESIGN-INTENT + CROSS-CLASS (INJ) | self-service (all-NONE); publish path-segments are CWE-22 (INJ) |

**No NAV CANDIDATEs emitted.** The codebase is a local CLI tool with all-NONE
app-layer auth (operator-as-principal, self-service). Token scoping
(`_url.inject_token`) is effectively defended by host-match + userinfo pre-check.
No request bodies / DTOs (no mass assignment surface), no HTTP server (no CSRF
surface), no session management, no per-request auth helpers to bypass, no
attacker-controlled outbound identity/security-signal headers, and all
security-critical input-presence gates fail closed (no CVB). Cross-class flows
(subprocess argv CWE-88, path-traversal CWE-22, prompt injection) are reported
above for the INJ/LOG agents.
