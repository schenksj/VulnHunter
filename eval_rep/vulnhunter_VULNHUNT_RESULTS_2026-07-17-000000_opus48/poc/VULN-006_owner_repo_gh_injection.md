# VULN-006 — URL-derived OWNER_REPO unvalidated into `gh` argv / API path

- Severity: Medium — CWE-88
- Sink: `vulnhunter-fix/scripts/clone_repo.sh:44` (`gh repo fork "$OWNER_REPO"`),
  `check_repo_access.sh:11,15` (`gh api repos/${OWNER_REPO}`)
- Entry point: attacker-supplied `REPO_URL` ($1)

## Static Data Flow Trace

```
1. ENTRY: clone_repo.sh invoked with REPO_URL = "--version"
   -> clone_repo.sh:27
      OWNER_REPO=$(echo "$REPO_URL" | sed -E 's|.*github\.com[:/]||; s|\.git$||; s|/tree/.*||')
      When the URL has no "github.com", sed leaves it unchanged:
      OWNER_REPO = "--version"   (no ^[\w.-]+/[\w.-]+$ validation)

2. SINK (option injection): clone_repo.sh:44
   gh repo fork "--version" --fork-name ... --clone=false
   gh parses --version as a flag. With crafted values (e.g. "-R", "--json"), the
   attacker steers gh's subcommand behavior.

   SINK (API path traversal): check_repo_access.sh:15
   gh api "repos/../../orgs/victim-org"   -> reaches an unintended API endpoint
   using the operator's gh token.

3. IMPACT: the operator's `gh` credential is aimed at attacker-chosen gh
   subcommands / API paths (bounded to gh, but crosses the intended repo scope).
```

## Fix
Validate OWNER_REPO against `^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$` and hard-fail otherwise;
pass it after `--`: `gh repo fork -- "$OWNER_REPO"` and never interpolate it into an
`api` path segment without the regex gate.
