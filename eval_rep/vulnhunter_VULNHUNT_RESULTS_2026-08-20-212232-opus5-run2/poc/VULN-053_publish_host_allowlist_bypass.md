# VULN-053 — Publish-host allowlist bypassed by the `github.*` prefix glob

- **Severity:** High
- **CWE:** CWE-346 (Origin Validation Error) / CWE-807 (Reliance on Untrusted Inputs in a Security Decision)
- **Phase 2b origin:** SG-9 NAV VULN-004 (phase2b_output.md:335), duplicate of INJ VULN-A

## Step 1 — ENTRY (attacker-controlled input, literal value)

The attacker adds one line to a `vulnhunter`-labelled issue body:

```
Full report: https://github.attacker-controlled.net/evil/reports/blob/main/repo_VULNHUNT_RESULTS_2026-01-01-000000/README.md
```

The domain `github.attacker-controlled.net` is registered by the attacker; no
relationship to GitHub is required.

## Step 2 — PROPAGATION: host extraction

`prompts/parse_issues.md:374-386` strips the scheme, path and userinfo:

```bash
PUBLISH_HOST="${PUBLISH_REPO#*://}"     # github.attacker-controlled.net/evil/reports/...
PUBLISH_HOST="${PUBLISH_HOST%%/*}"      # github.attacker-controlled.net
PUBLISH_HOST="${PUBLISH_HOST#*@}"       # github.attacker-controlled.net
```

`PUBLISH_HOST` is now the literal string `github.attacker-controlled.net`.

## Step 3 — SINK: the allowlist `case` accepts it

`prompts/parse_issues.md:387-393`:

```bash
case "$PUBLISH_HOST" in
    github.com|*.github.com|github.*) ;;
    *)
        echo "ERROR: publish repo host '$PUBLISH_HOST' ... is not on the allowlist." >&2
        exit 1
        ;;
esac
```

`github.*` is a shell glob matching `github.` followed by **anything**, so
`github.attacker-controlled.net` hits the accept arm and falls through with no
error. The stated intent in the comment at `prompts/parse_issues.md:370-373`
("Allowlist the publish host to github.com and GitHub Enterprise installations
(github.<corp-domain>)") is *documented but not implemented*: the pattern the
comment describes would be `github.<corp-domain>` as a single label boundary,
which shell globs cannot express this way.

Control then reaches the sandbox-friendly `git clone` block immediately below
(`prompts/parse_issues.md:396-`), cloning
`https://github.attacker-controlled.net/evil/reports` and reading
`${REPORT_PATH_IN_REPO}/README.md` (`prompts/parse_issues.md:395`) as the
authoritative scan report.

## IMPACT

The attacker becomes the authoritative *report source* for the entire in-place
remediation run: every finding id, location, CWE, root cause, severity and
`vulnfix_key` consumed downstream is attacker-authored content fetched from an
attacker-controlled host. That directly feeds VULN-051 (attacker chooses the
dedup keys) and VULN-052 (attacker chooses the `Closes #N` set), and it lets the
attacker suppress real findings by simply omitting them from the report they serve.
Cloning an attacker-chosen repository also pulls arbitrary attacker content onto
the operator's filesystem inside the working directory.

---

**Exploit test:** [../exploit_tests/test_vuln_053_publish_host_allowlist_bypass.py](../exploit_tests/test_vuln_053_publish_host_allowlist_bypass.py)
**Report:** [../README.md](../README.md) — see the [VULN-053 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
