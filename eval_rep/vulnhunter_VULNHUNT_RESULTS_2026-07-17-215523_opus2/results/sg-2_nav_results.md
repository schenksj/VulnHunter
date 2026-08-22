# Partition SG-2 — NAV Class Results

**Scope:** local CLI scan runner (`__main__` → `run_vulnhunt` → LLM scan → findings extraction).
No HTTP server, routes, sessions, cookies, CSRF surface, cross-principal resources, IDOR
identifiers, outbound identity/security-signal headers, or request-body DTOs with
authorization-restricted fields exist in the trace scope. `actor`/`app_id` on audit events
derive from `config.audit`, not from any assigned input. Therefore no NAV-class sink is
reachable by any assigned input. All flows terminate at LLM prompts or clone/command sinks
(INJ class).

## Dispositions

### A2 — CLI `repo_url` (`__main__.py:797,862`)
- **NO-MATCH (NAV).** Untrusted repo URL flows into `git clone` / normalization. No auth,
  IDOR, CSRF, mass-assignment, or identity-header sink. Not a resource ID scoped to a
  principal (single-user CLI; caller attacks their own clone).
- **CROSS-CLASS (A2, `__main__`/`clone.py` clone invocation, suspected class: INJ)** —
  argument/command-injection and SSRF surface belongs to INJ.

### A19 — git origin URL → `_normalize_repo_url`/`_repo_slug_from_url` (`runner.py:296-350`)
- **NO-MATCH (NAV).** Normalized origin URL/slug is embedded into the scan/extractor
  prompt and audit `repo_id`. Not an identity/security-signal header, not an authz
  decision, not a cross-principal resource ID. Regex normalization is shape-only but the
  sink is prompt text, not a NAV sink.
- **CROSS-CLASS (A19, `runner.py:656-702` scan prompt / `issues_extract.py:200-206`
  extractor prompt, suspected class: INJ)** — prompt-injection / data-to-instruction.

### A20 — `run_vulnhunt` args: `clone_dir` contents, `model_override`, `scan_id`, `read_only`, `enable_bash` (`runner.py:501-510`)
- **NO-MATCH (NAV).** Clone contents feed the LLM scan (INJ). Flags are operator-supplied,
  not attacker-controlled, and gate tool allow-listing — no authz boundary between
  principals. No NAV sink.
- **CROSS-CLASS (A20 clone contents, `runner.py:656-702` scan prompt, suspected class: INJ)**.

### A27 — extractor reads `results_dir/README.md` content (`issues_extract.py:198`)
- **NO-MATCH (NAV).** README content is embedded into the extractor prompt between plain
  `BEGIN/END REPORT` markers. No NAV sink.
- **CROSS-CLASS (A27, `issues_extract.py:200-206`, suspected class: INJ)** — weakest-framed
  prompt injection (per partition notes). Data-to-instruction.

### A28 — LLM output `raw_findings` → `Finding.*` (`issues_extract.py:273-288`)
- **NO-MATCH (NAV).** `_coerce_finding` maps LLM-produced JSON into a local `Finding`
  dataclass. Request Body Gate (CWE-915) N/A: `Finding` is an internal result record, not a
  request body deserialized across multiple endpoints, and no field is an authorization/
  role/ownership attribute crossing a principal boundary. No mass-assignment or parameter-
  pollution authz impact.
- **CROSS-CLASS (A28, `issues_extract.py:288` finding records, suspected class: INJ/LOG)** —
  attacker-shaped findings via prompt injection is an INJ/data-integrity concern.

## Summary
No NAV candidates. All assigned inputs: NO-MATCH for NAV, routed CROSS-CLASS to INJ.
