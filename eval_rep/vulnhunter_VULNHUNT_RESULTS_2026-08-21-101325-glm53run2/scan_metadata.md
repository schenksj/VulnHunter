# VulnHunter Scan Metadata

- **Scan target:** /Users/schenksj/tmp/x/hunting/vulnhunter
- **Repository URL:** https://github.com/capitalone/vulnhunter
- **Branch:** main [82153a0]
- **Scan mode:** Read-only (static analysis; exploit tests written but not executed)
- **Scan started:** 2026-08-21 10:13:25 EDT (timestamp supplied by user — Bash unavailable this session)
- **Skill phases:** /Users/schenksj/.claude/skills/vulnhunt/phases/

## Directory layout

- `phase1_output.md` — recon output (partition table + input inventory)
- `partitions/` — per-partition dispatch data (`sg-{N}_data.md`)
- `results/` — Phase 2 trace-agent result files
- `phase2b_output.md` — verified findings
- `poc/` — proof-of-concept artifacts (not executed in read-only mode)
- `exploit_tests/` — exploit tests (written, not run)
- `phase3_output.md`, `phase3d_output.md` — phase summaries
- `README.md` — final report (Phase 4)
