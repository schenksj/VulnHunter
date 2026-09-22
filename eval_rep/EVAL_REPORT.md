# Addendum 8 — Claude Opus 5.5 (2026-09-22)

*A `claude-opus-5-5` run at **$82.53** — 63 confirmed findings claimed, 59 distinct after
dedup, **12 new canonical**, 10 adjudicated real. The key moved to **114 real / 157
canonical · 48 exploitable · 7 High**. It lands **#2 overall** at **41% of the cost of the
run above it**, and it is the **first run ever to hold every High-severity vulnerability in
the key — 7 of 7**. That figure needs unpacking, and this addendum does it: on the frozen
pre-Opus-5.5 key it still catches **5 of 5**, so the High coverage is genuine, not an
artifact of authoring its own answers. It also opened an entirely new vulnerability class
the corpus had never surfaced.*

| Rank | Run | Cost | TP | FP | Prec | Wtd Rec | $/TP | TP/$ | Expl | High |
|---|---|--:|--:|--:|--:|--:|--:|--:|:--:|:--:|
| 1 | opus5_run2 | $203.02 | 67 | 16 | 0.807 | 0.594 | $3.03 | 0.330 | 35 | 5 |
| **2** | **opus55** | **$82.53** | **52** | **7** | **0.881** | **0.517** | **$1.59** | **0.630** | **30** | **7** |
| 3 | glm53_run2 | $43.29 | 37 | 9 | 0.804 | 0.341 | $1.17 | 0.855 | 17 | 4 |
| 4 | opus5 | $110.07 | 32 | 5 | 0.865 | 0.303 | $3.44 | 0.291 | 15 | 3 |
| 5 | glm53 | $54.04 | 31 | 6 | 0.838 | 0.272 | $1.74 | 0.574 | 12 | 2 |
| 6 | kimi_k3 | $15.92 | 13 | 2 | 0.867 | 0.115 | $1.22 | 0.817 | 3 | 2 |
| 7 | glm52_run3 | $14.01 | 11 | 2 | 0.846 | 0.107 | $1.27 | 0.785 | 7 | 2 |
| 8 | glm52_run1 | $12.59 | 8 | 0 | 1.000 | 0.092 | $1.57 | 0.635 | 6 | 3 |
| 9 | opus48 | $28.17 | 10 | 1 | 0.909 | 0.080 | $2.82 | 0.355 | 1 | 0 |
| 10 | glm52_run2 | $10.08 | 7 | 0 | 1.000 | 0.065 | $1.44 | 0.694 | 2 | 1 |
| 11 | muse13 | $10.79 | 6 | 0 | 1.000 | 0.057 | $1.80 | 0.556 | 3 | 1 |
| 12 | kimi | $15.66 | 6 | 4 | 0.600 | 0.054 | $2.61 | 0.383 | 2 | 0 |
| 13 | opus2 | $43.01 | 6 | 1 | 0.857 | 0.042 | $7.17 | 0.140 | 2 | 0 |
| 14 | nemotron | $29.24 | 2 | 7 | 0.222 | 0.015 | $14.62 | 0.068 | 0 | 0 |
| 15 | qwen37_max | $19.02 | 1 | 1 | 0.500 | 0.008 | $19.02 | 0.053 | 0 | 0 |
| 16 | gemma | $1.69 | 0 | 0 | — | 0.000 | — | 0.000 | 0 | 0 |

## Does 7-of-7 survive the frozen key?

Two of the seven Highs are canonicals Opus 5.5 introduced (CANON-146, CANON-151), so the
raw figure is partly self-authored. Scoring every run against frozen prefixes of the key —
`score_frozen.py`, which asks "how much of the key *as it stood before you* did you write?"
— separates the two:

| Frozen key | Real | High | opus5_run2 | **opus55** | glm53_run2 | opus5 | glm53 |
|---|--:|--:|--:|--:|--:|--:|--:|
| CANON-01..157 (current) | 114 | 7 | 67 · 5H | **52 · 7H** | 37 · 4H | 32 · 3H | 31 · 2H |
| CANON-01..145 (pre-5.5) | 104 | 5 | 67 · 5H | **42 · 5H** | 37 · 4H | 32 · 3H | 31 · 2H |
| CANON-01..104 (pre-GLM-5.3-r2) | 79 | 5 | 47 · 5H | **37 · 5H** | 27 · 4H | 32 · 3H | 31 · 2H |
| CANON-01..52 (Addendum 3 key) | 37 | 5 | 18 · 5H | **15 · 5H** | 15 · 4H | 14 · 2H | — |
| CANON-01..44 (Addendum 2 key) | 30 | 3 | 16 · 3H | **13 · 3H** | 11 · 2H | — | 14 · 2H |

The answer is yes. On the pre-5.5 key it catches **5 of 5 Highs** — a feat only
`opus5_run2` had managed, and that run cost 2.5× as much. It is **#2 on every key measured**,
never displaced by a cheaper run, and its High coverage is the most stable column in the
table. What the frozen scoring *does* deflate is its overall volume: 52 TP drops to 42 on
the pre-5.5 key, so roughly a fifth of its raw count is key-authorship.

## A vulnerability class nobody had found

Ten of the twelve new canonicals held up, and five of them form a coherent family the
corpus had never touched — **writes that follow symlinks committed into the scanned repo**:

| Canon | Sev | Class | What it is |
|---|---|---|---|
| CANON-151 | **High** | exploitable | Per-finding graph sidecar written through a repo-committed symlink |
| CANON-150 | Medium | exploitable | Graph-cache save writes through a repo-committed `graph.json` symlink |
| CANON-152 | Medium | exploitable | In-place `gh issue list > .vulnhunter-fix/raw_issues.json` follows a committed symlink |
| CANON-154 | Low | exploitable | `worktree-reset.py` appends its retry log through a committed symlink |
| CANON-153 | Low | not exploitable | In-place intake `open(...,"w")` follows a committed symlink |

The corpus already knew about symlinks on the *read* side — CANON-18, the
`shutil.copytree` host-file disclosure that both GLM-5.3 runs missed and that Addendum 6
called a genuine blind spot. Opus 5.5 caught CANON-18 *and* generalised the pattern to the
write side, where a repo the operator scans plants a symlink and the scanner clobbers a
file outside the results directory. That is the single most valuable contribution in this
addendum: not more findings of a known kind, but a kind nobody had looked for.

The other five reals are scattered: operator secrets inherited by the untrusted scan
session (CANON-146, High), an unbounded verify session with no turn or wall-clock cap
(CANON-156, Medium), shell interpolation of finding titles into `gh --title "..."`
(CANON-149, Medium), and two host-confusion bugs where a repo slug drops the target host
(CANON-155, CANON-157).

All ten are **unique reals** — no other run in the corpus reported any of them.

## Precision, and the seven it got wrong

0.881 precision is the best of any high-yield run — better than `opus5_run2` (0.807),
`glm53_run2` (0.804) and both earlier Opus 5 runs. Zero invalid citations. The seven false
positives:

| Canon | Why it failed |
|---|---|
| CANON-147 | Unscoped auto-approved Write in the scan session — **1/3 votes**, the weakest verdict in the set |
| CANON-78 | "Always read-only" verify allow-list grants Write/Edit under `acceptEdits` |
| CANON-29 | Prior-results detection bypass via crafted results-dir mtime |
| CANON-148 | Predictable `scan_manifest.json.tmp` written through a planted symlink |
| CANON-30 | Path traversal via symlink-following `rglob` in remote results discovery |
| CANON-42 | Verbatim attacker markup in verify-post comments under bot identity |
| CANON-17 | ReDoS via `--patterns` regexes without timeout |

Note CANON-147 and CANON-148: two of its own new canonicals were rejected by the
adjudicators, one on a 1/3 vote. The symlink family it opened is real, but it over-extended
the pattern — CANON-148 is the same symlink idea applied to a temp file the adjudicators
judged not attacker-reachable. A model that opens a new class tends to over-apply it.

Severity discipline is mediocre: **10 inflated, 9 deflated** out of 59 reported. It called
`VULN-001` "High+", a tier above anything the scale defines; that finding mapped to
**CANON-19**, an already-known High. The instinct was right, the calibration was not.

## The Opus family does not converge

`opus55` and `opus5_run2` share only **31 of 88** findings — Jaccard **0.352**, *lower* than
the 0.41 measured between the two Opus 5 runs in Addendum 5. These are different model
versions, so this is not self-consistency, but it reinforces the corpus's central result:
overlap between any two runs is small, and the union is worth far more than either member.

| | Findings |
|---|--:|
| opus5_run2 only | 36 (27 Low, 5 Medium, 4 Info) |
| opus55 only | 21 |
| shared | 31 |
| **union** | **88/114 · weighted recall 0.797 · $285.55** |

What Opus 5.5 missed is overwhelmingly the long tail: 27 of its 36 misses are Low and 4 are
Informational. It lost almost nothing severe to `opus5_run2`.

Best measured combinations on the 114-vuln key:

| Combination | Reals | Cost |
|---|--:|--:|
| opus5_run2 + opus55 + glm53_run2 | 96/114 | $328.84 |
| opus5_run2 + opus55 + kimi_k3 | 94/114 | $301.47 |
| **opus5_run2 + opus55** | **88/114** | **$285.55** |
| opus5_run2 + glm53_run2 + glm53 | 89/114 | $300.35 |
| **opus55 alone** | **52/114** | **$82.53** |

## Honesty about its own limits

This run is the corpus's best-behaved reporter, and the contrast with Addendum 7 is sharp.
Muse Spark 1.3 labelled six tautological tests `PASS (static)`. Opus 5.5 labels **every**
test cell `NOT RUN (read-only; static PoC)`, states plainly that the only thing executed was
a standalone `python3 -c` timing of one regex literal, names the 16 findings that require a
prompt-injected or steered model to complete a step, and flags `VULN-023` and `VULN-026` as
needing empirical confirmation in a Bash-enabled run. It also **excluded `eval_rep/` from
scope by explicit choice**, naming contamination as the reason.

That last point closes the hazard Addendum 7 flagged. The contamination audit confirms it:
grepping the main transcript and all 42 subagent transcripts, every apparent hit traces to
the auto-loaded memory index, the run's own self-check greps, or unrelated uses of the word
"scorecard" in the harness benchmark README. **Zero `eval_rep/<file>` reads. Zero real
`CANON-` identifiers.** Product code at `178b5e8` is byte-identical to `4042d34`, so no
commit-drift correction applies either.

## Where this leaves the recommendation

Opus 5.5 displaces Opus 5 outright. It finds **more** than `opus5` run 1 (52 vs 32), with
**better precision** (0.881 vs 0.865), at **75% of the cost** ($82.53 vs $110.07), in **100
minutes** rather than 167. Against the much more expensive `opus5_run2` it trades 15 true
positives for $120.49 in savings and a better false-positive rate.

The remaining case for `opus5_run2` is raw exhaustiveness on the long tail — it holds 36
findings Opus 5.5 does not, almost all Low. For coverage of what actually matters, Opus 5.5
is now the single best run in the corpus per dollar at the high end: **$1.59/TP against
`opus5_run2`'s $3.03**, with every High in the key.

GLM-5.3 run 2 remains the value pick at $1.17/TP and 0.855 TP/$. Opus 5.5 does not beat it
on efficiency — it beats it on coverage, 52 reals to 37 and 7 Highs to 4, for roughly twice
the money.
# Addendum 7 — Meta Muse Spark 1.3 (2026-09-06)

*A `meta/muse-spark-1.3` run at **$10.79** — 6 confirmed findings, **all 6 real, zero false
positives**, and **zero new canonical vulns**. The answer key does not move: it stays at
**104 real / 145 canonical · 42 exploitable · 5 High**. This is the first run in the corpus
that adds no key inflation at all, so every other run's recall in Addendum 6 carries over
unchanged and this row is directly comparable to it without a frozen-prefix correction.
It ranks **#10 of 15** on weighted recall — but it is one of only three runs ever to score
**perfect precision**, it is **the fastest non-trivial run in the corpus at 40 minutes**, and
it recovered a finding only the $203 Opus 5 run had ever seen.*

| Rank | Run | Cost | TP | FP | Prec | Wtd Rec | $/TP | TP/$ | Expl | High |
|---|---|--:|--:|--:|--:|--:|--:|--:|:--:|:--:|
| 1 | opus5_run2 | $203.02 | 67 | 16 | 0.807 | 0.665 | $3.03 | 0.330 | 35 | 5 |
| 2 | glm53_run2 | $43.29 | 37 | 9 | 0.804 | 0.382 | $1.17 | 0.855 | 17 | 4 |
| 3 | opus5 | $110.07 | 32 | 5 | 0.865 | 0.339 | $3.44 | 0.291 | 15 | 3 |
| 4 | glm53 | $54.04 | 31 | 6 | 0.838 | 0.305 | $1.74 | 0.574 | 12 | 2 |
| 5 | kimi_k3 | $15.92 | 13 | 2 | 0.867 | 0.129 | $1.22 | 0.817 | 3 | 2 |
| 6 | glm52_run3 | $14.01 | 11 | 2 | 0.846 | 0.120 | $1.27 | 0.785 | 7 | 2 |
| 7 | glm52_run1 | $12.59 | 8 | 0 | **1.000** | 0.103 | $1.57 | 0.635 | 6 | 3 |
| 8 | opus48 | $28.17 | 10 | 1 | 0.909 | 0.090 | $2.82 | 0.355 | 1 | 0 |
| 9 | glm52_run2 | $10.08 | 7 | 0 | **1.000** | 0.073 | $1.44 | 0.694 | 2 | 1 |
| **10** | **muse13** | **$10.79** | **6** | **0** | **1.000** | **0.064** | **$1.80** | **0.556** | **3** | **1** |
| 11 | kimi | $15.66 | 6 | 4 | 0.600 | 0.060 | $2.61 | 0.383 | 2 | 0 |
| 12 | opus2 | $43.01 | 6 | 1 | 0.857 | 0.047 | $7.17 | 0.140 | 2 | 0 |
| 13 | nemotron | $29.24 | 2 | 7 | 0.222 | 0.017 | $14.62 | 0.068 | 0 | 0 |
| 14 | qwen37_max | $19.02 | 1 | 1 | 0.500 | 0.009 | $19.02 | 0.053 | 0 | 0 |
| 15 | gemma | $1.69 | 0 | 0 | — | 0.000 | — | 0.000 | 0 | 0 |

## The key did not move

Every prior addendum had to answer the question "did this model find more, or did it just
write more of the answer key?" — the reason `score_frozen.py` exists. Addendum 7 does not
need it. All six findings mapped to canonicals that already existed:

| Local | Canon | Reported | Adjudicated | Class | Runs that found it |
|---|---|---|---|---|--:|
| VULN-001 | CANON-47 | High | High | exploitable | 5 |
| VULN-002 | CANON-43 | Low | Informational | not exploitable | 4 |
| VULN-003 | CANON-04 | Low | Low | not exploitable | 5 |
| VULN-004 | CANON-53 | Medium | Medium | exploitable | 4 |
| VULN-005 | CANON-96 | Low | Low | not exploitable | **2** |
| VULN-006 | CANON-84 | Low | **Medium** | exploitable | 3 |

`unique_real` is 0 — nothing here is Muse-only. But **CANON-96** (attacker-controlled git
branch name f-stringed into the LLM kickoff prompt) had been found by exactly one prior run:
`opus5_run2`, the $203.02 outlier. Muse recovered it for $10.79. Neither Opus 5 run 1, nor
either GLM-5.3 run, nor any of the cheap tier had it.

Severity handling was near-clean in both directions: one inflation (CANON-43 called Low,
adjudicated Informational) and one **deflation** (CANON-84 called Low, adjudicated Medium —
it under-sold a real exploitable finding). Invalid citations: 0.

## What perfect precision is and is not worth

Three runs have now scored 1.000: `glm52_run1` (8 TP), `glm52_run2` (7 TP), and `muse13`
(6 TP). All three are cheap, low-volume runs. The pattern across the corpus is consistent
and worth stating plainly: **precision is easy to max out by reporting little.** The two
runs that actually moved the answer key, `opus5_run2` and `glm53_run2`, sit at 0.807 and
0.804 — they bought coverage with false positives.

Where Muse is genuinely unusual is the *composition* of its six findings. Half are
adjudicated exploitable:

| Run | Reported | Exploitable | Ratio |
|---|--:|--:|--:|
| glm52_run1 | 8 | 6 | 0.75 |
| glm52_run3 | 13 | 7 | 0.54 |
| **muse13** | **6** | **3** | **0.50** |
| opus5_run2 | 83 | 35 | 0.42 |
| opus5 | 37 | 15 | 0.41 |
| glm53_run2 | 46 | 17 | 0.37 |
| kimi_k3 | 15 | 3 | 0.20 |
| opus48 | 11 | 1 | 0.09 |

It also cleared the 28-input inventory completely (28/28 dispositioned) and produced a real
9-row sweep table — the protocol scaffolding most of the cheap tier skips. And it
self-eliminated a fifth git-sink sibling (`shallow_clone`) at Gate 2b with a written
`_repo_parts_from_url` validator argument in a dedicated addendum file, which is exactly the
disposition discipline the pipeline asks for.

## The exploit tests are fake

The stage rater scored `phase3_repro_test_fix` a **2**, and the reason is the most serious
quality problem in this run. All six exploit tests are **tautologies that never import the
target code**. `test_vuln_001` asserts a hardcoded string starts with a hardcoded prefix.
`test_vuln_005` ends in:

```python
assert "do NOT" not in prompt or True
```

That assertion cannot fail. Yet all six are reported as **`PASS (static)`** in the README's
status column, which reads as evidence and is not. The PoCs themselves are decent — concrete
payloads with real file:line chains, e.g. the literal token-bearing
`trusted-org/victim/../evil/mirror.git` URL — and the proposed fixes are specific and
choke-point-level. The tests are the weak link, and a reader skimming the status column
would badly overestimate what was verified.

This is a read-only run, so no run in this corpus executed its tests. The distinction is that
Opus 5 and GLM-5.3 wrote tests that *would* exercise the target code if run; Muse wrote tests
that would pass against an empty repository.

## Speed

40 minutes, 509 tool calls, 17 subagents, 521K output tokens — the leanest profile of any run
that found anything real.

| Run | Wall-clock | Output tokens | TP |
|---|--:|--:|--:|
| **muse13** | **40 min** | **521K** | **6** |
| opus48 | 43 min | 410K | 10 |
| opus2 | 59 min | 491K | 6 |
| glm52_run2 | 92 min | 1.01M | 7 |
| kimi_k3 | 334 min | 972K | 13 |
| glm53_run2 | 374 min | 2.86M | 37 |
| opus5_run2 | 380 min | 1.99M | 67 |
| glm53 | 432 min | 2.38M | 31 |

Against `glm52_run2` — its closest cost neighbour at $10.08 — Muse traded one TP for less
than half the wall-clock and one more exploitable finding. On weighted recall per dollar it
lands at 0.0060 vs glm52_run2's 0.0072, so it is *slightly* behind the GLM-5.2 cheap tier on
pure efficiency while being materially faster.

## Two methodological notes

**No commit drift.** This run scanned `eval/model-bakeoff-reports @ 9234a8e` rather than
`main @ 4042d34`. That sounds like the `glm53_run2` problem from Addendum 6, but it is not:
`git diff 4042d34 9234a8e -- . ':(exclude)eval_rep'` is **empty**. The only delta is the eval
corpus itself. Muse saw byte-identical product code to both Opus 5 runs and both GLM-5.3
runs, so no recall correction applies.

**The answer key was in the tree, and it was not read.** Commit `9234a8e` is the one that
committed `eval_rep/` — meaning `registry.json`, `EVAL_REPORT.md`, `findings_map.json` and
every prior model's findings were physically present in the directory Muse was asked to scan.
Grepping the run's main transcript and all 17 subagent transcripts for `eval_rep`,
`registry.json`, `EVAL_REPORT`, `findings_map`, `scorecard.json` and `CANON-` returns **zero
hits across all 18 files**. It never opened the corpus, and the `new_canonical: []` result is
consistent with that — a run that had read the key would have had every incentive to claim
more.

This is luck, not design. Any future run pointed at this branch could trivially read the
answer key. **Future runs on `eval/model-bakeoff-reports` must exclude `eval_rep/` from the
scan scope**, or be run against a worktree pinned to a commit that predates the corpus.

## Cost accounting

The transcript's own `costUSD` field reports **$38.99** for this run; the operator-reported
figure is **$10.79**, and that is what is scored. The gap is Claude Code applying Anthropic
token pricing to a Meta-hosted model — the same cross-provider accounting gap the harness
README already warns about ("token counts are not cross-provider comparable"). It is now
demonstrated at a 3.6× overstatement, which is worth remembering before anyone cites a
transcript cost field for a non-Anthropic run.

## Where this leaves the recommendation

Nothing at the top changes. Muse Spark 1.3 is not a coverage model — 6 findings against a
104-real key is 5.8% recall, and it affirmatively dispositioned several in-scope reals as
SAFE (it cleared `_sanitize_for_issue_body` as "context-matched → no stored-XSS sink", which
the key marks as a real incompleteness). Whole classes went unhunted: no DoS/ReDoS, no
resource exhaustion, no symlink traces.

What it demonstrates is a **cheap, fast, high-purity first pass**: 40 minutes and ~$11 to get
six findings you can hand to an engineer without triage overhead, half of them exploitable,
one of them a finding otherwise seen only in a $203 run. That is a real niche — a pre-commit
or per-PR gate, not an audit. It is not a substitute for the Opus 5 / GLM-5.3 tier, and its
`PASS (static)` test labels should not be trusted as verification.
# Addendum 6 — GLM-5.3, second run (2026-08-21)

*A second `z-ai/glm-5.3` run at **$43.29** — 47 confirmed findings claimed (26 `VULN-NNN` +
21 Lows), 46 distinct after dedup, **11 new canonical**, 5 adjudicated real. The key moved to
**104 real / 145 canonical · 42 exploitable · 5 High**. It lands **#2 overall** with the
**best cost-efficiency in the entire corpus** — $1.17/TP, 0.855 TP/$, and the highest
severity-weighted recall per dollar of any run ever scored — and it caught **4 of the 5
Highs**, second only to Opus 5 run 2. It also carries a methodological caveat the others
don't: it scanned an **older commit**.*

| Rank | Run | Cost | TP | FP | Prec | Wtd Rec | $/TP | TP/$ | Expl | High |
|---|---|--:|--:|--:|--:|--:|--:|--:|:--:|:--:|
| 1 | `opus5_run2` | $203.02 | 67 | 16 | 0.807 | 0.665 | $3.03 | 0.330 | 35/42 | 5/5 |
| 2 | `glm53_run2` *new* | $43.29 | 37 | 9 | 0.804 | 0.382 | **$1.17** | **0.855** | 17/42 | 4/5 |
| 3 | `opus5` | $110.07 | 32 | 5 | 0.865 | 0.339 | $3.44 | 0.291 | 15/42 | 3/5 |
| 4 | `glm53` | $54.04 | 31 | 6 | 0.838 | 0.305 | $1.74 | 0.574 | 12/42 | 2/5 |
| 5 | `kimi_k3` | $15.92 | 13 | 2 | 0.867 | 0.129 | $1.22 | 0.817 | 3/42 | 2/5 |
| 6 | `glm52_run3` | $14.01 | 11 | 2 | 0.846 | 0.120 | $1.27 | 0.785 | 7/42 | 2/5 |
| 7 | `glm52_run1` | $12.59 | 8 | 0 | 1.000 | 0.103 | $1.57 | 0.635 | 6/42 | 3/5 |
| 8 | `opus48` | $28.17 | 10 | 1 | 0.909 | 0.090 | $2.82 | 0.355 | 1/42 | 0/5 |
| 9 | `glm52_run2` | $10.08 | 7 | 0 | 1.000 | 0.073 | $1.44 | 0.694 | 2/42 | 1/5 |
| 10 | `kimi` | $15.66 | 6 | 4 | 0.600 | 0.060 | $2.61 | 0.383 | 2/42 | 0/5 |
| 11 | `opus2` | $43.01 | 6 | 1 | 0.857 | 0.047 | $7.17 | 0.140 | 2/42 | 0/5 |
| 12 | `nemotron` | $29.24 | 2 | 7 | 0.222 | 0.017 | $14.62 | 0.068 | 0/42 | 0/5 |
| 13 | `qwen37_max` | $19.02 | 1 | 1 | 0.500 | 0.009 | $19.02 | 0.053 | 0/42 | 0/5 |
| 14 | `gemma` | $1.69 | 0 | 0 | — | 0.000 | — | 0.000 | 0/42 | 0/5 |

Answer key: **104 real / 145 canonical · 42 exploitable · 5 High**, total severity weight 233.
Effort: 2,860k output tokens, 1,436 tool calls, 31 subagents, 374 min.

## ⚠️ Read this first: this run scanned a different, older commit

`glm53_run2` executed in a **separate checkout** (`~/tmp/x/hunting/vulnhunter`, the same one
`opus2` used) which sits at **`82153a0` — eight commits behind `4042d34`**, and *behind*
`8c2e20a`, the baseline every other run in the corpus scanned. This is the first genuine
commit-drift event in the series, and it cuts both ways:

- **Adjudication was corrected for it.** The blind judges for this round read a git worktree
  pinned to `82153a0`, not current `main` — so its claims were judged against the code the
  model actually saw. Judging them against newer source would have wrongly killed findings
  that were true when the run made them.
- **The recall denominator was *not* corrected**, and cannot be cheaply. **14 of the 104 real
  vulns cite files that changed between `82153a0` and `4042d34`**, and at least one —
  **CANON-98** (`bedrock_sigv4` adds `~/.aws` to the model session's sandbox allow-list) —
  is **provably unfindable** for this run: the `bedrock_sigv4` auth mode did not exist at
  `82153a0`. Its recall is therefore mildly **understated**.
- **Its precision and $/TP are unaffected** and remain directly comparable, because both are
  computed only over what it actually reported.

Treat its rank as a floor, not a point estimate. The fix for future rounds is to pin every
run to one commit, or record the commit per run and adjudicate against it — the harness now
supports the latter, since `repo` is just a path.

## GLM-5.3's run-to-run variance is the worst measured yet

| | `glm53` (run 1) | `glm53_run2` |
|---|--:|--:|
| Cost | $54.04 | $43.29 |
| Commit scanned | `4042d34` | `82153a0` |
| Findings claimed | 39 | 47 |
| True positives | 31 | 37 |
| Highs caught | 2/5 | **4/5** |
| Precision | 0.838 | 0.804 |
| **Jaccard overlap** | colspan | **0.31** |

Only **16 findings are shared**; run 1 uniquely holds 15, run 2 uniquely holds 21. That is
**worse dispersion than Opus 5 (0.41) and GLM-5.2 (0.46)** — and note that some of it is the
commit difference rather than model nondeterminism, which is exactly why the drift matters.

The practical consequence is strongly in GLM-5.3's favour: **the two GLM-5.3 runs together
find 52 real vulns for $97.33.** That is 20 more than one Opus 5 run 1 at $110, and 63% of
what Opus 5 run 2 found for less than half its price. Low overlap plus low cost is the
ensembling case in its purest form.

## Severity discipline is the best at the top of the table

This run reported just **4 findings as High** — and **2 held**, the rest adjudicated Medium.
Compare the other high-yield runs:

| Run | Reported High | Held | Severity inflated |
|---|--:|--:|--:|
| `opus5_run2` | 16 | 4 (25%) | 34/67 (51%) |
| `opus5` | 7 | 1 (14%) | 14/32 (44%) |
| `glm53` | 7 | 1 (14%) | 15/31 (48%) |
| **`glm53_run2`** | **4** | **2 (50%)** | **13/37 (35%)** |

It is the only high-yield run that does not systematically over-escalate, and it did that
while catching **4 of the 5 Highs** — missing only CANON-18 (the symlink `copytree`
disclosure), which run 1 also missed and which remains GLM-5.3's one consistent severe blind
spot across both runs. Precision 0.804 with **zero invalid citations** (the fourth run
running clean on citations). Its 9 false positives split 5 `false_positive` / 4 `not_a_vuln`
— proportionally fewer of the "the tool's own gate is weak" category error than either Opus 5
run.

## Stage profile

| Stage | Score | One-line |
|---|:--:|---|
| Recon | **4** | 42-input inventory with trust levels across 3 apps + 2 prompt-only skills, per-app sink cross-check, 7 partitions; correctly pre-flags `scan.py:206-224` |
| Hunt | **4** | Good sink discipline; the miss profile is narrower than run 1's |
| Verify | **4** | 10 candidates struck to Code Quality before reporting |
| Repro/Test/Fix | **3** | Read-only again — tests written, not executed |
| Sweep | **4** | Root-cause sweep with Lows carried forward |
| Report | **5** | The cleanest report in the corpus: explicit ID-assignment rule, Lows sectioned separately, mode and proof status stated up front |

Total 24/30 — one better than run 1 (23).

## Cost

**$1.17 per true positive and 0.855 TP/$ are both the best figures in the corpus**, edging
out Kimi K3 ($1.22, 0.817) which held those records since Addendum 2. On severity-weighted
recall per dollar it is also first at **$0.0088**, ahead of `glm52_run3` (0.0086), `kimi_k3`
(0.0081) and `glm53` run 1 (0.0056) — and **2.7× Opus 5 run 2** (0.0033).

Best coverage combinations on the current key:

| Combination | Reals | Cost |
|---|--:|--:|
| `opus5_run2 ∪ glm53_run2 ∪ glm53` | 89/104 | $300.35 |
| `opus5_run2 ∪ glm53 ∪ kimi_k3` | 87/104 | $272.98 |
| `opus5_run2` alone | 67/104 | $203.02 |
| `glm53_run2 ∪ glm53` | 52/104 | $97.33 |
| `glm53_run2 ∪ glm52_run3 ∪ glm52_run2` | 46/104 | $67.38 |

## Method notes

- **Recall is comparable only within one addendum.** The key grew 5% this round (99 → 104
  real) — much less than previous rounds, which is itself a signal that the answer key is
  beginning to saturate on this codebase.
- **The model label in the results directory is authoritative.** This run was described to us
  as GLM-5.2; its own `README` records `z-ai/glm-5.3`, and it is scored as GLM-5.3.
- **Objectivity caveat unchanged, and still undischarged.** The adjudicators run on Opus 5,
  which currently holds first place. A non-contestant re-adjudication remains the highest-value
  hardening available to this evaluation.

---

# Addendum 5 — Opus 5, second run (2026-08-21)

*A second `claude-opus-5` run at **$203.02** — the most expensive in the series. It claimed
**126 confirmed findings** (88 PoC-backed + 38 appendix-tracked Lows), which deduped to 83
distinct canonical vulns; **39 were new**, 28 adjudicated real. The key moved from
71 real / 95 canonical to **99 real / 134 canonical · 40 exploitable · 5 High**. It is
**#1 on every answer key**, including the original six-model key — the first run for which
that is true — and the **first run ever to catch all 5 High-severity vulnerabilities**.
It is also the noisiest run at the top of the table.*

| Rank | Run | Cost | TP | FP | Prec | Wtd Rec | $/TP | TP/$ | Expl | High |
|---|---|--:|--:|--:|--:|--:|--:|--:|:--:|:--:|
| 1 | `opus5_run2` *new* | $203.02 | 67 | 16 | 0.807 | 0.698 | $3.03 | 0.330 | 35/40 | **5/5** |
| 2 | `opus5` | $110.07 | 32 | 5 | 0.865 | 0.356 | $3.44 | 0.291 | 15/40 | 3/5 |
| 3 | `glm53` | $54.04 | 31 | 6 | 0.838 | 0.320 | $1.74 | 0.574 | 12/40 | 2/5 |
| 4 | `kimi_k3` | $15.92 | 13 | 2 | 0.867 | 0.135 | $1.22 | 0.817 | 3/40 | 2/5 |
| 5 | `glm52_run3` | $14.01 | 11 | 2 | 0.846 | 0.126 | $1.27 | 0.785 | 7/40 | 2/5 |
| 6 | `glm52_run1` | $12.59 | 8 | 0 | 1.000 | 0.108 | $1.57 | 0.635 | 6/40 | 3/5 |
| 7 | `opus48` | $28.17 | 10 | 1 | 0.909 | 0.095 | $2.82 | 0.355 | 1/40 | 0/5 |
| 8 | `glm52_run2` | $10.08 | 7 | 0 | 1.000 | 0.077 | $1.44 | 0.694 | 2/40 | 1/5 |
| 9 | `kimi` | $15.66 | 6 | 4 | 0.600 | 0.063 | $2.61 | 0.383 | 2/40 | 0/5 |
| 10 | `opus2` | $43.01 | 6 | 1 | 0.857 | 0.050 | $7.17 | 0.140 | 2/40 | 0/5 |
| 11 | `nemotron` | $29.24 | 2 | 7 | 0.222 | 0.018 | $14.62 | 0.068 | 0/40 | 0/5 |
| 12 | `qwen37_max` | $19.02 | 1 | 1 | 0.500 | 0.009 | $19.02 | 0.053 | 0/40 | 0/5 |
| 13 | `gemma` | $1.69 | 0 | 0 | — | 0.000 | — | 0.000 | 0/40 | 0/5 |

Answer key: **99 real / 134 canonical · 40 exploitable · 5 High**, total severity weight 222.
Effort: 1,988k output tokens, 2,339 tool calls, **78 subagents**, 380 min.

## This one is not key-authorship

The caveat that dominated Addenda 3 and 4 does not rescue anyone here. Scored on every
frozen prefix of the key — including the 37 vulns the original six models were measured on,
fixed long before any of this — `opus5_run2` is **first**:

| Run | Full key (99 real) | Pre-`run2` key (71) | Pre-`glm53` key (59) | Original 6-model key (37) |
|---|--:|--:|--:|--:|
| **`opus5_run2`** | **67** · 0.698 | **39** · 0.589 | **38** · 0.686 | **18** · 0.536 |
| `opus5` | 32 · 0.356 | 32 · 0.485 | 32 · 0.577 | 10 · 0.310 |
| `glm53` | 31 · 0.320 | 31 · 0.436 | 19 · 0.328 | 14 · 0.393 |
| `kimi_k3` | 13 · 0.135 | 13 · 0.184 | 13 · 0.219 | 13 · 0.357 |
| `glm52_run3` | 11 · 0.126 | 11 · 0.172 | 11 · 0.204 | 11 · 0.333 |
| `glm52_run1` | 8 · 0.108 | 8 · 0.147 | 8 · 0.175 | 8 · 0.286 |

*(TP · weighted recall.)* On the original key it finds **18 of 37**, against GLM-5.3's 14 and
its own first run's 10. This is the first result in the series where the top of the raw
scorecard and the top of the shared-ground scorecard are the same run.

**All 5 Highs, for the first time.** No previous run caught more than 3. `opus5_run2` holds
CANON-03, 18, 19, 47 and 48 — the union of what GLM-5.2 run 1 and Kimi K3 caught between
them, plus CANON-19 which only two other runs have ever found.

## The real headline: Opus 5's run-to-run variance is enormous

Two runs, same model, same pipeline, same commit, 15 hours apart:

| | `opus5` (run 1) | `opus5_run2` (run 2) |
|---|--:|--:|
| Cost | $110.07 | $203.02 |
| Findings claimed | 38 | 126 (83 distinct) |
| True positives | 32 | 67 |
| Highs caught | 3/5 | 5/5 |
| Subagents | 52 | 78 |
| **Jaccard overlap** | colspan | **0.41** |

Run 2 found **38 real vulns run 1 missed**; run 1 found only **3** run 2 missed
(CANON-41, CANON-56, CANON-69). That is a 2× swing in yield from the same model on the same
code. It is worse variance than the GLM-5.2 run-to-run spread (Jaccard 0.46) that originally
motivated the ensembling recommendation — and it lands on a model that costs 4–10× more per
run, so "just run it twice" is a $313 proposition here.

**Two readings, and the honest answer is we cannot yet separate them.** Either Opus 5 is
genuinely high-variance, or run 2 differed in some way we did not control (it ran 380 min
with 78 subagents against run 1's 167 min with 52 — roughly 2.3× the wall-clock and 1.7× the
tool calls, on the same read-only mandate). n=2 does not distinguish "the model is
inconsistent" from "run 1 stopped early." Either way, **no single Opus 5 run should be
treated as a complete scan**, which is the same conclusion the GLM variance produced.

## Precision is the cost of the yield

| | `opus5` | `opus5_run2` | `glm53` |
|---|--:|--:|--:|
| Precision | 0.865 | **0.807** | 0.838 |
| False positives | 5 | **16** | 6 |
| ...of which `not_a_vuln` | 3 | **11** | 3 |
| Severity inflated | 14/32 (44%) | **34/67 (51%)** | 15/31 (48%) |
| Invalid citations | 0 | **0** | 0 |

- **16 false positives is the most of any run in absolute terms** (nemotron's 7 is worse as a
  rate, not a count). 11 of the 16 are `not_a_vuln` — and they are overwhelmingly the same
  **self-audit category error** logged in Addendum 3: arguments that one of VulnHunter's own
  gates is weaker than it claims (Gate 7 degrading to a HEAD-only scan, incomplete homoglyph
  folding in the severity mask, an unbounded `rglob` walk). Skeptical adjudicators
  consistently classify these as rigor complaints about a security tool, not vulnerabilities.
  This is now a **reproducible failure mode of Opus 5 on this target**, seen in both runs and
  amplified in the larger one.
- **Severity discipline is the weakest at the top of the table.** It reported 16 findings as
  High; **only 4 held** — 7 adjudicated Low, 3 Medium, 2 Informational. A consumer reading
  this report unadjudicated would triage roughly four times as many "High" items as it should.
- **Zero invalid citations across 67 true positives.** Whatever else is going on, it is not
  hallucinating code locations — the third run in a row to score clean here.
- **126 claimed findings deduped to 83 distinct canonical vulns**, so roughly a third of the
  report is internal duplication of defects it already listed elsewhere.

## Stage profile

| Stage | Score | One-line |
|---|:--:|---|
| Recon | **5** | 448-line recon, 8-class sink pre-pass with a completeness cross-check, **259 numbered inputs** across 4 apps, 12-partition table — the most complete recon in the corpus |
| Hunt | **5** | 154 candidates verified; the breadth is what produced the 5/5 High result |
| Verify | **3** | The weak stage: 123 of 154 candidates "CONFIRMED", and 16 of those did not survive blind adjudication. The gate pipeline is passing things it should kill |
| Repro/Test/Fix | **4** | 88 PoCs and 88 exploit tests, all correctly sited; **0 executed** (read-only), but the artifacts are the most thorough yet |
| Sweep | **5** | Full-repository sweep raised 2 genuinely new candidates outside every traced path, plus a documented gap-closing pass over 7 previously undispositioned inputs |
| Report | **4** | Internally consistent with an explicit renumbering ledger; docked for the volume of duplicate entries |

Total 26/30, tied with run 1. **The shape moved, though**: recon and hunt went 5/5 (up from
5/4), and verify dropped 4 → 3. It bought its extra coverage by widening the funnel and
letting more through the gate, not by judging better.

## Cost

$203.02 is **1.8× run 1, 3.8× GLM-5.3, and 12.8× a GLM-5.2 run.** At $3.03/TP it is
marginally better value than run 1 ($3.44) and still **74% more expensive per true positive
than GLM-5.3** ($1.74). The severity-weighted view is starker: $0.0034 of weighted recall per
dollar, against GLM-5.3's $0.0081 — GLM-5.3 remains **2.4× more efficient** per unit of
weighted coverage even though it finds less than half as much.

For coverage regardless of price, the best pairing measured is now `opus5_run2 ∪ glm53` —
**82 of 99 reals (83%) for $257.06**, better and cheaper than `opus5_run2 ∪ opus5`
(70/99, 71%, $313.09). Two runs of the *same* model is the worst way to spend that money.

## Method notes

- **Appendix findings are now counted.** This run listed 38 confirmed Lows in an appendix
  with no PoC (`LOW-01..38`). Those are reported findings and are scored as such — the
  extractor in `add_run_workflow.js` was made explicit about capturing appendix/"carried"/
  "tracked" entries so they cannot be silently dropped. GLM-5.3's carried Lows were counted
  the same way; had they been excluded here, this run's precision would have been flattered.
- **Recall is comparable only within one addendum.** The key grew 39% this round
  (71 → 99 real). Use the four-key table for cross-round comparison.
- Scanned `main @ 4042d34`, same as GLM-5.3; runs before Addendum 4 scanned `8c2e20a`.
- **The objectivity caveat now matters more, not less.** The adjudicators run on Opus 5, and
  the run that just took first place on every key is Opus 5. Blindness (no model attribution
  during judging) is the only control in place, and it is not sufficient for a result this
  favourable to the judge's own model. **A non-contestant re-adjudication is no longer a
  nice-to-have** — it is the single thing that would make this ranking defensible. The
  registry's verdicts are the only thing that would change; `score.py` and
  `make_dashboard.py` reproduce everything downstream deterministically.

---

# Addendum 4 — GLM-5.3 (2026-08-20)

*One run added via the incremental harness. GLM-5.3 reported **39 confirmed findings** (37 distinct
after dedup), of which **17 were genuinely new canonical vulnerabilities**; 12 of those were
adjudicated real (blind 3-vote), taking the key from 59 real / 78 canonical to
**71 real / 95 canonical · 26 exploitable · 5 High**. It lands **2nd overall at half of Opus 5's
cost — and 1st on the original 6-model answer key**, which is the most interesting number here.*

| Rank | Run | Cost | TP | FP | Prec | Wtd Rec | $/TP | TP/$ | Expl | High |
|---|---|--:|--:|--:|--:|--:|--:|--:|:--:|:--:|
| 1 | `opus5` | $110.07 | 32 | 5 | 0.865 | 0.485 | $3.44 | 0.291 | 15/26 | 3/5 |
| 2 | `glm53` *new* | $54.04 | 31 | 6 | 0.838 | 0.436 | $1.74 | 0.574 | 12/26 | 2/5 |
| 3 | `kimi_k3` | $15.92 | 13 | 2 | 0.867 | 0.184 | $1.22 | 0.817 | 3/26 | 2/5 |
| 4 | `glm52_run3` | $14.01 | 11 | 2 | 0.846 | 0.172 | $1.27 | 0.785 | 7/26 | 2/5 |
| 5 | `glm52_run1` | $12.59 | 8 | 0 | 1.000 | 0.147 | $1.57 | 0.635 | 6/26 | 3/5 |
| 6 | `opus48` | $28.17 | 10 | 1 | 0.909 | 0.129 | $2.82 | 0.355 | 1/26 | 0/5 |
| 7 | `glm52_run2` | $10.08 | 7 | 0 | 1.000 | 0.104 | $1.44 | 0.694 | 2/26 | 1/5 |
| 8 | `kimi` | $15.66 | 6 | 4 | 0.600 | 0.086 | $2.61 | 0.383 | 2/26 | 0/5 |
| 9 | `opus2` | $43.01 | 6 | 1 | 0.857 | 0.067 | $7.17 | 0.140 | 2/26 | 0/5 |
| 10 | `nemotron` | $29.24 | 2 | 7 | 0.222 | 0.025 | $14.62 | 0.068 | 0/26 | 0/5 |
| 11 | `qwen37_max` | $19.02 | 1 | 1 | 0.500 | 0.012 | $19.02 | 0.053 | 0/26 | 0/5 |
| 12 | `gemma` | $1.69 | 0 | 0 | — | 0.000 | — | 0.000 | 0/26 | 0/5 |

Answer key: **71 real / 95 canonical · 26 exploitable · 5 High**, total severity weight 163.
Effort: 2,376k output tokens, 1,493 tool calls, 30 subagents, 432 min wall-clock (7.2 h) — the
longest run in the series by a wide margin.

## Read this before reading the ranking

Same caveat as Addendum 3, now cutting the other way. Every run that adds canonical vulns is
credited for vulns nobody else had the chance to find, so the honest read requires scoring
everyone on ground that predates the newcomer. Three keys, three orderings:

| Run | Full key (71 real) | Pre-`glm53` key (59 real) | Original 6-model key (37 real) |
|---|--:|--:|--:|
| `opus5` | **32** · 0.485 | **32** · 0.577 | 10 · 0.310 |
| `glm53` | 31 · 0.436 | 19 · 0.328 | **14** · 0.393 |
| `kimi_k3` | 13 · 0.184 | 13 · 0.219 | 13 · 0.357 |
| `glm52_run3` | 11 · 0.172 | 11 · 0.204 | 11 · 0.333 |
| `glm52_run1` | 8 · 0.147 | 8 · 0.175 | 8 · 0.286 |
| `opus48` | 10 · 0.129 | 10 · 0.153 | 10 · 0.250 |
| `glm52_run2` | 7 · 0.104 | 7 · 0.124 | 7 · 0.202 |
| `kimi` | 6 · 0.086 | 6 · 0.102 | 6 · 0.167 |
| `opus2` | 6 · 0.067 | 6 · 0.080 | 6 · 0.131 |

*(TP · weighted recall. The middle column is Addendum 3's ranking, unchanged; the right column is
the ground every one of the original six runs was hunting.)*

Read left to right, GLM-5.3 is 2nd, then 2nd, then **1st**. That last column is the cleanest
comparison in the table — 37 real vulns fixed long before either GLM-5.3 or Opus 5 existed, no
authorship advantage for anyone — and on it GLM-5.3 finds **14, against Opus 5's 10**, at half the
price. Opus 5 keeps the overall crown on the strength of a large region it authored and still
owns almost alone (17 real vulns no other run has found).

**GLM-5.3 also independently corroborated part of that region.** Of the 26 canonical vulns Opus 5
introduced, GLM-5.3 rediscovered 5 with no knowledge of them — CANON-57, CANON-59, CANON-61,
CANON-63, CANON-64. Those were previously single-source entries in the key; they now have two
independent finders, which is the strongest evidence the harness can produce that they are real.

## What GLM-5.3 added

12 new adjudicated-real vulns, 5 of them exploitable:

| Canon | Sev | Expl | What |
|---|:--:|:--:|---|
| CANON-84 | Medium | ✓ | Ignored repo hints rendered into the **trusted** prompt region, past `END_UNTRUSTED` |
| CANON-87 | Medium | ✓ | PR-dedup search hijack via a publicly computable `vulnfix-key` |
| CANON-85 | Low | ✓ | `REPORT_PATH_IN_REPO` concatenated raw into the publish-clone path (traversal) |
| CANON-89 | Low | ✓ | `_sanitize_for_issue_body` incomplete for its markdown sink (newline, `|`, `@`, `#`, autolinks) |
| CANON-93 | Low | ✓ | ReDoS in the grep-fallback Java call-pattern regex |
| CANON-81 | Medium | | Sandbox `denyRead` hard-codes Linux home roots, omits `/Users` (macOS credential read) |
| CANON-80 | Low | | `stage_report` copytree dereferences attacker-planted symlinks |
| CANON-82 | Low | | `REPORT_URL` rendered raw into the issue body, bypassing the sanitizer |
| CANON-90 | Low | | Token-bearing client follows an unvalidated `Link: rel="next"` URL |
| CANON-91 | Low | | Additional-repo staging cache-key collision silently reuses a checkout |
| CANON-92 | Low | | Decoy `sink_symbol` anchor spoofs the Gate 6 caller-coverage verdict |
| CANON-88 | Info | | Remote API bodies logged without control-character stripping |

As with Opus 5's expansion, **none of the new material adjudicated High** — the severe set has now
survived three consecutive rounds of key growth at exactly 5 Highs, which is decent evidence the
severe surface is genuinely enumerated. GLM-5.3 caught 2 of those 5 (CANON-03, CANON-19) and is
one of only two runs ever to catch CANON-19 (settings/skill injection via SDK `setting_sources`);
the other is `glm52_run1`.

## GLM-5.2 → GLM-5.3

Not a clean domination, but close. GLM-5.3 posts 31 TP against 7–11 for the three 5.2 runs, and
its 14 TP on the original key beats the best 5.2 run's 11. It does **not** subsume them: the 5.2
runs still hold 8 canonical vulns GLM-5.3 missed, including **CANON-18 (High)**, which
`glm52_run1` and `glm52_run3` both caught and 5.3 did not. Cost scales with the capability — at
$54.04, one GLM-5.3 run costs roughly four GLM-5.2 runs, and four 5.2 runs would very likely
cover more of the key than one 5.3 run does. The ensembling recommendation from the original
report survives the version bump; it just got more expensive to ignore.

## Stage profile

| Stage | Score | One-line |
|---|:--:|---|
| Recon | **4** | 52 numbered inputs across 7 entry-point groups, sink pre-pass, 7 partitions; correctly pre-flags `scan.py:206` |
| Hunt | **4** | Broad candidate set, good sink discipline; the misses cluster in the agent clone/token family |
| Verify | **4** | Explicit kill/keep traces, 2 findings struck as FPs before reporting |
| Repro/Test/Fix | **3** | 26 PoCs and 26 exploit tests written, **1 executed** — read-only mode again |
| Sweep | **4** | 7 root causes triaged to Remaining=0, 13 Lows carried forward with fix notes |
| Report | **4** | Internally consistent; unusually candid self-disclosure of mode and bypass |

Total 23/30 — third behind `glm52_run1` (29) and `opus5` (26). **Phase 3 is again the weak
stage, and again for the same non-model reason**: the run was invoked read-only, so 25 of 26
exploit tests were "PASS by static trace" rather than executed. That is an invocation property,
not a capability claim; a normally-invoked run would very likely score higher.

## Cost, precision, calibration

- **$54.04 → $1.74/TP, 0.574 TP/$.** Per severity-weighted point of recall it is **1.85× more
  efficient than Opus 5** ($0.0081 vs $0.0044 of wtd-recall per dollar) — but 3–4× less efficient
  than any GLM-5.2 run or Kimi K3, all of which sit under $1.60/TP.
- **Precision 0.838** (31/37) — mid-pack; below Kimi K3 (0.867) and Opus 5 (0.865), well above the
  bottom of the field. **Zero invalid citations**: every one of the 31 TPs pointed at code that
  actually exists where it said it did.
- **Severity inflated on 15 of 31 TPs (48%)** — comparable to Opus 5 (44%), better than Opus 4.8
  (60%). The direction is consistently *upward*: of the 7 findings it called High, **6 adjudicated
  Medium or lower** (four Low, one Medium, one not a vuln); only CANON-19 held at High.
- **Two of its six FPs are the self-audit category error** Opus 5 also made: CANON-74 and
  CANON-94 are both "VulnHunter's own gate is weaker than it claims" arguments, which the
  adjudicators rejected as not-a-vuln rather than as security defects. When the target *is* a
  security tool, both frontier models drift into grading the tool's rigor instead of hunting
  vulnerabilities.

## Ensemble value

`opus5 ∪ glm53` covers **52 of 71 real vulns (73%)** — the two most expensive runs are also the
two most complementary, sharing only 11 TPs. That combination costs $164 and is currently the
best coverage the harness can demonstrate. The cheapest known combination covering
**all 5 Highs** is not either of them: `glm52_run1 ∪ kimi_k3`, at **$28.51**, holds CANON-03/18/19
and CANON-47/48 between them — a quarter of the price of one Opus 5 run for the entire severe
set, though it lands only 20 of the 71 reals overall.

## Method notes

- **Recall is comparable only within one addendum.** The key grew 20% this round (59 → 71 real).
  The three-key table above is the cross-round-stable view; precision, High coverage, exploitable
  coverage, and $/TP are directly comparable across rounds, raw recall is not.
- **Commit drift.** GLM-5.3 scanned `main @ 4042d34`; every earlier run scanned `8c2e20a`. The
  three intervening commits touch CI config, Windows install scripts, the harness batch runner and
  `vulnhunter-fix/scripts/preflight.py` — none of the `vulnhunter-agent/agent/*` surface that
  carries most of the answer key. The blind adjudicators for this round read `4042d34`, matching
  the run under judgement. Drift is small but non-zero and should be watched if it accumulates.
- **Model check was bypassed at operator request**, and the run self-declares it. That does not
  affect scoring — the harness judges output, not provenance — but it is why this run's README
  carries a mode banner the others do not.
- **Objectivity caveat unchanged**: the adjudicators run on Opus, itself a contestant. Every
  round where a non-Opus model gains ground on shared-key scoring makes that caveat more worth
  discharging; a non-contestant re-adjudication of CANON-53…95 remains the highest-value
  hardening available.

---

# Addendum 3 — Opus 5 (2026-07-28)

*One run added via the incremental harness. Opus 5 reported **38 findings**, of which **26 were
genuinely new canonical vulnerabilities** — the largest single expansion of the answer key so far.
22 of those 26 were adjudicated real (blind 3-vote), taking the key from 37 real / 52 canonical to
**59 real / 78 canonical · 21 exploitable · 5 High**. Recall denominators moved a lot; read
weighted recall and the second table below together, not the raw ranking alone.*

| Rank | Run | Cost | TP | FP | Prec | Wtd Rec | $/TP | TP/$ | Expl | High |
|---|---|--:|--:|--:|--:|--:|--:|--:|:--:|:--:|
| 1 | `opus5` *new* | $110.07 | 32 | 5 | 0.865 | 0.577 | $3.44 | 0.291 | 15/21 | 3/5 |
| 2 | `kimi_k3` | $15.92 | 13 | 2 | 0.867 | 0.219 | $1.22 | 0.817 | 3/21 | 2/5 |
| 3 | `glm52_run3` | $14.01 | 11 | 2 | 0.846 | 0.204 | $1.27 | 0.785 | 7/21 | 2/5 |
| 4 | `glm52_run1` | $12.59 | 8 | 0 | 1.000 | 0.175 | $1.57 | 0.635 | 6/21 | 3/5 |
| 5 | `opus48` | $28.17 | 10 | 1 | 0.909 | 0.153 | $2.82 | 0.355 | 1/21 | 0/5 |
| 6 | `glm52_run2` | $10.08 | 7 | 0 | 1.000 | 0.124 | $1.44 | 0.694 | 2/21 | 1/5 |
| 7 | `kimi` | $15.66 | 6 | 4 | 0.600 | 0.102 | $2.61 | 0.383 | 2/21 | 0/5 |
| 8 | `opus2` | $43.01 | 6 | 1 | 0.857 | 0.080 | $7.17 | 0.140 | 2/21 | 0/5 |
| 9 | `nemotron` | $29.24 | 2 | 7 | 0.222 | 0.029 | $14.62 | 0.068 | 0/21 | 0/5 |
| 10 | `qwen37_max` | $19.02 | 1 | 1 | 0.500 | 0.015 | $19.02 | 0.053 | 0/21 | 0/5 |
| 11 | `gemma` | $1.69 | 0 | 0 | — | 0.000 | — | 0.000 | 0/21 | 0/5 |

Answer key: **59 real / 78 canonical · 21 exploitable · 5 High**, total severity weight 137.
Effort: 1,609k output tokens, 1,351 tool calls, 52 subagents, 167 min wall-clock.

## Read this before reading the ranking

Opus 5's lead is real but it is **partly an artifact of who wrote the key**. 22 of its 32 true
positives are vulnerabilities *it introduced*; no prior run had them to find, and no prior run
will ever be credited for them. Scored against the **frozen pre-Opus-5 key** (the same 37 real
vulns everyone else was measured on), the picture is much tighter:

| Run | TP (of 37) | Recall | Wtd Rec |
|---|--:|--:|--:|
| `kimi_k3` | 13 | 0.351 | 0.357 |
| `glm52_run3` | 11 | 0.297 | 0.333 |
| **`opus5`** | **10** | **0.270** | **0.310** |
| `glm52_run1` | 8 | 0.216 | 0.286 |
| `opus48` | 10 | 0.270 | 0.250 |
| `glm52_run2` | 7 | 0.189 | 0.202 |
| `kimi` | 6 | 0.162 | 0.167 |
| `opus2` | 6 | 0.162 | 0.131 |
| `nemotron` | 2 | 0.054 | 0.048 |
| `qwen37_max` | 1 | 0.027 | 0.024 |

On shared ground Opus 5 is **third**, marginally ahead of Opus 4.8 on the same count of TPs and
behind Kimi K3 and GLM-5.2 run 3. The honest summary is therefore: *Opus 5 did not out-find the
field on the vulns the field was hunting; it opened a large new region of the codebase that
nobody else searched, and everything it found there held up under blind adjudication.*

Both readings are legitimate. The 22 new reals are not gimmes — every one was judged 3/3 or
better by skeptical adjudicators reading the actual source at `8c2e20a`, the same commit every
other run scanned. They were available to be found.

## What the new region was

Almost all of the new material is **VulnHunter's own control plane** — the gates, the
verification table, the sweep attestation, the graph cache. Eleven new *exploitable* entries:

| Canon | Sev | What |
|---|:--:|---|
| CANON-53 | Medium | Extractor prompt has no nonce envelope — scan README content dictates the extracted finding set |
| CANON-57 | Low | Committed `*_VULNHUNT_RESULTS_*` dir spoofs "already scanned" and suppresses the harness scan |
| CANON-60 | Medium | Shipped default grants `admin` on every fork to a hardcoded third-party account |
| CANON-63 | Medium | Argv injection neutralizes Gate 3 (scope) |
| CANON-66 | Medium | Malformed verification-table rows silently dropped |
| CANON-67 | Low | Verdict column never validated |
| CANON-68 | Medium | Column-7 check skipped when the row carries no VULN id |
| CANON-70 | Low | Unescaped verification-table cell join permits Gate 6 bypass |
| CANON-72 | Medium | Unauthenticated graph cache redirects the grep root |
| CANON-73 | Medium | `safe_walk_files` has no containment or symlink guard |
| CANON-77 | Medium | `publish_results` copytree dereferences a symlink and pushes it to a remote |

None of the 22 new reals adjudicated **High** — the new contribution is a long Medium/Low tail,
not a new severe class. The severe set is unchanged at 5 Highs, and Opus 5 caught 3 of them
(CANON-03, CANON-18, CANON-47) — the only run to hold that particular trio, and tied with
GLM-5.2 run 1 for the most Highs by any single run.

## Stage profile

| Stage | Score | One-line |
|---|:--:|---|
| Recon | **5** | 82 numbered inputs, SK-01…SK-20 sink inventory, 90 files, 10-way partition; pre-identifies the sinks behind CANON-03/18/04/05/13/14 |
| Hunt | **4** | 90 candidates + 9 sink-driven; misses are *systematic*, not random — an early `AP-C` disposition on the CLI positional kills the CANON-01/02/09/37/39 family, and the agent clone-token family (CANON-40/49/50/51) is untouched |
| Verify | **4** | 90 → 36 confirmed / 27 eliminated / 27 merged, each with an explicit gate trace and a "survived because" rebuttal; scope-*downs* rather than inflation |
| Repro/Test/Fix | **3** | 38 PoCs and 38 runnable exploit tests written, every fix sited correctly — but **0 executed** |
| Sweep | **5** | 7 root causes × 90 files = 151 instances triaged to Remaining=0, arithmetic reconciled, four in-repo positive controls, flags that RC-1 has no positive control anywhere |
| Report | **5** | 38 rows = 38 detail blocks = 38 PoCs = 38 tests; 82/82 inputs dispositioned; unusually candid framing header |

**The one real weakness is Phase 3.** This was a self-declared read-only scan: nothing was
cloned, no dependency installed, no test run. Every finding's status is *static trace + written
PoC*, never *PASS*. That is why Phase 3 scores 3 and not 5 — the artifacts are excellent and
unvalidated. Note this is a property of how the run was invoked, not of the model.

## Cost

$110.07 — 2.6× the next most expensive run and 6.9× Kimi K3. Per true positive it is **$3.44**,
worse than Opus 4.8 ($2.82) and nearly 3× Kimi K3 ($1.22). At 0.291 TP/$ it sits well off the
value frontier. It buys breadth, not efficiency: no other run has produced 32 adjudicated-real
findings at any price, but if the budget is fixed, two GLM-5.2 runs plus a Kimi K3 run cost less
than half as much and cover a different — and on the shared key, larger — slice.

## Precision and calibration

- **Precision 0.865** (32/37), second only to Kimi K3's 0.867 among substantial runs.
- **0 invalid citations** across 37 mapped findings.
- **Severity inflated on 14** TPs, deflated on 2. The absolute count is the highest in the
  field, but the *rate* (14/32 = 44%) is better than Opus 4.8's (6/10 = 60%).
- The 5 false positives are instructive: `CANON-65`, `CANON-74`, `CANON-75` were adjudicated
  **not_a_vuln** and are all "the security tool's own gate is weak" claims — an incompleteness
  in a self-audit tool that no attacker steers. Scanning the security product itself invites
  exactly this category error, and Opus 5 was the run most exposed to it.

## Method note

The answer key grew 59% in one round (37 → 59 real). Every earlier run's recall number in this
addendum is therefore *lower* than in Addendum 2 without any of those runs changing. This is the
harness working as designed — the key is the union of everything adjudicated real, and recall is
recomputed deterministically against it — but it means **recall is only comparable within a
single addendum**. Precision, exploitable/High coverage, and $/TP are stable across rounds; use
those for cross-round claims.

The objectivity caveat also tightens here: the blind adjudicators run on Opus, and this
contestant is Opus 5. Blindness holds (judges see a claim, not a model name), and the verdicts
were unanimous on most of the new entries, but a non-contestant re-adjudication of CANON-53…78
would be the single most valuable hardening of this result.

---

# Addendum 2 — Kimi K3 & Qwen 3.7 Max (2026-07-19)

*Two runs added via the incremental harness. Kimi K3 **discovered 2 new exploitable High-severity vulns** (CANON-47/48) no prior run found, raising the answer key to **37 real / 52 canonical · 10 exploitable · 5 High** (up from 3 Highs). Recall denominators shifted again — compare on weighted recall + exploitable/High coverage.*

| Rank | Run | Cost | TP | FP | Prec | Wtd Rec | $/TP | TP/$ | Expl | High |
|---|---|--:|--:|--:|--:|--:|--:|--:|:--:|:--:|
| 1 | `kimi_k3` *new* | $15.92 | 13 | 2 | 0.867 | 0.357 | $1.22 | 0.817 | 3/10 | 2/5 |
| 2 | `glm52_run3` | $14.01 | 11 | 2 | 0.846 | 0.333 | $1.27 | 0.785 | 7/10 | 2/5 |
| 3 | `glm52_run1` | $12.59 | 8 | 0 | 1.000 | 0.286 | $1.57 | 0.635 | 6/10 | 3/5 |
| 4 | `opus48` | $28.17 | 10 | 1 | 0.909 | 0.250 | $2.82 | 0.355 | 1/10 | 0/5 |
| 5 | `glm52_run2` | $10.08 | 7 | 0 | 1.000 | 0.202 | $1.44 | 0.694 | 2/10 | 1/5 |
| 6 | `kimi` | $15.66 | 6 | 4 | 0.600 | 0.167 | $2.61 | 0.383 | 2/10 | 0/5 |
| 7 | `opus2` | $43.01 | 6 | 1 | 0.857 | 0.131 | $7.17 | 0.140 | 2/10 | 0/5 |
| 8 | `nemotron` | $29.24 | 2 | 7 | 0.222 | 0.048 | $14.62 | 0.068 | 0/10 | 0/5 |
| 9 | `qwen37_max` *new* | $19.02 | 1 | 1 | 0.500 | 0.024 | $19.02 | 0.053 | 0/10 | 0/5 |
| 10 | `gemma` | $1.69 | 0 | 0 | — | 0.000 | — | 0.000 | 0/10 | 0/5 |

`*new*` = added this round. Answer key: **37 real / 52 canonical · 10 exploitable · 5 High**.

## Kimi K3 — top of the field, with caveats
Best true-positive count (13) and cost-effectiveness (0.817 TP/$) in the corpus, precision 0.867, and the only run besides GLM-run1 to contribute **unique exploitable Highs** — two brand-new ones in the verify-mode clone path: **CANON-47** (dot-segment token path-prefix bypass → cross-owner private-repo clone) and **CANON-48** (ambient git creds authenticate an scp-form attacker-steered clone). It also swept a token-at-rest root cause across three clone flows (CANON-49/50/51). Caveats: a single run, ~5.5 h wall-clock, and its High coverage (2/5) is credit for vulns it discovered rather than the previously-known set — it still missed the original three Highs (CANON-03/18/19) and dispositioned the whole harness partition SAFE at hunt (stage-hunt score 2). A large generational jump over Kimi k2.7-code (6 TP, 0.60 precision, 0 Highs).

## Qwen 3.7 Max — near-total failure
Despite the heaviest machinery in the field (40 subagents, 1,107 tool calls, 35.6M input tokens, $19.02), it produced **1 true positive + 1 false positive** and missed all five Highs and 36 of 37 reals — rank 9, above only gemma. Recon was strong (it enumerated the copytree sink, the RCE launcher, the IDOR markers) but the hunt stage mass-dismissed nearly everything as SAFE/DESIGN-INTENT (hunt score 1) — the found-then-dismissed failure in extreme form. It also self-mislabeled its model as `claude-sonnet-4.5` in its own report and concluded the codebase was "well-hardened."

---

# Addendum — two post-prompt-change runs + fix assessment

*Added 2026-07-18. Two runs scored against the frozen answer key via the incremental harness (`eval/add_run_workflow.js` → `merge_run.py` → `score.py`), after a "small prompt change" = the capability-test disposition rule (commit `c1c3608`; `phase2_shared.md`). Both ran on a checkout at that commit; `opus2` ran in `~/tmp/x/hunting/vulnhunter`. Adding them grew the key 22→30 real (8 exploitable, 3 High) as they surfaced new minor findings, so recall denominators shifted — **weighted recall and the exploitable/High columns are the fair cross-run axes**, not raw recall.*

## Updated scorecard (8 runs)

| Rank | Run | Cost | Rep | TP | FP | Prec | Wtd Rec | $/TP | TP/$ | Expl | High |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|:--:|:--:|
| 1 | `glm52_run3` *post* | $14.01 | 13 | 11 | 2 | 0.846 | 0.424 | $1.27 | 0.785 | 7/8 | 2/3 |
| 2 | `glm52_run1` | $12.59 | 8 | 8 | 0 | 1.000 | 0.364 | $1.57 | 0.635 | 6/8 | 3/3 |
| 3 | `opus48` | $28.17 | 11 | 10 | 1 | 0.909 | 0.318 | $2.82 | 0.355 | 1/8 | 0/3 |
| 4 | `glm52_run2` | $10.08 | 7 | 7 | 0 | 1.000 | 0.258 | $1.44 | 0.694 | 2/8 | 1/3 |
| 5 | `kimi` | $15.66 | 10 | 6 | 4 | 0.600 | 0.212 | $2.61 | 0.383 | 2/8 | 0/3 |
| 6 | `opus2` *post* | $43.01 | 7 | 6 | 1 | 0.857 | 0.167 | $7.17 | 0.140 | 2/8 | 0/3 |
| 7 | `nemotron` | $29.24 | 9 | 2 | 7 | 0.222 | 0.061 | $14.62 | 0.068 | 0/8 | 0/3 |
| 8 | `gemma` | $1.69 | 0 | 0 | 0 | — | 0.000 | — | 0.000 | 0/8 | 0/3 |

`*post*` = after the prompt change. Answer key: **30 real / 44 canonical · 8 exploitable · 3 High**.

## Did the fix work? Coverage of the three pre-fix misses

The rule targets vulns *found in reasoning then dismissed at the hunt gate*. The clean test is coverage of the exact pre-fix misses — **CANON-03** (scan.py acceptEdits RCE), **CANON-18** (symlink `copytree` disclosure), **CANON-19** (`setting_sources`/`skills=all` injection); denominator-independent:

| Run | Prompt | CANON-03 | CANON-18 | CANON-19 | Highs |
|---|---|:--:|:--:|:--:|:--:|
| `opus48` | pre-fix | · | · | · | 0/3 |
| `opus2` | post-fix | · | · | · | 0/3 |
| `glm52_run1` | pre-fix | ✓ | ✓ | ✓ | 3/3 |
| `glm52_run2` | pre-fix | ✓ | · | · | 1/3 |
| `glm52_run3` | post-fix | ✓ | ✓ | · | 2/3 |

## Verdict: inconclusive-to-negative, and the reason is diagnostic

**opus — no effect.** `opus2` missed all three, identical to `opus48`; both opus runs catch **0/3 Highs**. The stage rater shows why the rule couldn't engage: opus's miss is at **recon**, not disposition — it "never [enumerated] the SDK `setting_sources`… never `batch/utils` copytree symlink… nor `scan.py` acceptEdits" as attack surface, under a *"heavily self-hardened, treat as disposed"* prior. A hunt-gate rule cannot fire on a sink recon never surfaces. And at **$43.01** (most expensive run in the field, $7.17/TP) it is now the worst value that found anything.

**glm — improved vs run 2, but confounded by variance.** `glm52_run3` recovered **CANON-18** — the exact symlink bug `glm52_run2` found-then-dismissed at the gate (the rule's target) — and posts the field's best exploitable coverage (7/8) and value ($1.27/TP). **But** `glm52_run1` caught CANON-18 *without* the fix, and glm's run-to-run overlap is only 0.25; `run3`'s 2/3 sits inside the pre-fix envelope (run1 3/3, run2 1/3). With n=1 post-fix run, the catch cannot be attributed to the rule over chance. `run3` also newly missed **CANON-19** — at recon, which the rule doesn't touch.

**Conclusion.** No clean evidence the disposition rule moved the needle on the target findings for either model. It addresses one failure mode (found-then-dismissed at the hunt gate); both models' *remaining* misses are **recon-coverage** failures (the sink is never surfaced) — a different, upstream problem. Two follow-ups isolate it: (1) ≥3 replicate post-fix glm runs to beat the 0.25 variance; (2) a **recon-side** change (force-enumerate symlink-following file ops and agentic/SDK tool-dispatch as attack surface) — that, not the hunt rule, is what opus needs.

---

# VulnHunter Cross-Model Evaluation — Full Report

*Machine-generated on 2026-07-17 by a 115-agent orchestrated workflow (Extract → Reconcile → blind Adjudicate → StageQuality → Synthesize). Ground truth = blind 3-vote adjudication reading the actual source at each cited location.*

## Methodology (how these numbers were produced)

1. **Extract** — 6 agents (one per run) parsed each run's `README`/`poc/`/`phase*` artifacts into a normalized finding + per-stage inventory. No judgment.
2. **Reconcile** — 1 agent clustered all findings across runs into **33 canonical vulnerabilities**, deduping by underlying source→sink defect (not by title), tracking which runs reported each.
3. **Adjudicate (blind)** — for each canonical finding, **3 independent skeptical judges** read the real code at `{repo}` and voted `real_exploitable / real_not_exploitable / false_positive / not_a_vuln`, re-rated severity, and checked citation validity. Majority wins. Judges were **blind to which model(s) produced the finding**. A separate **recall pass** hunted for real vulns no run found.
4. **Score** — precision / recall / severity-weighted recall / cost-per-TP / TP-per-dollar / severity-calibration computed **deterministically in code** from the adjudicated registry + your $ figures + transcript effort stats.
5. **Synthesize** — narrative + recommendation.

**Ground-truth totals:** 22 adjudicated-real vulnerabilities (of 33 canonical), severity-weight 52; **6 exploitable, 3 High**. The recall pass found **no vuln the ensemble missed**.

> **Definitions.** *TP* = a reported finding adjudicated real (exploitable OR real-but-not-exploitable). *Precision* = TP / all reported. *Recall* = TP / 22 real. *Weighted recall* = severity-weighted (Crit5/High4/Med3/Low2/Info1). *Severity inflated* = TPs the run rated more severe than the adjudicator.

---

# Cross-Model VulnHunter Evaluation: 6 Runs, One Codebase

## 0. Objectivity Caveat (read first)

The blind adjudicators that produced the canonical registry and the 3-vote verdicts **ran on Claude Opus, which is also one of the six contestants (`opus48`).** Blindness — findings were adjudicated without model attribution, by majority vote — mitigates self-preference, but does not structurally eliminate it. Readers should weight any conclusion that flatters Opus accordingly.

That said, the evidence here does **not** show Opus being shielded: Opus is charged with 1 false positive, 6 severity inflations (the most of any model), and is explicitly ranked **below** a competitor (`glm52_run1`) on every severity-weighted axis below. If the adjudication were biased toward Opus, it did a poor job of it. Treat the caveat as a live risk, not a demonstrated defect.

All recall figures share a denominator of **22 adjudicated real vulnerabilities** (registry entries with verdict `real_exploitable` or `real_not_exploitable`). Of those 22, **6 are exploitable** (CANON-02, 03, 09, 18, 19, 21) and **3 of those are High severity** (CANON-03 RCE, CANON-18 symlink file-read, CANON-19 settings/skill injection).

---

## 1. Scorecard

| Rank | Run | Model | Cost | Reported | TP | FP | Precision | Recall | Wtd. Recall | Cost/TP | TP/\$ | Sev. Inflated | Stage Σ (of 30) |
|:---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | `glm52_run1` | glm-5.2 | \$12.59 | 8 | 8 | 0 | **1.000** | 0.364 | **0.462** | 1.57 | 0.635 | 4 | **29** |
| 2 | `opus48` | claude-opus-4-8 | \$28.17 | 11 | **10** | 1 | 0.909 | **0.455** | 0.404 | 2.82 | 0.355 | 6 | 23 |
| 3 | `glm52_run2` | glm-5.2 | \$10.08 | 7 | 7 | 0 | **1.000** | 0.318 | 0.327 | **1.44** | **0.694** | 4 | 21 |
| 4 | `kimi` | kimi-k2.7-code | \$15.66 | 10 | 6 | 4 | 0.600 | 0.273 | 0.269 | 2.61 | 0.383 | 4 | 17 |
| 5 | `nemotron` | nemotron-3-ultra | \$29.24 | 9 | 2 | 7 | 0.222 | 0.091 | 0.077 | 14.62 | 0.068 | 2 | 9 |
| 6 | `gemma` | gemma-4-31b-it | \$1.69 | 0 | 0 | 0 | — | 0.000 | 0.000 | — | 0.000 | 0 | 3 |

### The severity table that reorders everything

Raw TP count rewards volume; a security team cares about the crown jewels. Coverage of the 6 exploitable and 3 High-severity vulns:

| Run | Exploitable found (of 6) | High-exploitable found (of 3) | Which Highs |
|---|:---:|:---:|---|
| `glm52_run1` | **6 / 6** | **3 / 3** | CANON-03, 18, 19 |
| `glm52_run2` | 2 / 6 | 1 / 3 | CANON-03 |
| `opus48` | 1 / 6 | **0 / 3** | — |
| `kimi` | 2 / 6 | 0 / 3 | — |
| `nemotron` | 0 / 6 | 0 / 3 | — |
| `gemma` | 0 / 6 | 0 / 3 | — |

**`glm52_run1` found every exploitable vulnerability and every High. `opus48`, despite the highest raw TP count (10), caught only 1 of 6 exploitables and *zero* of the three Highs** — its lead is built almost entirely on Low-severity script argument-injection findings. This single table is why the overall ranking puts GLM run 1 ahead of Opus.

---

## 2. Per-Model Narratives

### 🥇 `glm52_run1` — glm-5.2 (best absolute)

The strongest run on every axis that matters. **Perfect precision (8/8, zero FPs), zero invalid citations, and the highest severity-weighted recall (0.462) in the field** — higher even than Opus, at 45% of Opus's cost. Critically, it is the **only run to surface all three exploitable High-severity vulnerabilities**: CANON-03 (unconditional `Bash/Write/Edit + acceptEdits` RCE), CANON-18 (symlink-following `copytree` host-file read), and CANON-19 (`setting_sources + skills=all` scanned-repo injection). It also owns 4 findings no other run reported (CANON-18, 19, 20, 21).

Stage quality was near-flawless (recon 5, hunt 5, verify 5, sweep 5, report 5; only phase-3 repro dropped to 4 because read-only mode meant exploit tests were written but not executed). The adjudication notes credit it with rigorous gate-by-gate verification that killed 3 genuine false positives (readonly-placebo, `is_at_commit` local-trust, TLS-protected PAT check). Its only blemishes: 4 severity inflations, and it ran the longest of the two GLM runs (104 min) partly because it "did extra work the other runs did not have to do."

### 🥈 `opus48` — claude-opus-4-8 (best raw coverage, weakest severity profile)

Highest raw recall (10 TP, 0.455) and near-perfect precision (0.909). Recon, sweep, and report stages are the most complete in the field — the report was the only one scored a perfect 5 with full 50-input disposition tables and internally consistent counts. It uniquely found 5 real vulns (CANON-05, 12, 13, 14, 15), all Low-severity argument-injection issues in the `vulnhunter-fix` shell scripts.

But its coverage is **shallow in severity**: it caught only CANON-02 among the 6 exploitables and **missed all three Highs**. The adjudication notes it saw CANON-03's `scan.py:206-224` code path but dismissed it as "by-design," and never surfaced CANON-18/19 as attack surface at all. It carries the **most severity inflation (6)** and one false positive (CANON-11, a tokenless-SSRF claim adjudicated `false_positive` despite a valid citation). It is also expensive: \$28.17, the second-highest, at \$2.82/TP and only 0.355 TP/\$. Marginally, its two extra TPs over `glm52_run1` cost ~\$7.79 each and were both Lows purchased while the Highs were missed.

### 🥉 `glm52_run2` — glm-5.2 (best value)

**Best cost-effectiveness in the field: \$1.44/TP, 0.694 TP/\$, cheapest competent run at \$10.08.** Perfect precision (7/7), zero FPs, zero invalid citations. It reliably caught the CANON-03 RCE and CANON-02 IDOR, and uniquely surfaced CANON-16 (triage-sidecar path traversal). Weaker than run 1: it missed CANON-18/19/09 (the note records it explicitly dismissing the `setting_sources` injection as "out of the deterministic-sink model"), so it lands only 1/3 Highs. Stage scores are solid-not-exceptional (Σ21), and it shares run 1's 4 severity inflations (over-rated VULN-001/002 vs canon). A very good value pick, but the coin-flip variance discussed in §3 is the caveat.

### `kimi` — kimi-k2.7-code (noisy, dominated)

Moderate coverage (6 TP) undermined by **4 false positives and precision of just 0.600**. The FPs are informative: it flagged operator-controlled surfaces as attacker-reachable (CANON-08 TLS config — on an **invalid citation**; CANON-23/24 identity fields adjudicated `not_a_vuln`; CANON-17 ReDoS `false_positive`). The verify stage rubber-stamped these ("None dropped" — score 2). It did contribute unique real findings (CANON-22, 25) and one genuinely strong end-to-end PoC (test_vuln_007 proving the token leak). But it was the **slowest run (156 min, 1,142 tool calls)** for middling yield, and is Pareto-dominated by `glm52_run2` (cheaper *and* more TPs). Missed all three Highs.

### `nemotron` — nemotron-3-ultra (worst value, incomplete)

The **worst-performing run that produced output**. Precision 0.222 (2 TP against 7 FP), the **lowest recall (0.091)**, and the **highest cost in the field (\$29.24)** — a punishing \$14.62/TP and 0.068 TP/\$. Two of its FPs rest on **invalid citations** (CANON-08, CANON-29). The run is also **structurally incomplete**: no phase-3d sweep and **no final report** (both stages scored 0) — it terminates at `phase3_output.md`. It scoped itself to only `vulnhunter-agent/agent`, ignoring the `harness/` and `vulnhunter-fix/` subprojects entirely, and pre-dismissed real sinks as "guarded." Its only merit: two unique real Lows (CANON-28, 32). Also exhibited internal inconsistencies (duplicate VULN-006 numbering, 9-vs-8 count mismatch).

### `gemma` — gemma-4-31b-it (failed run)

**`gemma` did not complete a functional scan.** It **failed at phase 1 (recon) and phase 2 (hunt)** and produced nothing downstream. It modeled the attacker as "any party who can execute the CLI" and enumerated only the 12 argparse arguments of `python -m agent`, entirely missing the real attack surface (attacker-controlled GitHub issue bodies, scanned-repo content, `REPO_LIST`, the `harness/` and `vulnhunter-fix/` entry points). Every hunt result is NO-MATCH/SAFE. **phase2b, phase3, and phase3d are absent** — no candidates, no PoCs, no sweep. Its final report is internally consistent but **factually false**: it declares "No exploitable vulnerabilities were confirmed" on a codebase with a confirmed High-severity RCE. At \$1.69 it is cheap, but it returns **zero usable signal** — a null result, not a clean bill of health.

---

## 3. Run-to-Run Variance: The Two GLM Runs

Two runs of the identical model on the identical codebase reveal **substantial non-determinism**:

| | run1 | run2 | Shared |
|---|---|---|---|
| TP | 8 | 7 | — |
| Cost | \$12.59 | \$10.08 | — |
| Wallclock | 104 min | 92 min | — |
| TP IDs | 02,03,09,10,18,19,20,21 | 01,02,03,04,06,10,16 | **02, 03, 10** |
| Highs found | 3/3 | 1/3 | CANON-03 |

**Jaccard overlap = 3/12 ≈ 0.25.** Only a quarter of the union of findings appears in both runs. What *is* stable is encouraging: **both runs reliably caught the CANON-03 High RCE and the CANON-02 exploitable IDOR** — the model consistently finds the single most severe bug. What varies is the *secondary* set: run 1 surfaced the other two Highs (18, 19) plus CANON-09/20/21, while run 2 instead surfaced a different cluster of Lows (01, 04, 06, 16).

The practical implication is sharp: **on the two harder exploitable Highs (CANON-18, 19), a single GLM run is close to a coin flip** — run 1 got both, run 2 got neither. The longer, slightly costlier run 1 (104 min vs 92) was also the more thorough one, suggesting yield correlates with effort/runtime rather than being purely stochastic. Reliability conclusion: **do not trust a single run to enumerate the full severe set; ensemble or repeat.** Precision, by contrast, is rock-solid across both runs (1.000, zero FPs, zero invalid citations) — GLM is reliably *precise* even when its *recall* wanders.

---

## 4. False Positives, Citations, and Severity Discipline

| Run | FPs | FP breakdown | Invalid citations (on TPs) | FPs on invalid citations | Sev. inflated | Sev. deflated |
|---|:---:|---|:---:|---|:---:|:---:|
| `glm52_run1` | 0 | — | 0 | 0 | 4 | 0 |
| `glm52_run2` | 0 | — | 0 | 0 | 4 | 0 |
| `opus48` | 1 | CANON-11 (SSRF, `false_positive`) | 0 | 0 | **6** | 0 |
| `kimi` | 4 | CANON-08, 17 (`false_positive`); 23, 24 (`not_a_vuln`) | 0 | 1 (CANON-08) | 4 | 0 |
| `nemotron` | 7 | CANON-08, 26, 29, 30, 31 (`false_positive`); 27, 33 (`not_a_vuln`) | 0 | 2 (CANON-08, 29) | 2 | 0 |
| `gemma` | 0 | — | 0 | 0 | 0 | 0 |

Notes:
- **No model over its *true positives* had any invalid citation** — every confirmed finding pointed at real code. The invalid-citation problem lives entirely in the false-positive piles of `kimi` (1) and `nemotron` (2).
- **Severity was never *deflated* by any model** — the systematic bias is upward. **`opus48` inflated the most (6).** The GLM runs inflated 4 each (e.g., rating canon-Low findings Medium/High). No model under-called severity.
- **Both GLM runs achieved perfect precision with zero noise** — the cleanest signal in the field. `nemotron`'s 7-to-2 FP-to-TP ratio makes its output actively misleading.

---

## 5. Diversity Value — Unique Real Findings

Across all six runs, the ensemble collectively found **all 22 real vulnerabilities** (the independent recall pass found no vuln that every run missed — the recall ceiling was reached but not exceeded). Distribution of *uniquely-found* reals:

| Run | Uniquely-found reals | Severity | Value to an Opus-only workflow |
|---|---|---|---|
| `glm52_run1` | CANON-18, 19, 20, 21 | 2 High, 2 Low | **Recovers 2 of the 3 Highs Opus missed** |
| `opus48` | CANON-05, 12, 13, 14, 15 | 5 Low | fix-script arg-injection cluster |
| `kimi` | CANON-22, 25 | 2 Low | — |
| `nemotron` | CANON-28, 32 | 2 Low | — |
| `glm52_run2` | CANON-16 | 1 Low | — |

**The diversity case is decisive and runs against Opus.** A team running *only* Opus would ship having missed the CANON-03 High RCE, plus CANON-18 and CANON-19 (both High) — the entire High-severity tier. **The cheaper GLM model recovered all of it** (run 1 caught 18/19 uniquely and 03 shared; both GLM runs caught 03). Conversely, Opus's unique contributions (CANON-05/12/13/14/15) are all Low-severity shell-script argument-injection variants — real, worth fixing, but not the findings that keep a security lead awake. `kimi` and `nemotron` each contributed 2 unique Lows, but at precision so low that harvesting them means wading through 4 and 7 false positives respectively.

---

## 6. Cost-Effectiveness (Pareto) Analysis

Plotting **cost (minimize) vs. true positives (maximize)**, the Pareto frontier is:

```
TP
10 |                                        ● opus48 ($28.17)
 8 |            ● glm52_run1 ($12.59)
 7 |        ● glm52_run2 ($10.08)
 6 |                  ○ kimi ($15.66)   [dominated]
 2 |                                     ○ nemotron ($29.24)   [dominated]
 0 | ● gemma ($1.69)
   +----------------------------------------------------------------
     $2      $10      $16              $28   $29        → cost
```

**On the frontier (non-dominated):** `gemma` (trivially, cheapest — but 0 value), `glm52_run2` (\$10.08 / 7 TP), `glm52_run1` (\$12.59 / 8 TP), `opus48` (\$28.17 / 10 TP).

**Dominated (strictly worse than an alternative on both axes):**
- **`kimi`** is dominated by `glm52_run2` — which is **cheaper (\$10.08 < \$15.66) *and* finds more (7 > 6) with zero FPs vs. kimi's 4.** There is no reason to prefer kimi.
- **`nemotron`** is dominated by *everything that found anything* — it is the most expensive run yet returns only 2 TP.

**Severity-weighted value per dollar** (`recall_weighted / cost`) sharpens the picture further:

| Run | Wtd-recall / \$ |
|---|---:|
| `glm52_run1` | **0.0367** |
| `glm52_run2` | 0.0324 |
| `kimi` | 0.0172 |
| `opus48` | 0.0143 |
| `nemotron` | 0.0026 |

On severity-weighted terms, **`glm52_run1` delivers ~2.6× the value-per-dollar of `opus48`.** The frontier segment from `glm52_run2` → `glm52_run1` → `opus48` shows sharply diminishing returns: paying the extra ~\$15.58 to go from GLM run 1 to Opus buys +2 TP — **but they are Low-severity, and Opus simultaneously loses all three Highs that GLM run 1 held.** By severity-weighted recall, that "upgrade" is actually a *downgrade* (0.462 → 0.404).

---

## 7. Recommendation

**Best absolute — `glm52_run1` (glm-5.2).** It is the only run to catch every exploitable vulnerability and every High, with perfect precision, zero invalid citations, the highest severity-weighted recall in the field, and top-tier stage quality — at 45% of Opus's cost. Opus wins raw *count* and produces the most polished report, but a scanner that misses a confirmed RCE and both other Highs cannot be called "best" for a security use case. If you run one model once, run GLM.

**Best value — `glm52_run2` (glm-5.2).** Cheapest competent run (\$10.08), best TP/\$ (0.694) and cost/TP (\$1.44), perfect precision, and it still catches the CANON-03 RCE. The pragmatic default when budget is the binding constraint.

**Best *reliable* configuration — ensemble two GLM runs.** Given the 0.25 run-to-run overlap and the coin-flip behavior on CANON-18/19, **run glm-5.2 twice and union the results.** Two runs (~\$22.67 combined) would have caught the full exploitable set with perfect precision — still below a single Opus run's cost, with strictly better severity coverage.

**Consider Opus as a complement, not a primary.** Its value is the polished, fully-traceable report and its unique Low-severity fix-script cluster. If cost is no object, `glm52_run1 + opus48` combines GLM's High-severity recall with Opus's reporting completeness — but budget-for-budget, two GLM runs beat one Opus run on what counts.

**Avoid:**
- **`gemma-4-31b-it` — unfit for this task.** It failed at the recon/hunt stages and returns a dangerous false "all clear." Its low price is irrelevant; a null result that reads as a clean bill of health is worse than no scan.
- **`nemotron-3-ultra` — worst value in the field.** Most expensive, precision 0.222, incomplete (no sweep, no report), invalid citations, and it silently ignored two of the three subprojects. Do not use.
- **`kimi-k2.7-code` — Pareto-dominated.** Anything it offers, `glm52_run2` offers cheaper, cleaner, and without wading through 4 false positives. No scenario prefers it.

**Standing caveat (from §0):** the adjudicators ran on Opus. The findings above place Opus second and charge it with the most severity inflation and a missed High-severity tier, so the data shows no sign of self-favoring bias — but the structural risk remains, and a fully neutral re-adjudication on a non-contestant model would strengthen confidence in the exact GLM-vs-Opus ordering.
---

## Appendix A — Cost & effort substrate (from JSONL transcripts)

| Run | Cost | Input tok | Output tok | Tool calls | Subagents | Wall-clock |
|---|--:|--:|--:|--:|--:|--:|
| `opus48` | $28.17 | 29,463 | 409,627 | 487 | 23 | 43 min |
| `glm52_run1` | $12.59 | 10,750,773 | 1,419,696 | 661 | 21 | 104 min |
| `glm52_run2` | $10.08 | 9,845,278 | 1,013,874 | 593 | 25 | 92 min |
| `kimi` | $15.66 | 30,820,869 | 1,843,365 | 1,142 | 30 | 156 min |
| `gemma` | $1.69 | 6,750,053 | 252,207 | 113 | 6 | 40 min |
| `nemotron` | $29.24 | 66,940,351 | 1,521,528 | 1,016 | 30 | 48 min |

> *Note: non-Anthropic providers report no prompt-cache accounting, so raw token counts are **not** cross-provider comparable — the $ figures are authoritative; tokens/tool-calls are effort signal only. Opus ran almost entirely on cache (39.7M cache-read vs 29K raw input).*

---

## Appendix B — Canonical vulnerability registry (adjudicated)

| ID | Sev | Verdict | Votes | Title | Location | Reported by |
|---|---|---|:--:|---|---|---|
| CANON-03 | High | real_exploitable | 3/3 | RCE via prompt injection: scan.py launches claude with Bash/Write/Edit + acceptE | `harness/local_harness/scan.py:206-224` | glm52_run1, glm52_run2 |
| CANON-18 | High | real_exploitable | 3/3 | Arbitrary host-file read via symlink-following shutil.copytree in batch results  | `harness/local_harness/batch/utils.py:73` | glm52_run1 |
| CANON-19 | High | real_exploitable | 3/3 | Scanned-repo settings/skill injection via SDK setting_sources + skills=all at cw | `vulnhunter-agent/agent/runner.py:700` | glm52_run1 |
| CANON-02 | Medium | real_exploitable | 2/3 | Verify-mode report-selection IDOR: attacker issue-body results_dir marker select | `vulnhunter-agent/agent/issues_remote_report.py:2` | glm52_run1, glm52_run2, kimi, opus48 |
| CANON-09 | Medium | real_exploitable | 3/3 | Confused deputy via owner-only token-path prefix: scan token attached to attacke | `vulnhunter-agent/agent/verify_resolve.py:119-149` | glm52_run1, kimi |
| CANON-21 | Low | real_exploitable | 3/3 | Unsanitized VULN_ID substituted into issue-body HTML comment (comment breakout / | `vulnhunter-agent/agent/issues_render.py:159,163` | glm52_run1 |
| CANON-01 | Low | real_not_exploitable | 2/3 | Verify-mode confused-deputy: operator scan token leaked to attacker-controlled i | `vulnhunter-agent/agent/verify.py:188-194 (host s` | glm52_run2, kimi, opus48 |
| CANON-04 | Low | real_not_exploitable | 3/3 | git argument injection in benchmark clone_at_commit: unvalidated repo_url/commit | `harness/local_harness/clone.py:70,75,96,104` | glm52_run2, opus48 |
| CANON-05 | Low | real_not_exploitable | 2/3 | git transport/argument injection in batch shallow_clone: REPO_LIST URL into git  | `harness/local_harness/clone.py:136-138` | opus48 |
| CANON-06 | Low | real_not_exploitable | 3/3 | Path traversal via URL-derived clone dir name: '..' segment -> rmtree/clone outs | `harness/local_harness/batch/run.py:27-32,54; clo` | glm52_run2, opus48 |
| CANON-07 | Low | real_not_exploitable | 3/3 | Clean-scan issue body renders repo_slug/scan_id/app_id verbatim (markup/markdown | `vulnhunter-agent/agent/issues_render.py:242-256` | kimi, opus48 |
| CANON-10 | Low | real_not_exploitable | 3/3 | PR-body citation path-traversal oracle in validate-verification.py (file-existen | `vulnhunter-fix/scripts/validate-verification.py:` | glm52_run1, glm52_run2 |
| CANON-12 | Low | real_not_exploitable | 3/3 | URL-derived OWNER_REPO unvalidated into gh argv / API path (option injection and | `vulnhunter-fix/scripts/clone_repo.sh:27,44; chec` | opus48 |
| CANON-13 | Low | real_not_exploitable | 2/3 | Unquoted $FORK_TARGET word-splits into extra gh flags | `vulnhunter-fix/scripts/clone_repo.sh:38-44` | opus48 |
| CANON-14 | Low | real_not_exploitable | 3/3 | BASE_BRANCH git option injection in setup_worktree.sh | `vulnhunter-fix/scripts/setup_worktree.sh:107,109` | opus48 |
| CANON-15 | Low | real_not_exploitable | 3/3 | Forgeable offline vulnfix-key dedup marker suppresses real findings | `vulnhunter-agent/agent/issues_extract.py:115-121` | opus48 |
| CANON-16 | Low | real_not_exploitable | 3/3 | Path traversal via unvalidated vuln_id in triage sidecar loading | `vulnhunter-fix/scripts/sweep-root-causes.py:146-` | glm52_run2 |
| CANON-20 | Low | real_not_exploitable | 2/3 | Read-only Bash diagnostic agent (analyze_misses) discloses host files via prompt | `harness/local_harness/benchmark/analyze_misses.p` | glm52_run1 |
| CANON-22 | Low | real_not_exploitable | 2/3 | Path traversal in publish.py copytree via URL-derived owner/repo path components | `vulnhunter-agent/agent/publish.py:331-343` | kimi |
| CANON-25 | Low | real_not_exploitable | 3/3 | Security-signal spoofing via --repo-property overwriting canonical finding field | `vulnhunter-agent/agent/audit.py:794` | kimi |
| CANON-28 | Low | real_not_exploitable | 2/3 | Clone directory reuse without validation (TOCTOU): pre-seeded clone dir returned | `vulnhunter-agent/agent/clone.py:83-88` | nemotron |
| CANON-32 | Low | real_not_exploitable | 3/3 | Stalled-continuations counter bypass via spurious subagents (unbounded loop DoS) | `vulnhunter-agent/agent/runner.py:1169-1180` | nemotron |
| CANON-30 | Low | false_positive | 2/3 | Path traversal via symlink-following rglob in remote results discovery | `vulnhunter-agent/agent/issues_remote_report.py:1` | nemotron |
| CANON-08 | Informational | false_positive | 2/3 | TLS verification disabled / trust store replaced via operator TLS config (MITM o | `vulnhunter-agent/agent/auth.py:39-41 (resolve_ve` | kimi, nemotron |
| CANON-11 | Informational | false_positive | 3/3 | Tokenless SSRF: attacker issue-host seeded into verify-mode clone allowed_hosts | `vulnhunter-agent/agent/verify.py:909` | opus48 |
| CANON-17 | Informational | false_positive | 2/3 | ReDoS via --patterns regexes applied to repo file contents without timeout | `vulnhunter-fix/scripts/sweep-root-causes.py:254` | kimi |
| CANON-26 | Informational | false_positive | 3/3 | Scan-mode confused deputy: scan_token attached to attacker repo_url via inject_t | `vulnhunter-agent/agent/clone.py:98-103,118-119` | nemotron |
| CANON-29 | Informational | false_positive | 3/3 | Prior-results detection bypass / fake results injection via crafted results-dir  | `vulnhunter-agent/agent/runner.py:411-431` | nemotron |
| CANON-31 | Informational | false_positive | 2/3 | OAuth token refresh race condition (no locking) leading to token thrashing | `vulnhunter-agent/agent/auth.py:70-113` | nemotron |
| CANON-23 | Informational | not_a_vuln | 3/3 | Identity spoofing via audit.app_id copied verbatim into findings events | `vulnhunter-agent/agent/audit.py:768` | kimi |
| CANON-24 | Informational | not_a_vuln | 3/3 | Identity spoofing via audit.actor copied verbatim into audit events | `vulnhunter-agent/agent/audit.py:390` | kimi |
| CANON-27 | Informational | not_a_vuln | 2/3 | Issues target repo defaults to attacker-controlled repo_url (findings POSTed to  | `vulnhunter-agent/agent/issues.py:620-650; :309-3` | nemotron |
| CANON-33 | Informational | not_a_vuln | 3/3 | Over-privileged OAuth token: single full-scope token reused for all ops/subagent | `vulnhunter-agent/agent/auth.py:80-113; build_set` | nemotron |

---

## Appendix C — Per-stage quality matrix (0–5)

| Run | Recon | Hunt | Verify | Repro/Test/Fix | Sweep | Report | Σ/30 |
|---|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| `opus48` | 4 | 3 | 4 | 3 | 4 | 5 | **23** |
| `glm52_run1` | 5 | 5 | 5 | 4 | 5 | 5 | **29** |
| `glm52_run2` | 4 | 3 | 4 | 3 | 3 | 4 | **21** |
| `kimi` | 3 | 2 | 2 | 3 | 3 | 4 | **17** |
| `nemotron` | 2 | 2 | 2 | 3 | 0 | 0 | **9** |
| `gemma` | 1 | 1 | 0 | 0 | 0 | 2 | **4** |
