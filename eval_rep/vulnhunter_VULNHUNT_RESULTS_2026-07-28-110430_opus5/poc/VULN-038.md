# VULN-038 — verify mode's "locked, always read-only" allow-list grants `Write` and `Edit` with `acceptEdits` and no directory bound

> **NOT EXECUTED.** This scan is READ-ONLY. No project code was run and no exploit
> test was executed. The finding is **configuration-provable**: it is established
> entirely by reading the tool grant at `verify_runner.py:75-82,270-272` against the
> comment that documents it, at commit `8c2e20a`.
>
> Discovered by the **Phase 3d root-cause sweep** for root cause RC-7 (subprocess /
> agent permission grants broader than the task requires), seeded by VULN-012 and
> VULN-016, and for RC-5 (a documented control that does not control), seeded by
> VULN-013.

| | |
|---|---|
| **Severity** | Medium |
| **CWE** | CWE-693 (Protection Mechanism Failure); secondary CWE-441 (confused deputy) |
| **Sink** | `vulnhunter-agent/agent/verify_runner.py:270-272` (grant defined at `:75-82`) |
| **Attacker** | AP-B — GitHub issue participant (lowest-privilege remote profile), via M |
| **Baseline capability** | "Can post an issue comment" |
| **Capability gained** | Model-directed `Write` / `Edit` to any path the agent process can write, auto-approved, in a mode the source comment declares "always read-only" |

---

## 1. The defect

```python
# vulnhunter-agent/agent/verify_runner.py:75-82
_VERIFY_ALLOWED_TOOLS: tuple[str, ...] = (
    "Read",
    "Write",      # <-- write
    "Edit",       # <-- write
    "Glob",
    "Grep",
    "Agent",
)

# vulnhunter-agent/agent/verify_runner.py:266-280
options = ClaudeAgentOptions(
    # Locked allow-list — verify mode is always read-only; no
    # CLI flag widens this set. The skill is responsible for
    # reading/writing only under cwd / out_dir.
    tools=list(_VERIFY_ALLOWED_TOOLS),
    allowed_tools=list(_VERIFY_ALLOWED_TOOLS),
    permission_mode=config.scan.permission_mode,   # default "acceptEdits"
    ...
    cwd=str(cwd),
)
```

Three claims in that comment are each false:

1. **"always read-only"** — `Write` and `Edit` are in both `tools` and
   `allowed_tools`. `allowed_tools` is the *auto-approval* list, so with
   `permission_mode="acceptEdits"` (the default at `config.py:575-577`) every
   `Write` and `Edit` is applied with no prompt.
2. **"no CLI flag widens this set"** — the *permission mode* is not locked at all:
   it reads `config.scan.permission_mode`, and the generic env override
   `VULNHUNT_SCAN_PERMISSION_MODE` (`config.py:391`, `_resolve`) can set it to
   `bypassPermissions`. Only the tool *list* is a constant.
3. **"The skill is responsible for reading/writing only under cwd / out_dir"** — a
   responsibility assigned to a prompt is not an enforcement. `cwd` scopes where
   relative paths resolve; it does not bound absolute paths. There is no
   `--add-dir`-equivalent restriction, no `disallowed_tools`, no
   `can_use_tool`/permission callback, and no post-hoc check that the session's
   writes landed under `out_dir`.

Compare `runner.py:644-647` (scan mode), which *does* mechanically strip `Bash`
and re-add it only on an explicit CLI opt-in. Verify mode has no equivalent
narrowing for `Write`/`Edit`.

---

## 2. Source → sink trace — why AP-B reaches the model

```
1. ENTRY: any GitHub user comments on a tracked issue.
   -> vulnhunter-agent/agent/_github_verify.py:253-535   comments fetched
   -> vulnhunter-agent/agent/verify_extract.py:230       comment bodies assembled
        into IssueNarrative with NO author / authorAssociation / bot check
        (this is VULN-005 — the reachability premise, not the defect here).

2. RENDERING: narratives are written to comments.md verbatim.
   -> vulnhunter-agent/agent/verify.py:812-816   write_comments_file(comments_path, narratives, ...)
   -> vulnhunter-agent/agent/verify_extract.py:329-340  path.write_text(content)

3. PROMPT: comments.md is named as an input the skill must read.
   -> vulnhunter-agent/agent/verify.py:817-824   build_kickoff_prompt(..., comments=comments_path)

4. GRANT — SINK:
   -> vulnhunter-agent/agent/verify_runner.py:270-272
        tools = allowed_tools = ("Read","Write","Edit","Glob","Grep","Agent")
        permission_mode = config.scan.permission_mode  (default "acceptEdits")

5. EXECUTION: the model reads comments.md. The `<!-- BEGIN/END UNTRUSTED USER
   CONTENT -->` envelope at verify_extract.py:34-36 with marker neutralization
   at :280-310 is a genuine, well-built mitigation for the *parsing* boundary —
   but it is a prompt-level convention, not a capability bound. It reduces the
   probability of a successful injection; it does not change what the model is
   permitted to do once one succeeds. The grant is the last line of defense and
   it is open.

6. IMPACT: a single successful injection yields auto-approved writes to any
   absolute path the process can reach. Highest-value targets on an operator
   workstation, all outside cwd:
     ~/.claude/settings.json          (hooks -> code execution on next session)
     ~/.claude/skills/vulnhunt/*.md   (persistent poisoning of every future scan;
                                       cf. VULN-012, which grants the same tree
                                       via --add-dir in the harness)
     ~/.gitconfig                     (core.pager / core.sshCommand -> execution)
     the verify run's own out/iter-1/  verdict artifacts (self-attested PASS)
   The last one needs no filesystem escape at all: the model can simply author
   the verdict it was supposed to derive, and verify_post.py:55-80 posts it
   under the operator's GitHub identity (VULN-007).
```

---

## 3. Why this is separate from VULN-012 and VULN-013

- **VULN-012** is `harness/local_harness/scan.py:206` — the *harness* granting
  `--add-dir` over the shared clone parent and the skill tree to the *scan*
  subprocess. Different component, different sink line, different grant
  mechanism (`--add-dir` on a `claude` CLI argv vs. `ClaudeAgentOptions` in the
  SDK path).
- **VULN-013** is `harness/local_harness/scan.py:197` — `--readonly` in the
  *harness*. This finding is the same *shape* (a comment/flag asserting
  read-only over an argv that is not) in a different component, and it is worse
  in one respect: VULN-013's `--readonly` is at least documented as advisory
  prose that the operator opts into, whereas here the grant is unconditional and
  the "read-only" claim sits in the source comment that describes the grant
  itself, so nothing surfaces it to the operator at all.
- Sink `file:line` values do not collide, so the orchestrator's dedup keeps
  these three distinct.

---

## 4. Why no existing control blocks this

- **`tools=` narrowing helps, but not here.** `tools=` hides the ~26-tool
  `claude_code` preset (see the comment at `runner.py:683-689`), which is why
  Bash / WebFetch are absent. `Write` and `Edit` were deliberately kept.
- **The untrusted-content envelope (`verify_extract.py:34-36, 280-310`) is a
  parsing mitigation, not a capability bound.** It is the *correct* pattern for
  RC-2 and is credited as such in this sweep; it does not constrain tool use.
- **`cwd=str(cwd)` is not a sandbox.** Absolute paths in a `Write` call are
  unaffected by the process cwd.
- **No `can_use_tool` / permission-prompt callback is installed** anywhere in
  `verify_runner.py`.
- **No post-session containment check.** `verify.py` consumes `out_dir` contents
  without verifying that the session wrote nothing else.

---

## 5. Fix direction

1. Delete `Write` and `Edit` from `_VERIFY_ALLOWED_TOOLS`, or — if the skill
   genuinely needs to emit `out/iter-N/` artifacts — keep them in `tools` but
   install a `can_use_tool` callback that rejects any `Write`/`Edit` whose
   resolved target is not `is_relative_to(out_dir.resolve())`.
2. Pin `permission_mode` to a literal in verify mode instead of reading
   `config.scan.permission_mode`, so the `VULNHUNT_SCAN_PERMISSION_MODE`
   override cannot reach it.
3. Correct the comment at `:267-269` — or, better, make it true.

---

## 6. Exploit test

`exploit_tests/test_vuln_038.py` — configuration-provable. It asserts, against
the production constant and the production `ClaudeAgentOptions` construction
(with the SDK client monkeypatched so no model is ever invoked and no network
call is made), that verify mode's grant contains no write-capable tool and that
its permission mode is not attacker-reachable config. No file outside `tmp_path`
is written. **The test has not been run.**

---

**Exploit test:** [`exploit_tests/test_vuln_038.py`](../exploit_tests/test_vuln_038.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
