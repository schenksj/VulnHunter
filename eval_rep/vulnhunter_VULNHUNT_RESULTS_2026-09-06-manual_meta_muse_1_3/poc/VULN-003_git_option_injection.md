[VULN-003] Static PoC: CWE-88 git option injection via benchmark JSON (Low)

Scope: harness/local_harness/ @ 9234a8e. READ-ONLY — not executed.

1. ENTRY: Third-party benchmark JSON supplies a target record with
   attacker-controlled fields:
   {"repo_url": "--upload-pack=touch /tmp/vuln003_pwned", "commit_hash": "<sha>"}
   -> benchmark/run.py:61,124-126  phase_clone passes JSON-derived repo_url /
      commit_hash straight to the clone helper (no validation)

2. PROPAGATION: no option-like rejection anywhere on this path
   -> clone.py:10-20  parse_source_url is split-only, zero validation
   -> clone.py has no `--` separator and no option-like rejection (read in
      full); all 4 git-arg sinks checked (remote add, fetch, clone, checkout)
      — all unguarded
   -> batch/run.py:29-76 allow-list + fullmatch covers only REPO_LIST.txt,
      NOT the benchmark path (confirmed separate, no cross-coverage)

3. SINK: attacker string lands in git argv where an option is accepted
   -> clone.py:75,96,104  git invocations consume the tainted value
   -> Concrete argv reaching the sink:
      git clone --upload-pack=touch /tmp/vuln003_pwned <args...>
      (equivalently via `remote add` / `fetch` / `checkout` sinks)
   -> `--upload-pack=` RCE pattern is mechanistically sound: git executes the
      supplied command.

4. IMPACT: Arbitrary command execution as the harness user on benchmark
   ingest. Gate 2a caveat: attacker = benchmark-JSON supplier; if the
   invoking operator authors their own JSON this is Code Quality. Retained as
   Low under the third-party-benchmark threat model.
