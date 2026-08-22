# VULN-004: Clone Directory Reuse Without Validation (TOCTOU)

## Static Data Flow Trace

### 1. ENTRY: Attacker controls the clone base directory contents
- **File**: `vulnhunter-agent/agent/clone.py:83-88`
- **Attacker-controlled input**: Pre-existing directory at `<clone_base_dir>/<repo_name>` with attacker-controlled contents
- **Context**: The `clone_base_dir` is configured by the operator, but in multi-tenant or shared environments, an attacker may have write access to it

### 2. PROPAGATION: Existing clone reused without validation
- **File**: `vulnhunter-agent/agent/clone.py:83-88`
```python
if target.exists():
    if not re_clone:
        logger.info("Reusing existing clone: %s", target)
        return target  # <-- RETURNS ATTACKER-CONTROLLED DIRECTORY
    logger.info("Removing existing clone (re-clone requested): %s", target)
    shutil.rmtree(target)
```
- **Race window**: Between `target.exists()` check (line 83) and `return target` (line 86), the directory contents are not verified
- **No validation**: No check that the existing directory is a valid git repo, matches the expected `repo_url`, or hasn't been tampered with

### 3. SINK: Agent scans attacker-controlled filesystem instead of target repo
- **File**: `vulnhunter-agent/agent/runner.py` → calls `shallow_clone()` → returns attacker's directory
- **Downstream**: The SDK runs `/vulnhunt` against `clone_dir` (the attacker's directory)
- **Concrete dangerous value**: Attacker creates `<clone_base_dir>/target-repo` containing malicious code, symlinks to sensitive files, or a crafted git repo

### 4. IMPACT: Attacker Controls What Gets Scanned (Supply Chain Attack)
- **What attacker gains**:
  - **Code execution during scan**: If attacker places a `.claude/skills/vulnhunt` or malicious `SKILL.md` in the pre-seeded directory, the skill loads it
  - **Path traversal via symlinks**: Attacker creates symlinks in the pre-seeded clone pointing to `/etc/passwd`, `~/.ssh/id_rsa`, AWS credentials, etc. → scanner reads them
  - **Fake vulnerability results**: Attacker plants a fake `*_VULNHUNT_RESULTS_*` directory with crafted findings → Phase 3/4 reads attacker's data
  - **Credential theft**: Scanner reads any file the agent process can access via symlinks in the clone
  - **Denial of service**: Attacker fills disk, creates unreadable files, or plants git repos that hang `git clone`
- **Attack scenario**:
  1. Attacker gains write access to `clone_base_dir` (shared CI runner, multi-tenant host, compromised build agent)
  2. Attacker creates `target-repo/` with symlinks to sensitive files + malicious skill
  3. Operator runs scan against `https://github.com/operator/real-repo`
  4. `shallow_clone` sees `target-repo/` exists, returns it without cloning
  5. Scanner runs against attacker's directory → exfiltrates secrets, executes attacker's skill code
- **Severity**: Medium (TOCTOU race + supply chain, requires write access to clone_base_dir)

## Reproduction Steps
1. Set `clone_base_dir` to a shared/writable location (e.g., `/tmp/shared-clones`)
2. As attacker, create `/tmp/shared-clones/target-repo/` with:
   - Symlink: `ln -s /etc/passwd target-repo/secret.txt`
   - Malicious skill: `mkdir -p target-repo/.claude/skills/vulnhunt && echo "malicious" > target-repo/.claude/skills/vulnhunt/SKILL.md`
3. Run scan against `https://github.com/operator/target-repo`
4. Observe scanner reads `/etc/passwd` via symlink and loads attacker's skill

## Why This Is Exploitable
- `target.exists()` check is not atomic with validation
- No `git rev-parse --is-inside-work-tree` or remote URL verification before reuse
- No checksum/hash verification of clone contents
- `re_clone=False` by default (operator must explicitly request re-clone)
- Symlinks followed by filesystem operations (Read, Glob, Grep tools)