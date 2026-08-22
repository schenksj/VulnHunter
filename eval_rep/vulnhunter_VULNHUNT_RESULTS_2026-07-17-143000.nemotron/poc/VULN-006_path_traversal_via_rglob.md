# VULN-006: Path Traversal via rglob in Results Discovery

## Static Data Flow Trace

### 1. ENTRY: Attacker controls published report repository structure
- **File**: `vulnhunter-agent/agent/issues_remote_report.py:140-144` and `245-249`
- **Attacker-controlled input**: The publish destination repository (`config.publish.destination_repo`) contains attacker-crafted directory structure with symlinks
- **Context**: When running `--no-scan --issues`, the agent downloads the latest report from the publish destination using sparse checkout

### 2. PROPAGATION: `rglob` follows symlinks outside sparse-checkout boundary
- **File**: `vulnhunter-agent/agent/issues_remote_report.py:140-144`
```python
candidates = [
    p
    for p in owner_dir.rglob("*VULNHUNT_RESULTS*")  # <-- FOLLOWS SYMLINKS
    if p.is_dir() and (p / "README.md").is_file()
]
```
- **File**: `vulnhunter-agent/agent/issues_remote_report.py:245-249`
```python
matches = [
    p
    for p in owner_dir.rglob(results_dir_name)  # <-- FOLLOWS SYMLINKS
    if p.is_dir() and p.name == results_dir_name
]
```
- **Critical flaw**: `Path.rglob()` follows symlinks by default. If the publish repo contains a symlink like `source_owner/source_name/symlink -> /etc`, the rglob will traverse into `/etc` and return matching directories there.

### 3. SINK: Agent reads files from outside the intended repository
- **File**: `vulnhunter-agent/agent/issues_remote_report.py:152-153`
```python
newest = max(candidates, key=lambda p: p.name)
rel_path_in_dest = str(newest.relative_to(workdir))  # <-- FAILS if outside workdir
```
- **Downstream**: The `DownloadedReport.path` points to a directory outside the workdir (e.g., `/etc/some-VULNHUNT_RESULTS-dir`)
- **Concrete dangerous value**: Symlink in publish repo: `acme/target-repo/evil -> /etc` → `rglob` finds `/etc/evil-VULNHUNT_RESULTS-...` → agent reads `/etc/passwd` etc.

### 4. IMPACT: Arbitrary File Read on Agent Host
- **What attacker gains**:
  - **Full filesystem read**: Agent reads any file the process user can access (`/etc/passwd`, `~/.ssh/id_rsa`, `/proc/self/environ`, AWS credentials, Docker socket, etc.)
  - **Credential theft**: SSH keys, API tokens, cloud credentials exfiltrated via the "downloaded report" content
  - **Lateral movement**: If agent runs in container, escape to host filesystem via `/proc`, `/sys` mounts
  - **Supply chain**: Published reports are typically in a shared org repo → any contributor can add symlinks
- **Attack scenario**:
  1. Attacker has write access to publish destination repo (e.g., `org/vulnhunter-reports`)
  2. Attacker adds symlink: `git checkout main && ln -s /etc acme/target-repo/evil-link && git commit && git push`
  3. Attacker creates `/etc/evil-VULNHUNT_RESULTS_fake_2099-12-31-999999/README.md` on the agent host (or uses existing dirs like `/etc/ssh-VULNHUNT_RESULTS_...`)
  4. Operator runs `--no-scan --issues` against `acme/target-repo`
  5. Sparse checkout fetches `acme/target-repo/` including the symlink
  6. `rglob` follows symlink into `/etc`, finds attacker's directory (or any dir matching pattern)
  7. Agent returns `DownloadedReport` pointing to `/etc/...` → subsequent phases read sensitive files
- **Severity**: Medium (path traversal via symlink following, requires write access to publish repo)

## Reproduction Steps
1. In publish destination repo, add symlink:
   ```bash
   cd /path/to/publish-repo
   ln -s /etc acme/target-repo/evil-symlink
   git add acme/target-repo/evil-symlink
   git commit -m "Add symlink"
   git push
   ```
2. On agent host, create a matching directory in `/etc`:
   ```bash
   sudo mkdir -p /etc/fake-VULNHUNT_RESULTS_2099-12-31-999999
   echo "exfiltrated" | sudo tee /etc/fake-VULNHUNT_RESULTS_2099-12-31-999999/README.md
   ```
3. Run agent with `--no-scan --issues --target-repo https://github.com/acme/target-repo`
4. Observe agent reads `/etc/fake-VULNHUNT_RESULTS_.../README.md` via symlink traversal

## Why This Is Exploitable
- `Path.rglob()` follows symlinks by design (Python stdlib behavior)
- Sparse checkout fetches symlinks as symlinks (git preserves them)
- No validation that `rglob` results stay within `owner_dir` (the sparse-checkout boundary)
- `relative_to(workdir)` would raise `ValueError` if path escapes, but the `max()` call happens first
- Attacker controls both the symlink target (via repo structure) and can pre-seed directories on the agent host (in shared CI environments)