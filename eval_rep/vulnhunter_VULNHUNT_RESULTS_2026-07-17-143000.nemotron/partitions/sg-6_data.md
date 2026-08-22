# Partition SG-6 Data: Local File System (Clone/Results)

## Assigned Inputs
- #11: File system (cloned repo) - `clone_dir` contents at runner.py:897-919, clone.py
- #12: File system (results dir) - `results_dir` contents at runner.py:228-244, 618

## Entry Points
- `_find_results_dir()` - runner.py:228-244
- `run_vulnhunt()` - runner.py:499-789 (results dir creation)
- `shallow_clone()` - clone.py:56-167 (clone dir creation)

## App-Specific Files
- agent/runner.py - Results dir discovery, scan manifest writing
- agent/clone.py - Clone dir creation and management
- agent/manifest.py - Scan manifest serialization

## Shared Infrastructure Nodes Used
- config.py - Configuration (clone_base_dir, scan settings)

## Threat Model (from Phase 1)
- **App-layer auth enforcement**: NONE (local FS)
- **Caller identity binding**: NONE
- **Per-resource authorization**: NONE (local FS access)
- **Attacker profile**: Any process with local FS access to clone/results dirs
- **Attacker controls**: Inputs #11, #12 (if attacker can write to these dirs)
- **Attacker does NOT control**: Agent's processing logic
- **Existing attacker capabilities**: Can read/write clone and results directories

## Production Reachability
**PRODUCTION** - Local file system operations

## Class Group Focus Areas

### INJ (Injection)
Trace inputs #11, #12 to:
- Command injection: Git operations on cloned repo, results dir naming
- HTTP/URL construction: N/A (local FS)
- File system operations: Directory creation, file reading/writing, path traversal
- Deserialization: Scan manifest JSON parsing, results file parsing

### NAV (Navigation/Auth)
Trace inputs #11, #12 to:
- Authentication bypass: N/A (local FS)
- Authorization gaps: Results dir access, clone dir reuse
- Path traversal: Clone dir naming (`_derive_repo_name`), results dir pattern matching
- Confused deputy: Prior results dir detection, re-clone logic

### LOG (Logic/Crypto)
Trace inputs #11, #12 to:
- Crypto issues: N/A
- Race conditions: Concurrent scans on same clone, results dir collision
- Resource exhaustion: Disk space, large results dirs
- Logic flaws: Prior results detection, mtime-based results dir selection, manifest validation