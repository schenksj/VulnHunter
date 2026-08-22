# VULN-001: Path traversal in publish.py

## Static PoC

1. **ENTRY**: Operator invokes the publish stage with an attacker-controlled
   `source_repo_url` argument:
   ```text
   https://attacker.example/../escaped_target.git
   ```
   -> `agent/publish.py:214` `publish_results(..., source_repo_url=...)`

2. **PARSING**: `_parse_owner_repo(source_repo_url)` at `publish.py:242` calls
   `agent/_github.py:35` `parse_owner_repo`. The path `/../escaped_target.git`
   is split into the tuple `('..', 'escaped_target')`.

3. **PROPAGATION**: `source_owner = '..'` and `source_name = 'escaped_target'`
   are concatenated into a relative path at `publish.py:327-330`:
   ```python
   rel_path = (
       f"{source_owner}/{source_name}/{timestamp_segment}/"
       f"{commit_segment}/{results_dir.name}"
   )
   ```
   and built as a `Path` at `publish.py:331-338`:
   ```python
   target = (
       dest_clone
       / source_owner
       / source_name
       / timestamp_segment
       / commit_segment
       / results_dir.name
   )
   ```

4. **SINK**: `shutil.copytree(results_dir, target)` at `publish.py:343` copies
   the results tree to `dest_clone/../escaped_target/...`, which resolves to
   a location outside the intended `dest_clone` working directory.

## Impact

The agent can be made to publish scan results to a directory outside the
cloned `publish.destination_repo` layout. Although still bounded by the
temporary `mkdtemp` parent, the write escapes the intended target namespace and
could overwrite sibling data or be used to manipulate relative git paths.

---

[Back to parent README](../README.md)

[View exploit test](../exploit_tests/test_vuln_001_publish_path_traversal.py)

