# SG-5 INJ Trace Results

## Input #10: Anthropic API Response - SDK Message Stream

**Disposition: NO-MATCH (input #10)**

### Trace Summary

The Anthropic SDK message stream (input #10) enters the codebase at three SDK session entry points:

1. **`runner.py:_run_scan_session()`** (lines 1014-1192) - Main scan orchestration
2. **`verify_runner.py:run_verify_session()`** (lines 240-334) - Verify mode
3. **`_llm.py:_send_prompt()`** (lines 249-306) - Issues-stage LLM calls

### Data Flow Analysis

At each entry point, the SDK message loop (`async for message in client.receive_response()`) processes these message types:

| Message Type | Processing | Sink Reached |
|--------------|------------|--------------|
| `AssistantMessage` (TextBlock, ToolUseBlock, ThinkingBlock) | Logged via `_log_assistant_message()`; text extracted in `_send_prompt()` for JSON parsing | Logging only (safe) |
| `UserMessage` (ToolResultBlock) | Logged via `_log_user_message()` | Logging only (safe) |
| `SystemMessage` (init, task_progress, error) | Logged via `_log_system_message()`; auth/rate-limit detection | Logging + control flow (safe) |
| `ResultMessage` | Metadata extracted via `accumulate_result()` (cost, turns, duration); transient error detection | Metadata accumulation (safe) |
| `TaskStartedMessage`/`TaskNotificationMessage` | Task lifecycle tracking (`pending_tasks`, `agent_names` registries); logged | State tracking + logging (safe) |

### INJ Sink Coverage Check

| INJ Class | Sink Type | Reached? | Evidence |
|-----------|-----------|----------|----------|
| **Command Injection** | `subprocess`, `shell=True`, `os.system` | **No** | Subprocess calls in `runner.py:375`, `clone.py`, `publish.py` use static argv / pre-resolved paths. SDK executes tools internally; app doesn't re-execute. |
| **SQL Injection** | Raw query construction | **No** | No SQL/query building in agent code. |
| **Path Traversal** | `open()`, `Path()` with user-controlled path | **No** | File paths (`clone_dir`, `results_dir`, `out_dir`) sourced from config/CLI/computed values, not message content. |
| **SSRF/URL Injection** | `httpx`, `requests` with user-controlled URL | **No** | HTTP clients used for GitHub API with fixed endpoints. No URL construction from message content. |
| **XSS/HTML Injection** | Template rendering with user input | **No** | Templates in `issues_render.py` are static files; placeholders filled from structured finding data, not SDK stream. |
| **Code Injection/SSTI** | `eval()`, `exec()`, `compile()`, template compile | **No** | No code evaluation. JSON parsing in `_send_prompt()` uses `json.loads()` on extracted text — safe deserialization. |
| **File Upload/Deserialization** | Unsafe deserialization (pickle, yaml.load, XML) | **No** | Only `json.loads()` on expected format. |
| **LDAP/API Query Injection** | LDAP filter, JQL, Elasticsearch DSL, GraphQL | **No** | GraphQL in `_github_verify.py` uses fixed queries. |

### Gate 0 Assessment (Design Intent)

The SDK message loop is **core designed behavior** — the application's purpose is to drive the `/vulnhunt` skill via the Claude Agent SDK and observe its output. Processing the SDK message stream (logging, metadata extraction, task tracking, error detection) is the intended function. The data flow from Anthropic API response → SDK → application message handlers is the primary architectural path.

### Conclusion

**Input #10 does not reach any INJ-class dangerous sinks.** The SDK message stream content is consumed only for:
- Structured logging (verbosity-tiered, with basic-auth redaction)
- Cost/usage metadata accumulation
- Subagent lifecycle tracking
- Transient error classification (typed status codes, not message text)
- JSON parsing of expected LLM response format (in `_send_prompt()`)

The SDK itself handles tool execution (Bash, Read, Write, Edit, Glob, Grep, Agent) internally based on the model's `ToolUseBlock` requests and the pre-configured tool allow-list / working directory. The application never re-interprets tool parameters or results for its own dangerous operations.

---

**Disposition recorded: NO-MATCH (input #10)**