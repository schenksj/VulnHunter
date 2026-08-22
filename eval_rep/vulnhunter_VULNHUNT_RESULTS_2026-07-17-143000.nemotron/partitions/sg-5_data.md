# Partition SG-5 Data: Anthropic SDK Session

## Assigned Inputs
- #10: Anthropic API response - SDK message stream at _llm.py, runner.py

## Entry Points
- `runner.py:_run_scan_session()` - SDK message loop at runner.py:1014-1192
- `runner.py:run_vulnhunt()` - Main scan orchestration at runner.py:499-789
- `verify_runner.py` - Verify mode SDK session

## App-Specific Files
- agent/runner.py - SDK client management, message handling, retry logic
- agent/_stream_events.py - Message logging and event rendering
- agent/_transient.py - Transient error classification
- agent/_llm.py - LLM interaction helpers

## Shared Infrastructure Nodes Used
- auth.py - Token management (API key / OAuth)
- config.py - Configuration loading
- audit.py - Audit event emission

## Threat Model (from Phase 1)
- **App-layer auth enforcement**: `make_token_manager()` at auth.py:116-126
- **Caller identity binding**: OAuth client_credentials or API key
- **Per-resource authorization**: NONE
- **Attacker profile**: Any party with valid API key or OAuth credentials
- **Attacker controls**: Input #10 (SDK message stream content)
- **Attacker does NOT control**: Local processing logic, tool allow-list
- **Existing attacker capabilities**: Can invoke /vulnhunt skill with arbitrary prompts

## Production Reachability
**PRODUCTION** - Core SDK session handling

## Class Group Focus Areas

### INJ (Injection)
Trace input #10 to:
- Command injection: Tool execution via SDK (Bash, Edit, Write, etc.)
- HTTP/URL construction: SDK internal API calls
- File system operations: SDK tool file operations
- Deserialization: SDK message parsing, JSON responses

### NAV (Navigation/Auth)
Trace input #10 to:
- Authentication bypass: Token forwarding to SDK, Bedrock proxy auth
- Authorization gaps: Tool allow-list configuration, permission_mode
- Path traversal: SDK working directory, file operations
- Confused deputy: Subagent dispatch, tool usage

### LOG (Logic/Crypto)
Trace input #10 to:
- Crypto issues: OAuth token refresh, API key handling
- Race conditions: Concurrent subagents, message processing
- Resource exhaustion: Token budget, context window, async agent stalls
- Logic flaws: Retry logic, cold-start detection, continuation prompts