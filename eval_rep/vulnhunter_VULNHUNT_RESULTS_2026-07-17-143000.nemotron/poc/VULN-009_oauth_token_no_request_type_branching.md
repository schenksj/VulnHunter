# VULN-009: OAuth Token Refresh No Request-Type Branching (Over-Privileged Tokens)

## Static Data Flow Trace

### 1. ENTRY: Single token used for ALL Anthropic API operations
- **File**: `vulnhunter-agent/agent/auth.py:80-113` (`OAuthTokenManager._refresh`)
- **File**: `vulnhunter-agent/agent/build_settings.py:80-110` (token injected into `ANTHROPIC_AUTH_TOKEN` env var)
- **Attacker-controlled input**: Not directly attacker-controlled, but the token scope is determined by OAuth client configuration
- **Context**: The same OAuth token (with full `bedrock:InvokeModel` + potentially broader scopes) is used for:
  - Main scan orchestration
  - Subagent invocations
  - Telemetry/OTLP export
  - Any other SDK operation

### 2. PROPAGATION: No distinction between token scopes for different operations
- **File**: `vulnhunter-agent/agent/auth.py:70-78` (`get_valid_token`)
```python
def get_valid_token(self) -> str:
    if (
        self._access_token is None
        or self._token_expiry is None
        or time.time() >= self._token_expiry
    ):
        logger.info("%s token expired or missing, refreshing...", self._name)
        return self._refresh()
    return self._access_token  # <-- SAME TOKEN RETURNED FOR ALL CALLERS
```
- **File**: `vulnhunter-agent/agent/runner.py:676-679` (token passed to SDK settings)
```python
auth_token = token_manager.get_valid_token()  # <-- SINGLE TOKEN
settings_json = build_claude_settings(
    config, auth_token, model=model, scan_id=scan_id
)
```
- **File**: `vulnhunter-agent/agent/build_settings.py:91-105` (token embedded in env)
```python
if cfg.anthropic.auth_mode == "bedrock_oauth":
    env.update(
        {
            ...
            "ANTHROPIC_AUTH_TOKEN": auth_token,  # <-- FULL-SCOPE TOKEN
            ...
        }
    )
```

### 3. SINK: Full-privilege token used for least-privilege operations
- **Concrete dangerous value**: OAuth token with scopes like `bedrock:*`, `anthropic:*`, or organizational admin scopes
- **Used for**: Every single SDK operation, including subagents that only need read-only access

### 4. IMPACT: Violation of Least Privilege — Compromise of Any Component = Full Compromise
- **What attacker gains**:
  - **Lateral privilege escalation**: If any subagent/component is compromised (prompt injection, supply chain, code execution), it has the FULL OAuth token
  - **Token theft impact maximized**: A single token leak exposes ALL capabilities, not just scan-specific ones
  - **No boundary between operations**: Scan token = Publish token = Verify token = Telemetry token
  - **Audit trail pollution**: All operations appear as the same principal; cannot distinguish scan vs. publish vs. malicious use
- **Attack scenario**:
  1. Attacker compromises a subagent via prompt injection in scanned repo
  2. Subagent has access to `ANTHROPIC_AUTH_TOKEN` environment variable
  3. Subagent exfiltrates token → attacker now has FULL Bedrock/Anthropic access
  4. Attacker can: invoke any model, access any Bedrock resource, modify model configs, incur unlimited costs
  5. If token had been scoped to "scan-only", blast radius would be limited
- **Severity**: Medium (architectural over-privilege, amplifies impact of any compromise)

## Reproduction Steps
1. Configure agent with `bedrock_oauth` using a token with broad scopes (`bedrock:*`)
2. Run scan with subagents enabled
3. Inspect subagent environment: `ANTHROPIC_AUTH_TOKEN` contains full-privilege token
4. Observe no token scoping/downscoping mechanism exists

## Why This Is Exploitable
- Single `OAuthTokenManager` instance shared across all operations
- `get_valid_token()` returns the same token regardless of caller/context
- No token exchange / downscoping / audience restriction (OAuth 2.0 token exchange, JWT audience claims)
- Bedrock proxy likely accepts any valid token from the client_id — no per-operation scope enforcement
- The `name` parameter in `make_token_manager(config, name)` is only used for logging, not for token differentiation
- Subagents inherit parent process environment → full token access