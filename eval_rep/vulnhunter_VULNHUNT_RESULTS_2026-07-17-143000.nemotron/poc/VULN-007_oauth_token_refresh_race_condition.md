# VULN-007: OAuth Token Refresh Race Condition (No Locking)

## Static Data Flow Trace

### 1. ENTRY: Concurrent calls to `get_valid_token()` from multiple async tasks
- **File**: `vulnhunter-agent/agent/auth.py:70-113` (`OAuthTokenManager` class)
- **Attacker-controlled input**: Not directly attacker-controlled, but triggered by concurrent scan operations (subagents, parallel API calls)
- **Context**: The `OAuthTokenManager` is shared across the agent; multiple concurrent SDK sessions or subagents call `get_valid_token()` simultaneously

### 2. PROPAGATION: Check-then-act race without synchronization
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
    return self._access_token
```
- **File**: `vulnhunter-agent/agent/auth.py:80-113` (`_refresh`)
```python
def _refresh(self) -> str:
    try:
        with httpx.Client(verify=self._verify) as client:
            response = client.post(
                self._oauth.token_endpoint,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self._oauth.client_id,
                    "client_secret": self._oauth.client_secret,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=self._oauth.http_timeout_seconds,
            )
    ...
    body = response.json()
    ...
    lifetime = int(body.get("expires_in", self._oauth.default_lifetime_seconds))
    self._access_token = str(body["access_token"])
    self._token_expiry = time.time() + (lifetime * self._oauth.expiry_safety_factor)
    ...
    return self._access_token
```
- **Race window**: Between the `if` check (line 71-74) and the assignment of `self._access_token` / `self._token_expiry` (lines 110-111), multiple threads/tasks can enter `_refresh()` concurrently

### 3. SINK: Multiple token requests sent; wrong token may be cached/used
- **Concrete race**:
  1. Task A checks token → expired → enters `_refresh()`
  2. Task B checks token → still expired (A hasn't updated yet) → enters `_refresh()`
  3. Both send token requests to OAuth endpoint
  4. Task A receives token `T1`, caches it
  5. Task B receives token `T2`, **overwrites** cache with `T2`
  6. Task A continues using `T1` (now stale/uncached)
  7. Task B uses `T2` (valid)
  8. Subsequent callers get `T2` (valid)
- **Failure modes**:
  - **Token waste**: 2x token endpoint calls (rate limit consumption)
  - **Stale token use**: Task A uses `T1` which may be invalidated by Task B's request (some OAuth providers invalidate old tokens on new grant)
  - **Partial update crash**: If Task B crashes after getting token but before cache update, cache is left in inconsistent state

### 4. IMPACT: Token Thrashing, Rate Limit Exhaustion, Auth Failures
- **What attacker gains** (indirectly via DoS/reliability):
  - **Rate limit exhaustion**: Each concurrent refresh consumes OAuth endpoint quota. Under load (many subagents), this can exhaust limits → all scans fail with 429
  - **Authentication failures**: If OAuth provider invalidates previous token on new grant, Task A's token `T1` becomes invalid mid-operation → API calls fail with 401
  - **Credential exposure risk**: More token requests = more network exposure of `client_secret`
  - **Scan flakiness**: Non-deterministic auth failures under concurrent load
- **Attack scenario** (reliability DoS):
  1. Operator runs scan with many subagents (parallel partition scanning)
  2. All subagents initialize SDK clients concurrently → all call `get_valid_token()`
  3. Token near expiry → all enter `_refresh()` simultaneously
  4. N concurrent token requests → OAuth rate limit hit → 429 responses
  5. Token refresh fails → scans fail with `AuthTokenError`
  6. Operator cannot complete scan until token cache settles
- **Severity**: Medium (reliability/DoS, not direct exploit but impacts availability)

## Reproduction Steps
1. Configure agent with `bedrock_oauth` auth mode, short token lifetime (e.g., 60s)
2. Run scan with high concurrency (many subagents/partitions)
3. Set token to near-expiry before scan starts
4. Observe multiple concurrent token requests in logs
5. If OAuth endpoint has low rate limit, observe 429 errors and scan failures

## Why This Is Exploitable
- No `asyncio.Lock` or `threading.Lock` protecting the check-refresh-update sequence
- `_refresh()` is not idempotent — each call makes a network request
- `httpx.Client` is created per-call (no connection pooling benefit)
- The class is designed for single-threaded use but used in async concurrent context
- `expiry_safety_factor` (default < 1.0) means tokens expire "early", increasing refresh frequency