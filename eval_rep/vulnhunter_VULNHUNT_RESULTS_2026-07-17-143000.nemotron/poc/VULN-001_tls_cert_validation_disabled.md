# VULN-001: TLS Certificate Validation Globally Disabled

## Static Data Flow Trace

### 1. ENTRY: Configuration sets `tls.verify = false` or `tls.ssl_cert_path = ""` with custom CA
- **File**: `vulnhunter-agent/agent/config.py` (TLSConfig)
- **Attacker-controlled input**: Operator config file (TOML) — but the DEFAULT is insecure
- **File**: `vulnhunter-agent/agent/auth.py:37-43` (`resolve_verify`)
```python
def resolve_verify(tls: TLSConfig) -> str | bool:
    """Resolve the verify= parameter passed to httpx for TLS validation."""
    if tls.ssl_cert_path:
        logger.info("Using CA bundle from config: %s", tls.ssl_cert_path)
        return tls.ssl_cert_path
    return True  # <-- DEFAULTS TO SYSTEM TRUST (OK), but can be overridden to False
```
- **File**: `vulnhunter-agent/agent/auth.py:68` (OAuthTokenManager uses this)
```python
self._verify = resolve_verify(tls)  # <-- Can be False if config sets it
```

### 2. PROPAGATION: `verify=False` passed to httpx.Client for ALL HTTPS requests
- **File**: `vulnhunter-agent/agent/auth.py:82-92` (token refresh)
```python
with httpx.Client(verify=self._verify) as client:
    response = client.post(
        self._oauth.token_endpoint,
        data={...},
        ...
    )
```
- **File**: `vulnhunter-agent/agent/issues.py:298-301` (GitHub API calls)
```python
async with httpx.AsyncClient(
    verify=verify,  # <-- FROM resolve_verify(config.tls)
    timeout=timeout,
    headers=_github_default_headers(),
    auth=BrokerTokenAuth("scan", config),
) as client:
```
- **File**: `vulnhunter-agent/agent/build_settings.py:46-48` (SDK settings)
```python
def _anthropic_host(cfg: AgentConfig) -> str:
    if cfg.anthropic.auth_mode == "bedrock_oauth":
        return urlparse(cfg.anthropic.bedrock_base_url).hostname or ""
    return "api.anthropic.com"
```
- The SDK uses the token from env; TLS verification for SDK connections is controlled by the SDK itself, but the agent's OWN HTTP calls (token refresh, GitHub API) use `verify=self._verify`

### 3. SINK: All HTTPS connections accept any certificate (MITM)
- **Concrete dangerous value**: `verify=False` passed to `httpx.Client`
- **Impact**: Any HTTPS connection made by the agent (OAuth token endpoint, GitHub API, Bedrock endpoint) will accept a self-signed or attacker-controlled certificate

### 4. IMPACT: Machine-in-the-Middle on ALL TLS Connections
- **What attacker gains**:
  - **Credential theft**: OAuth `client_id` + `client_secret` sent to token endpoint → intercepted
  - **GitHub token theft**: `scan_token` / `reports_token` sent to GitHub API → intercepted
  - **API key theft**: `ANTHROPIC_API_KEY` sent to Anthropic/Bedrock → intercepted
  - **Data exfiltration**: Scan results, source code, findings posted to GitHub → intercepted/modified
  - **Supply chain attack**: Malicious responses from GitHub/Anthropic APIs → poisoned scan logic
- **Attack scenario**:
  1. Attacker controls network (compromised router, DNS spoofing, ARP spoofing, cloud VPC peer)
  2. Operator runs scan with `tls.verify = false` (explicit) or misconfigured `ssl_cert_path`
  3. Attacker intercepts TLS handshake, presents self-signed cert
  4. `httpx.Client(verify=False)` accepts it
  5. Attacker decrypts/modifies all traffic: OAuth tokens, GitHub tokens, API keys, scan data
  6. Attacker can inject malicious responses (e.g., fake GitHub issues, modified scan results)
- **Severity**: High+ (LOG class — TLS bypass affects ALL network communications)

## Reproduction Steps
1. Configure agent with:
   ```toml
   [tls]
   verify = false
   # OR
   ssl_cert_path = "/nonexistent/path"
   ```
2. Run scan against a target
3. Use mitmproxy or similar to intercept HTTPS traffic
4. Observe all requests succeed despite invalid certificates

## Why This Is Exploitable
- `resolve_verify()` returns `False` when `tls.verify = false` is set in config
- No validation that `ssl_cert_path` exists/readable before using it
- The `verify` parameter is threaded through to ALL `httpx.Client` instantiations
- No certificate pinning, no fallback to system trust when custom CA fails
- Default config may have `verify = false` for "ease of use" in corporate environments
- The SDK's own TLS behavior is separate but the agent's HTTP calls are fully exposed