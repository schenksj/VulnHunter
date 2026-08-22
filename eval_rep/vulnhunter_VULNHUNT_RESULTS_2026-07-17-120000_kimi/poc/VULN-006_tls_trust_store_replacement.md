# VULN-006: Custom TLS CA bundle replaces system trust store

## Static PoC

1. **ENTRY**: Attacker sets `VULNHUNT_TLS_SSL_CERT_PATH` or `[tls].ssl_cert_path`
   to an attacker-controlled file, e.g. `/tmp/attacker-ca-bundle.crt`.

2. **PROPAGATION**: `auth.resolve_verify(tls)` at `agent/auth.py:37-42` returns
   the configured path verbatim:
   ```python
   def resolve_verify(tls: TLSConfig) -> str | bool:
       if tls.ssl_cert_path:
           return tls.ssl_cert_path
       return True
   ```

3. **SINK**: The return value is passed to `verify=` in every outbound HTTP
   client. Verified call sites (Phase 2b) include:
   - `auth.py:82` (OAuth token endpoint)
   - `publish.py:84`
   - `issues.py:297,653,694,936`
   - `issues_fetch.py:85`
   - `_github_verify.py:595`
   - `repo_properties.py:137`
   - `__main__.py:576`

   None validate the file's existence, permissions, or CA contents.

## Impact

The attacker replaces the system trust store with a bundle that may omit real
CAs, trust a rogue CA, or be unreadable, enabling MITM of all agent TLS
traffic including GitHub, OAuth, and broker tokens.

---

[Back to parent README](../README.md)

[View exploit test](../exploit_tests/test_vuln_006_tls_trust_store_replacement.py)

