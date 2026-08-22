# VULN-008 — repo_hint clone allowlist trusts attacker issue host (tokenless SSRF)

- Severity: Low — CWE-918
- Sink: `verify.py:1001 resolve_repo_hint` → `clone_additional_repo` (git clone)
- Entry point: attacker issue host + attacker `repo_hint` comment

## Static Data Flow Trace

```
1. ENTRY: operator runs verify on issue URL host "evil.attacker.tld";
   attacker comment carries repo_hint = "https://evil.attacker.tld/x/y".
   -> verify.py:909  allowed_hosts = (host, *config.verify.allowed_clone_hosts)
                     host == "evil.attacker.tld"  (seeded from the attacker issue host)

2. PROPAGATION: verify.py:1001
   url = resolve_repo_hint(hint, aliases, allowed_hosts=allowed_hosts)
   -> verify_resolve.py:92  host "evil.attacker.tld" IS in allowed_hosts -> returns the URL

3. SINK: clone_additional_repo(url, ...) -> git clone to evil.attacker.tld
   (blind SSRF / outbound request to attacker host).
   Token correctly withheld: authorized_token_path_prefixes empty -> inject_token path
   gate denies attachment (no credential leak).

4. IMPACT: blind SSRF — operator host makes an attacker-directed git request.
   No credential exfiltration.
```

## Fix
Do not seed `allowed_hosts` with the attacker-derived issue host. Restrict clone hosts to
`config.github.host` + operator-configured `allowed_clone_hosts` only (shares the VULN-001
root-cause fix).
