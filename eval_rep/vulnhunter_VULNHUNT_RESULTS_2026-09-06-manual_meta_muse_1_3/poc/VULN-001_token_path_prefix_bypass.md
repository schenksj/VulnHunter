[VULN-001] Static PoC: CWE-441 token path-prefix dot-segment bypass (High)

Scope: vulnhunter-agent/agent/ + harness/local_harness/ @ 9234a8e. READ-ONLY — not executed.

1. ENTRY: Verify batch processes attacker-influenced hints naming an
   additional repo `trusted-org/victim/../evil/mirror`
   -> verify_resolve.py:103-122  restricted-prefix allow-list built from
      operator-configured aliases (attacker-influenced hint value admitted)
   -> verify.py:910-912  additional-repo path wired to restricted prefixes
      (target-repo clone passes None = trusted by design; this call site is
      the attacker-reachable one)

2. PROPAGATION: value passes prefix authorization without dot-segment
   normalization
   -> _url.py:51-60  _normalize_repo_path strips slashes / `.git` only
      -> `trusted-org/victim/../evil/mirror` unchanged
   -> _url.py:63-77  _path_is_authorized startswith check vs
      `trusted-org/victim/` -> True (bypass is real; percent-encoding and
      case variants fail closed — verified in source)

3. SINK: operator bearer token injected into attacker-steered URL
   -> _url.py:116-119  inject_token embeds token into clone URL
   -> clone.py:98-103,239-244  git clone of the authorized URL
   -> Concrete URL reaching the sink:
      https://<OPERATOR_BEARER_TOKEN>@<allow-listed-host>/trusted-org/victim/../evil/mirror.git
   -> HTTP/git layer normalizes `..`, so the request (with token) is served
      as `trusted-org/evil/mirror` — an attacker-observable location.

4. IMPACT: Disclosure of the operator's bearer token to an attacker-chosen
   repo path on an allow-listed host. Precondition (operator-configured
   aliases + observable host) affects exploitability, not severity.
