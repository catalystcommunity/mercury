#!/usr/bin/env bash
# Deploy from this machine through reactorcide run-local, with secrets from
# the LOCAL reactorcide store. CI runs the same job with the production store.
#
#   tools/deploy.sh dev       dev build of the working tree
#   tools/deploy.sh release   <version>-<sha> build, moves :latest
#
# The store password comes from REACTORCIDE_SECRETS_PASSWORD or ~/.reactorcide-pass.
set -euo pipefail
MODE="${1:-}"
case "$MODE" in dev|release) ;; *) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;; esac
cd "$(dirname "$0")/.."
if [[ -z "${REACTORCIDE_SECRETS_PASSWORD:-}" ]]; then
    REACTORCIDE_SECRETS_PASSWORD="$(cat "$HOME/.reactorcide-pass")"
fi
export REACTORCIDE_SECRETS_PASSWORD
unset REACTORCIDE_API_URL
ARGS=()
[[ "$MODE" == dev ]] && ARGS=(-i .reactorcide/overlays/dev.yaml)
exec reactorcide run-local --source-dir . "${ARGS[@]}" .reactorcide/jobs/deploy.yaml
