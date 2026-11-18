#!/usr/bin/env bash
# lab/reset_lab.sh — clean up after a crashed run or Ctrl-C.   (Owners: R1 + R4 · Pseudocode §16.1)
#
#   sudo lab/reset_lab.sh
#
# Safe to run any time: stops Snort processes started with this repo's rules,
# clears Mininet leftovers, removes our priority-100 drop flows, deletes stale
# pid files.  Run it before every demo.
set -u

if [[ $EUID -ne 0 ]]; then
  echo "reset_lab: needs root — sudo lab/reset_lab.sh" >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SWITCH="${SWITCH:-s1}"

echo "[reset] repo: $REPO_DIR"

# 1. Snort processes started from this repo (matched on our rules path)
if pgrep -f "snort.*${REPO_DIR}/ids" >/dev/null 2>&1; then
  pkill -INT -f "snort.*${REPO_DIR}/ids"; sleep 2
  pkill -KILL -f "snort.*${REPO_DIR}/ids" 2>/dev/null
  echo "[reset] stopped snort"
else
  echo "[reset] no snort running from this repo"
fi

# 2. Our priority-100 drop flows (before mn -c removes the switch)
if command -v ovs-vsctl >/dev/null && ovs-vsctl br-exists "$SWITCH" 2>/dev/null; then
  ovs-ofctl --strict del-flows "$SWITCH" "priority=100,ip" 2>/dev/null || true
  # any per-source drops left behind
  ovs-ofctl dump-flows "$SWITCH" 2>/dev/null | grep -o 'nw_src=[0-9.]*' | sort -u | while read -r m; do
    ovs-ofctl --strict del-flows "$SWITCH" "priority=100,ip,${m}" 2>/dev/null || true
  done
  echo "[reset] removed priority-100 flows on $SWITCH"
fi

# 3. Mininet leftovers (interfaces, namespaces, stray switches)
if command -v mn >/dev/null; then
  mn -c >/dev/null 2>&1 && echo "[reset] mn -c done"
fi

# 4. stale pid files
find "$REPO_DIR/logs" -maxdepth 2 -name '*.pid' -delete 2>/dev/null && echo "[reset] pid files cleared"

echo "[reset] lab reset — safe to run again"
