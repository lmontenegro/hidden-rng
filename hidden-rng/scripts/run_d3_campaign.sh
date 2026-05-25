#!/usr/bin/env bash
# Detached launcher for the D3 HNP campaign (PRD §13.12, grid per §6.4).
#
# Why this exists: the 2026-05-21 run was a Claude-harness background task
# bound to the session. When the session ended ~11h in, the process died
# mid-first-cell and left no output. This launcher uses `setsid` to run the
# campaign in its own session so it survives logout / SSH / Claude-session
# teardown, and logs to a persistent file under results/detection/.
#
# Paths are derived from this script's location (portable laptop <-> VM).
#
# Usage:
#   scripts/run_d3_campaign.sh                  # full grid, module defaults
#   scripts/run_d3_campaign.sh --n_workers 16   # extra flags pass through
#   scripts/run_d3_campaign.sh --no_resume      # force re-run all cells
#   VENV=/path/to/.venv scripts/run_d3_campaign.sh   # override venv
#
# All arguments are forwarded to `python -m src.attacks.hnp_attack --campaign`.
# Resumable at cell granularity (existing d3_hnp_*.json skipped) and, within a
# cell, at trial granularity (d3_hnp_*.partial.jsonl sidecar).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # hidden-rng/
cd "$REPO_ROOT"

VENV="${VENV:-$REPO_ROOT/../.venv}"
if [ -f "$VENV/bin/activate" ]; then
    # shellcheck disable=SC1091
    source "$VENV/bin/activate"
fi

LOG_DIR="$REPO_ROOT/results/detection"
mkdir -p "$LOG_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOG="$LOG_DIR/d3_campaign_${STAMP}.log"
PIDFILE="$LOG_DIR/d3_campaign.pid"

# Refuse to double-launch onto the same output dir.
if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null; then
    echo "D3 campaign already running (PID $(cat "$PIDFILE")). Abort." >&2
    exit 1
fi

# setsid -> new session, detached from this shell so it outlives the launching
# context. The inner shell writes its own PID (which becomes python via exec,
# so the pidfile is authoritative) before redirecting all output to the log.
setsid bash -c '
    echo $$ > "$1"; shift
    exec python -m src.attacks.hnp_attack --campaign "$@"
' _ "$PIDFILE" "$@" < /dev/null > "$LOG" 2>&1 &

echo "D3 campaign launched (detached, survives this session)."
echo "  PID:     in $PIDFILE"
echo "  Log:     $LOG"
echo "  Monitor: tail -f \"$LOG\""
echo "  Cells:   ls \"$LOG_DIR\"/d3_hnp_*.json | wc -l   # target 24"
echo "  Stop:    kill \"\$(cat '$PIDFILE')\""
