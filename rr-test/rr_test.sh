#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"

cpu=$(python3 -c 'import os; print(max(os.sched_getaffinity(0)))')
pids=()

cleanup() {
    if ((${#pids[@]})); then
        kill "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for i in 1 2 3; do
    taskset -c "$cpu" ./rr_burn &
    pids+=("$!")
done

printf 'Test CPU: %s; worker PIDs: %s\n' "$cpu" "${pids[*]}"
sleep 1
for pid in "${pids[@]}"; do
    taskset -pc "$pid"
    # Informational: /proc/PID/sched availability depends on kernel config.
    grep -F 'ext.enabled' "/proc/$pid/sched" || true
done

pid_list=$(IFS=,; printf '%s' "${pids[*]}")
pidstat -u -p "$pid_list" 1 10
