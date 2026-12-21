#!/bin/bash
set -euo pipefail
# Enter a private PID and network namespace before starting any client or Hub.
exec sudo -n timeout -k 3 75 unshare -n -p -f --mount-proc --kill-child python3 -uIB "$(dirname "$0")/forward.py" "$@"
