#!/bin/bash
set -euo pipefail
# Enter a disposable network namespace before the harness uses any socket.
# Killing PID 1 tears down the second namespace and all helpers too.
exec sudo -n timeout -k 5 150 unshare -n -p -f --mount-proc --kill-child python3 -uIB "$(dirname "$0")/run.py" "$@"
