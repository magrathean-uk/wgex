#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# M04-T43 routed-endpoint repro (see routed-endpoint.py): exit 0 green, 1 red (host symptom), 2 lab fault.
set -euo pipefail
exec python3 -I -B "$(cd "$(dirname "$0")" && pwd)/routed-endpoint.py" "$@"
