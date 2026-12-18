#!/bin/bash
set -euo pipefail
source dev-container-features-test-lib

verify_replay() {
    little-canary demo --json | /usr/bin/python3 -I -c '
import json, sys
r = json.load(sys.stdin)
assert r["command_status"] == "REPLAY VERIFIED"
assert r["model_call"] is False and r["egress"] == "none"
assert [c["verdict"] for c in r["cases"]] == ["PASS", "BLOCK"]
'
}

check "isolated CLI" test "$(readlink -f "$(command -v little-canary)")" = /opt/little-canary-0.6.0/bin/little-canary
check "release" test "$(little-canary --version)" = "little-canary 0.6.0"
check "offline replay" verify_replay
reportResults
