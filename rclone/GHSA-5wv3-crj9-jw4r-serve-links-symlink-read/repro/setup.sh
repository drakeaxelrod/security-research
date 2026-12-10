#!/bin/bash
# Creates bob's repository on a lab restic server and puts a marker in it, so there is
# something of bob's for alice to reach. Usage: ./setup.sh [base-url]   (default http://127.0.0.1:8094)
set -eu
BASE=${1:-http://127.0.0.1:8094}
curl -s -o /dev/null -w 'create /bob/: HTTP %{http_code}\n' -u bob:bobpw -X POST "$BASE/bob/?create=true"
curl -s -o /dev/null -w 'write /bob/config: HTTP %{http_code}\n' -u bob:bobpw -X POST --data-binary 'bob-repository-config-canary-5512' "$BASE/bob/config"
curl -s -o /dev/null -w 'create /alice/: HTTP %{http_code}\n' -u alice:alicepw -X POST "$BASE/alice/?create=true"
