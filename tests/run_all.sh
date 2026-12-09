#!/bin/bash
# Agent389 v16 — master test runner. Every test here hits real sockets
# (a real mock LDAP server, a real Flask app) — nothing is mocked at the
# Agent389 code level. Exits non-zero if any suite fails.
set -e
cd "$(dirname "$0")/.."

SUITES=(
  "tests/test_ldap_protocol.py"
  "tests/test_discovery.py"
  "tests/test_detection_pipeline.py"
  "tests/test_acl_analysis.py"
  "tests/test_full_integration.py"
)

TOTAL_PASS=0
TOTAL_FAIL=0
FAILED_SUITES=()

for suite in "${SUITES[@]}"; do
  echo ""
  echo "########################################################################"
  echo "# Running $suite"
  echo "########################################################################"
  if python3 "$suite" > /tmp/agent389_suite_output.log 2>&1; then
    tail -3 /tmp/agent389_suite_output.log
    n=$(grep -oE '^[0-9]+ passed' /tmp/agent389_suite_output.log | grep -oE '^[0-9]+' || echo 0)
    TOTAL_PASS=$((TOTAL_PASS + n))
  else
    echo "SUITE FAILED:"
    cat /tmp/agent389_suite_output.log | grep -v "^127.0.0.1\|Serving Flask\|Debug mode\|Running on\|Press CTRL\|WARNING:"
    FAILED_SUITES+=("$suite")
    n=$(grep -oE '^[0-9]+ failed' /tmp/agent389_suite_output.log | grep -oE '^[0-9]+' || echo 1)
    TOTAL_FAIL=$((TOTAL_FAIL + n))
  fi
done

echo ""
echo "########################################################################"
echo "# FINAL TALLY: $TOTAL_PASS passed across all suites"
echo "########################################################################"
if [ ${#FAILED_SUITES[@]} -gt 0 ]; then
  echo "FAILED SUITES: ${FAILED_SUITES[*]}"
  exit 1
fi
echo "ALL SUITES GREEN."
exit 0
