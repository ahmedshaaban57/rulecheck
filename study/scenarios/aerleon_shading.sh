#!/bin/sh
# Upstream observation: Aerleon 1.18.0 (aclgen) shade check and term ordering.
# Questions: does --shade_check stop generation when a later term can never match?
# Does generated output keep term order and end in a default deny? Does it catch shading by a union of terms?
set -u
HERE="$(cd "$(dirname "$0")/../aerleon" && pwd)"
ACLGEN="$HERE/../../tools/aerleon-venv/bin/aclgen"
OUT=$(mktemp -d)
cd "$HERE"
echo "== aerleon version"; "$HERE/../../tools/aerleon-venv/bin/python" -c "import importlib.metadata as m; print('aerleon', m.version('aerleon'))"
echo "== case 1: office proposed policy (broad deny before staff allow), --shade_check"
"$ACLGEN" --base_directory policies --definitions_directory def --output_directory "$OUT/office" --shade_check --stderrthreshold=warning 2>&1 | grep -E "shaded|rror|writing file" | sed 's/^[IWE][0-9.: ]*[0-9]* [a-z_.]*:[0-9]*\] //'
echo "aclgen exit code: $?  (pipeline; see next line for aclgen's own)"
"$ACLGEN" --base_directory policies --definitions_directory def --output_directory "$OUT/office2" --shade_check >/dev/null 2>&1; echo "aclgen own exit code: $?"
echo "-- files written:"; ls "$OUT/office2"
echo "-- generated iptables for proposed (term order and default):"; grep -E "^-P|^-A FORWARD" "$OUT/office2/office_proposed"
echo "-- generated nftables base chain for proposed:"; sed -n '/chain root0/,/}/p' "$OUT/office2/office_proposed.nft"
echo "== case 2: allow term covered only by the union of two earlier denies, --shade_check"
msg=$("$ACLGEN" --base_directory union --definitions_directory def --output_directory "$OUT/union" --shade_check --stderrthreshold=warning 2>&1 | grep -E "shaded|rror")
echo "shading messages: ${msg:-(none)}"
"$ACLGEN" --base_directory union --definitions_directory def --output_directory "$OUT/union2" --shade_check >/dev/null 2>&1; echo "aclgen own exit code: $?"
grep -E "^-A FORWARD" "$OUT/union2/union_shade"
rm -rf "$OUT"
