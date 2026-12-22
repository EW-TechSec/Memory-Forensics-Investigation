#!/usr/bin/env bash
# Targeted examination after triage.sh: the exact commands behind findings F2 to F7
# of the report. Run from the repository root.
#
# Usage:  scripts/deep-dive.sh <dc-image> <desktop-image> [output-dir]
# Set VOL to the Volatility 3 command if it is not "vol".

set -uo pipefail

dc="${1:?usage: deep-dive.sh <dc-image> <desktop-image> [output-dir]}"
desk="${2:?usage: deep-dive.sh <dc-image> <desktop-image> [output-dir]}"
out="${3:-output/deep-dive}"
read -r -a vol <<< "${VOL:-vol}"
mkdir -p -- "$out"/{dc-malfind,desk-malfind,dc-file,stager}

run() { echo "+ $*" >&2; "$@"; }

# F4: persistence on the DC (service and Run key).
run "${vol[@]}" -q -r csv -f "$dc" windows.registry.printkey \
    --key 'ControlSet001\Services\coreupdater' > "$out/dc-service-coreupdater.csv"
run "${vol[@]}" -q -r csv -f "$dc" windows.registry.printkey \
    --key 'Microsoft\Windows\CurrentVersion\Run' > "$out/dc-hklm-run.csv"

# F5: the registry key that the Run value reads its payload from, then decode it offline.
run "${vol[@]}" -q -r json -f "$dc" windows.registry.printkey \
    --key '9sEoCawv' > "$out/dc-stager-key.json"
run python3 -I scripts/decode_stager.py "$out/dc-stager-key.json" 45SVAG2o "$out/stager"

# F6: injected regions in the processes malfind flagged.
run "${vol[@]}" -q -o "$out/dc-malfind" -f "$dc" windows.malware.malfind --pid 3724 --dump > "$out/dc-malfind.txt"
run "${vol[@]}" -q -o "$out/desk-malfind" -f "$desk" windows.malware.malfind --pid 3316 2188 --dump > "$out/desk-malfind.txt"

# F3: the binary as cached in memory (only partly resident; see the report).
run "${vol[@]}" -q -o "$out/dc-file" -f "$dc" windows.dumpfiles --physaddr 0x2082ff20 > "$out/dc-dumpfiles.txt"

# F2: map the desktop user SID to a profile.
run "${vol[@]}" -q -r csv -f "$desk" windows.registry.printkey \
    --key 'Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-2232410529-1445159330-2725690660-1106' \
    > "$out/desk-profilelist-1106.csv"

# Hash everything extracted.
find "$out" -type f \( -name '*.dmp' -o -name '*.img' -o -name '*.bin' \) -print0 \
  | sort -z | xargs -0 sha256sum > "$out/extracted-sha256.txt"

echo "Done. Outputs in $out"
