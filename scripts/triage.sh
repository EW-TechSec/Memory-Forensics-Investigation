#!/usr/bin/env bash
# Memory triage with Volatility 3.
#
# Hashes the image, records the tool version and times (a chain-of-custody log),
# then runs a fixed set of Windows plugins and saves each one's output as a
# separate file, so every claim in the README can point to the output behind it.
#
# Usage:  scripts/triage.sh <memory-image> [output-dir]
# Set VOL to the Volatility 3 command if it is not "vol" (e.g. VOL="python3 vol.py").
#
# The image is only read, never changed. A plugin that fails is logged and skipped.

set -uo pipefail

image="${1:?usage: triage.sh <memory-image> [output-dir]}"
out="${2:-output/$(basename -- "$image")}"
read -r -a vol <<< "${VOL:-vol}"

[[ -f "$image" && -r "$image" ]] || { echo "Cannot read image: $image" >&2; exit 1; }
mkdir -p -- "$out"
log="$out/00-custody-log.txt"

stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }

{
  echo "Image:          $(realpath -- "$image")"
  echo "Size (bytes):   $(stat -c %s -- "$image")"
  echo "Started (UTC):  $(stamp)"
  echo "Analyst host:   $(uname -srm)"
  echo "Volatility:     $("${vol[@]}" -h 2>&1 | head -n 1)"
  echo "SHA-256 (before): $(sha256sum -- "$image" | cut -d' ' -f1)"
} > "$log"

# Order matters: identify the system first, then processes, then what they did.
plugins=(
  windows.info                       # OS build, capture time
  windows.pslist                     # processes from the active list
  windows.psscan                     # processes found by scanning: unlinked or exited ones show up here only
  windows.pstree                     # parent-child relationships
  windows.cmdline                    # how each process was started
  windows.netscan                    # sockets and connections, with owning process
  windows.malware.malfind            # memory regions that look injected (executable, not backed by a file)
  windows.dlllist                    # loaded modules
  windows.svcscan                    # services, including ones installed for persistence
  windows.getsids                    # which account each process runs as
  windows.filescan                   # file objects in memory
  windows.registry.hivelist          # loaded registry hives
  windows.registry.userassist        # programs a user ran from the GUI
)

for p in "${plugins[@]}"; do
  f="$out/${p}.csv"
  echo "[$(stamp)] $p" | tee -a "$log"
  if "${vol[@]}" -q -r csv -f "$image" "$p" > "$f" 2> "$out/${p}.err"; then
    rm -f -- "$out/${p}.err"
  else
    echo "    FAILED (see ${p}.err)" | tee -a "$log"
  fi
done

{
  echo "SHA-256 (after):  $(sha256sum -- "$image" | cut -d' ' -f1)"
  echo "Finished (UTC): $(stamp)"
} >> "$log"

echo "Done. Outputs in $out"
