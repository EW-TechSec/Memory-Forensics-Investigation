#!/usr/bin/env bash
# Raw string search across a whole memory image, for text that structured plugins do not
# reach (browser history, cached URLs, freed buffers). Searches ASCII and UTF-16LE, which
# is how Windows stores most strings. Behind finding F9 of the report.
#
# Usage:  scripts/raw-search.sh <memory-image> <literal-string>
# Example: scripts/raw-search.sh citadeldc01.mem 194.61.24.102
#
# Prints, for each encoding, every distinct match with up to 60 printable characters of
# context on each side, and how often it occurs. Offsets: add -b to the grep commands.

set -uo pipefail

image="${1:?usage: raw-search.sh <memory-image> <literal-string>}"
needle="${2:?usage: raw-search.sh <memory-image> <literal-string>}"
[[ -r "$image" ]] || { echo "Cannot read image: $image" >&2; exit 1; }

# Build the patterns: the literal with regex characters escaped, and its UTF-16LE form.
ascii=$(printf '%s' "$needle" | sed 's/[][\.*^$+?(){}|/]/\\&/g')
utf16=$(printf '%s' "$needle" | sed 's/./&\n/g' | sed '/^$/d' \
        | sed 's/[][\.*^$+?(){}|/]/\\&/' | sed 's/$/\\x00/' | tr -d '\n')

echo "== ASCII"
LC_ALL=C grep -a -o -P "[\x20-\x7e]{0,60}${ascii}[\x20-\x7e]{0,60}" "$image" \
  | sort | uniq -c | sort -rn

echo "== UTF-16LE"
LC_ALL=C grep -a -o -P "(?:[\x20-\x7e]\x00){0,60}${utf16}(?:[\x20-\x7e]\x00){0,60}" "$image" \
  | tr -d '\0' | sort | uniq -c | sort -rn
