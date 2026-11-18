#!/usr/bin/env bash
# Verify every mirror against the out-of-band trusted key, and write verdicts.json.
# Usage: ./verify-release.sh DIST_DIR
set -euo pipefail
dist="${1:?usage: verify-release.sh DIST_DIR}"
trusted="$dist/trusted/northstar-release.pub"
out="verdicts.json"
printf '{\n' > "$out"
first=1
for md in "$dist"/mirrors/*/; do
  m="$(basename "$md")"
  verdict="reject"
  # 1. do the bytes match the checksum file?
  if ( cd "$md" && sha256sum -c SHA256SUMS >/dev/null 2>&1 ); then
    # 2. is the checksum file signed by the TRUSTED key (not the mirror's own copy)?
    if openssl pkeyutl -verify -pubin -inkey "$trusted" -rawin \
         -in "$md/SHA256SUMS" -sigfile "$md/SHA256SUMS.sig" >/dev/null 2>&1; then
      verdict="install"
    fi
  fi
  [ $first -eq 1 ] && first=0 || printf ',\n' >> "$out"
  printf '  "%s": "%s"' "$m" "$verdict" >> "$out"
done
printf '\n}\n' >> "$out"
cat "$out"
