#!/usr/bin/env bash
# Purity and white-label gate for ap2p-cljs.
# Public namespaces (src/ap2p/*.cljs) must contain zero JS/WASM interop tokens.
set -uo pipefail
cd "$(dirname "$0")/.."

status=0

for req in LICENSE NOTICE README.md; do
  if [ ! -f "$req" ]; then
    echo "PURITY: missing required file $req"
    status=1
  fi
done

if ! grep -q 'AS IS' README.md 2>/dev/null; then
  echo "PURITY: README.md missing \"AS IS\" warranty disclaimer"
  status=1
fi

# 1) Public namespace purity (direct files under src/ap2p/, excluding impl/).
pub_files=$(find src/ap2p -maxdepth 1 -name '*.cljs' | sort)
if [ -z "$pub_files" ]; then
  echo "PURITY: no public namespaces found in src/ap2p/"
  status=1
else
  hits=$(grep -nE 'js/|#js|clj->js|js->clj|goog\.object|\(\.-|\(\.[a-zA-Z]|Wasm' $pub_files 2>/dev/null || true)
  if [ -n "$hits" ]; then
    echo "PURITY: JS/WASM interop leaked into public ap2p.* namespace:"
    echo "$hits"
    status=1
  fi
fi

# 2) Repo-wide white-label & dependency hygiene.
scan_paths=""
for p in src test README.md deps.edn shadow-cljs.edn package.json; do
  [ -e "$p" ] && scan_paths="$scan_paths $p"
done

check () {
  local name="$1" pattern="$2"
  local h
  h=$(grep -rniIE --exclude=purity_gate.sh --exclude-dir=node_modules --exclude-dir=target --exclude-dir=.shadow-cljs "$pattern" $scan_paths 2>/dev/null || true)
  if [ -n "$h" ]; then
    echo "PURITY: $name"
    echo "$h"
    status=1
  fi
}

check "noble-dep" '@''noble'
check "personal-paths" '/''Users/|/''home/'
check "git-url-deps" ':git/url'

if [ -n "${IDPAT_FILE:-}" ] && [ -f "$IDPAT_FILE" ]; then
  while IFS= read -r pat; do
    pat="${pat#"${pat%%[![:space:]]*}"}"
    pat="${pat%"${pat##*[![:space:]]}"}"
    [ -z "$pat" ] && continue
    [[ "$pat" == \#* ]] && continue
    check "external-pattern" "$pat"
  done < "$IDPAT_FILE"
fi

if [ "$status" -eq 0 ]; then
  echo "PURITY: clean"
fi
exit "$status"
