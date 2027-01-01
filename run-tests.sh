#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

bash test/purity_gate.sh

if [ ! -d node_modules ]; then
  npm install
fi

if [ -z "${JAVA_HOME:-}" ] && [ -d /opt/homebrew/opt/openjdk ]; then
  export JAVA_HOME=/opt/homebrew/opt/openjdk
fi

npx shadow-cljs compile node-test --config-merge '{:autorun false}'
exec node --enable-source-maps target/node-test.js
