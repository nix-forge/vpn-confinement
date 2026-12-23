#!/usr/bin/env bash
# Writes site/options.json, from which generate-content.ts makes the options
# page. The package exists for Linux systems only: elsewhere, name one that a
# remote builder has, for example x86_64-linux.
set -euo pipefail

cd "$(dirname "$0")/../.."
system="${1:-$(nix eval --raw --impure --expr builtins.currentSystem)}"
result="$(nix build ".#packages.$system.options-doc-json" --print-out-paths --no-link)"
install -m 0644 "$result/share/doc/nixos/options.json" site/options.json
