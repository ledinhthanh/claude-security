#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v go >/dev/null; then
  echo "Go is not installed. Install with: brew install go"
  exit 1
fi

mkdir -p "$HOME/.claude/security"
mkdir -p "$HOME/.claude/hooks"

if [ ! -f "$HOME/.claude/security/policy.yaml" ]; then
  cp config.example.yaml "$HOME/.claude/security/policy.yaml"
  echo "Created $HOME/.claude/security/policy.yaml"
fi

make install

echo ""
echo "Next steps:"
echo "  1. Review/edit $HOME/.claude/security/policy.yaml"
echo "  2. Verify $HOME/.claude/settings.json has the security-gate hook registered"
echo "  3. Run ./scripts/smoke.sh to verify behaviour"