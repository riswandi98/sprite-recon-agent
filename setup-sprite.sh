#!/usr/bin/env bash
# Sleuth setup for a Fly.io Sprite (Sprites 2, persistent Linux).
# Installs Go + the ProjectDiscovery recon tools Sleuth shells out to,
# then verifies with `python3 -m sleuth.cli status`.
# Run once inside the Sprite:  bash setup-sprite.sh
set -euo pipefail

need() { command -v "$1" >/dev/null 2>&1; }

if ! need go; then
  echo "[setup] installing Go..."
  if need apt-get; then
    sudo apt-get update -qq && sudo apt-get install -y -qq golang-go git python3 2>&1 | tail -2 || \
      apt-get update -qq && apt-get install -y -qq golang-go git python3 2>&1 | tail -2
  else
    echo "[setup] ERROR: no apt-get and no Go -- install Go manually" >&2
    exit 1
  fi
fi

export PATH="$PATH:$HOME/go/bin:/usr/local/go/bin"
export GOPATH="${GOPATH:-$HOME/go}"

for tool in subfinder httpx nuclei; do
  if need "$tool"; then
    echo "[setup] $tool already installed: $(command -v $tool)"
  else
    echo "[setup] installing $tool..."
    case "$tool" in
      subfinder) go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest ;;
      httpx)     go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest ;;
      nuclei)    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest ;;
    esac
  fi
done

echo "[setup] updating nuclei templates..."
# go install puts binaries in GOBIN (mise Go: .../installs/go/<ver>/bin),
# which is not on a fresh shell's PATH -- add it, then symlink the tools
# into ~/go/bin (already on PATH) so every later shell finds them.
GOBIN_DIR="$(go env GOBIN 2>/dev/null || echo "$HOME/go/bin")"
export PATH="$PATH:$GOBIN_DIR"
mkdir -p "$HOME/go/bin"
for tool in subfinder httpx nuclei; do
  if [ -x "$GOBIN_DIR/$tool" ] && [ ! -x "$HOME/go/bin/$tool" ]; then
    ln -sf "$GOBIN_DIR/$tool" "$HOME/go/bin/$tool"
    echo "[setup] linked $tool -> $HOME/go/bin/$tool"
  fi
done
export PATH="$PATH:$HOME/go/bin"
nuclei -update-templates -silent || echo "[setup] WARNING: template update failed (will retry on first scan)"

echo "[setup] verifying..."
python3 -m sleuth.cli status
echo "[setup] done. Run the demo:  bash demo.sh"
