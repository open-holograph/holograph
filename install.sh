#!/bin/sh
set -eu

REPO="open-holograph/holograph"
OS=$(uname -s)
ARCH=$(uname -m)

case "$OS-$ARCH" in
  Linux-x86_64)  ARTIFACT="holograph-linux-x86_64" ;;
  Darwin-arm64)  ARTIFACT="holograph-macos-arm64" ;;
  Darwin-x86_64) ARTIFACT="holograph-macos-x86_64" ;;
  *)
    echo "Unsupported platform: $OS-$ARCH" >&2
    exit 1
    ;;
esac

URL="https://github.com/$REPO/releases/latest/download/$ARTIFACT"
DEST="/usr/local/bin/holograph"

echo "Downloading $ARTIFACT..."
TMP=$(mktemp)
curl -fsSL "$URL" -o "$TMP"
chmod +x "$TMP"

if [ -w "$(dirname "$DEST")" ]; then
  mv "$TMP" "$DEST"
else
  sudo mv "$TMP" "$DEST"
fi

echo "Installed holograph to $DEST"
echo "Run: holograph watch essay.md"
