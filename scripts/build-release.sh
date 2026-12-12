#!/usr/bin/env bash
# Build dist/nirikshak-<version>.tar.gz and .zip from the working tree,
# with a SHA256SUMS file. Refuses to package real settings or keys.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="$(cat VERSION)"
NAME="nirikshak-$VERSION"
OUT=dist
rm -rf "${OUT:?}/${NAME:?}"
mkdir -p "$OUT/$NAME"

# files to ship: everything tracked by git, or the tree minus build output
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git ls-files -z | xargs -0 -I{} cp --parents {} "$OUT/$NAME/"
else
    tar --exclude=./dist --exclude=./.git --exclude='__pycache__' -cf - . | tar -xf - -C "$OUT/$NAME"
fi

# never ship real settings or keys
bad=$(find "$OUT/$NAME" \( -name 'nirikshak.conf' -o \( -name '*.ini' ! -name '*.ini.example' \) -o -name '*.key' -o -name '*.pem' \) -print)
[[ -z $bad ]] || { echo "refusing to package: $bad" >&2; exit 1; }

chmod 755 "$OUT/$NAME/install.sh"
(cd "$OUT" && tar -czf "$NAME.tar.gz" "$NAME" && rm -f "$NAME.zip" && zip -qr "$NAME.zip" "$NAME")
(cd "$OUT" && sha256sum "$NAME.tar.gz" "$NAME.zip" > SHA256SUMS)
rm -rf "${OUT:?}/$NAME"
echo "built:"; ls -l "$OUT"
