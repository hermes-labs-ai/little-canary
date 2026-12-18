#!/bin/bash
# Based on Hermes Labs' LintLang Feature. Keep the workspace interpreter untouched.
set -euo pipefail
readonly version=0.6.0
readonly envdir="/opt/little-canary-$version"
readonly target=/usr/local/bin/little-canary

if (( EUID != 0 )); then
    echo "Install this Feature as root during the container build." >&2
    exit 1
fi
# shellcheck disable=SC1091
. /etc/os-release
case "$ID" in
    debian|ubuntu) ;;
    *) echo "Expected a Debian or Ubuntu image." >&2; exit 1 ;;
esac

if [[ -e "$target" || -L "$target" ]]; then
    if [[ "$(readlink "$target" || true)" != "$envdir/bin/little-canary" ]]; then
        echo "Refusing to replace an existing $target." >&2
        exit 1
    fi
    "$target" demo --json >/dev/null
    exit 0
fi
if [[ -e "$envdir" || -L "$envdir" ]]; then
    echo "Refusing to reuse an unmanaged $envdir." >&2
    exit 1
fi

missing=()
for pkg in ca-certificates python3 python3-venv; do
    if ! dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -Fqx 'install ok installed'; then
        missing+=("$pkg")
    fi
done
if (( ${#missing[@]} )); then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends "${missing[@]}"
    rm -rf /var/lib/apt/lists/*
fi

umask 022
/usr/bin/python3 -I -m venv "$envdir"
"$envdir/bin/python" -I -m pip --isolated install --disable-pip-version-check \
    --no-cache-dir --no-input --only-binary=:all: "little-canary==$version"
"$envdir/bin/python" -I -m pip check
"$envdir/bin/little-canary" demo --json >/dev/null
mkdir -p /usr/local/bin
ln -s "$envdir/bin/little-canary" "$target"
