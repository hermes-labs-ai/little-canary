#!/bin/bash
# Based on Hermes Labs' LintLang Feature. Keep the workspace interpreter untouched.
set -euo pipefail
readonly version=0.6.0
readonly envdir="/opt/little-canary-$version"
readonly launcher="$envdir/bin/little-canary-isolated"
readonly target=/usr/local/bin/little-canary

verify_installation() {
    if [[ "$("$launcher" --version)" != "little-canary $version" ]]; then
        echo "Expected Little Canary $version in $envdir." >&2
        return 1
    fi
    "$launcher" demo --json >/dev/null
}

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
    if [[ "$(readlink "$target" || true)" != "$launcher" ]]; then
        echo "Refusing to replace an existing $target." >&2
        exit 1
    fi
    verify_installation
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
mkdir -p /opt
mkdir -- "$envdir"
trap 'rm -rf -- "$envdir"' EXIT
/usr/bin/python3 -I -m venv "$envdir"
PIP_CONFIG_FILE=/dev/null "$envdir/bin/python" -I -m pip --isolated install --disable-pip-version-check \
    --no-cache-dir --no-input --only-binary=:all: "little-canary==$version"
PIP_CONFIG_FILE=/dev/null "$envdir/bin/python" -I -m pip --isolated check
printf '#!/bin/sh\nexec "%s/bin/python" -I -m little_canary.cli "$@"\n' "$envdir" > "$launcher"
chmod 0755 "$launcher"
verify_installation
mkdir -p /usr/local/bin
ln -s "$launcher" "$target"
trap - EXIT
