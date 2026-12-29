#!/bin/sh
set -eu

REPO_URL="__REPO_URL__"
if [ "$REPO_URL" = "__REPO""_URL__" ] || [ -z "$REPO_URL" ]; then
    REPO_URL="https://hompain.github.io/UTools"
fi
REPO_URL="${REPO_URL%/}"

KEYRING_PATH="/usr/share/keyrings/utools-archive-keyring.gpg"
SOURCES_PATH="/etc/apt/sources.list.d/utools.sources"
REPO_ONLY=0

usage() {
    cat <<EOF
Usage: install.sh [options]

Configures the official UTools APT repository and installs UTools.

Options:
  --repo-only   Configure the APT repository and update package lists without installing utools
  -h, --help    Show this help message and exit
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --repo-only)
            REPO_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: root privileges are required. Re-run with sudo, for example:" >&2
    echo "  curl -fsSL ${REPO_URL}/install.sh | sudo sh" >&2
    exit 1
fi

if ! command -v dpkg >/dev/null 2>&1 || ! command -v apt-get >/dev/null 2>&1; then
    echo "Error: dpkg and apt-get are required (Debian/Ubuntu/Armbian-based systems only)." >&2
    exit 1
fi

ARCH="$(dpkg --print-architecture)"
case "$ARCH" in
    amd64|arm64)
        ;;
    *)
        echo "Error: unsupported architecture '${ARCH}'. Supported architectures: amd64, arm64." >&2
        exit 1
        ;;
esac

TMP_KEY="$(mktemp)"
trap 'rm -f "$TMP_KEY"' EXIT

echo "Downloading UTools APT repository signing key..."
if command -v curl >/dev/null 2>&1; then
    curl -fsSL "${REPO_URL}/utools-archive-keyring.gpg" -o "$TMP_KEY"
elif command -v wget >/dev/null 2>&1; then
    wget -qO "$TMP_KEY" "${REPO_URL}/utools-archive-keyring.gpg"
else
    echo "Error: neither curl nor wget is installed. Install one of them and try again." >&2
    exit 1
fi

if [ ! -s "$TMP_KEY" ]; then
    echo "Error: downloaded signing key is empty." >&2
    exit 1
fi

install -D -m 0644 "$TMP_KEY" "$KEYRING_PATH"

mkdir -p "$(dirname "$SOURCES_PATH")"
cat > "$SOURCES_PATH" <<EOF
Types: deb
URIs: ${REPO_URL}
Suites: stable
Components: main
Architectures: ${ARCH}
Signed-By: ${KEYRING_PATH}
EOF
chmod 0644 "$SOURCES_PATH"

echo "Configured UTools APT repository in ${SOURCES_PATH} (${ARCH})."
echo "Updating APT package lists..."
apt-get update

if [ "$REPO_ONLY" -eq 1 ]; then
    echo "Done. You can install UTools later with: sudo apt install utools"
    exit 0
fi

echo "Installing utools..."
apt-get install -y utools

cat <<EOF

UTools has been installed successfully.
  Web UI:         http://127.0.0.1:6060 (localhost only by default)
  Service status: systemctl status utools
  CLI help:       utools --help
  Updates:        sudo apt update && sudo apt upgrade utools
EOF
