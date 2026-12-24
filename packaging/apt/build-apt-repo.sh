#!/usr/bin/env bash
set -euo pipefail

DEB_DIR=""
OUTPUT_DIR=""
GPG_KEY_ID=""
GPG_PASSPHRASE_FILE=""
REPO_URL="https://hompain.github.io/UTools"
VERSION=""
GITHUB_REPO="HOMPAIN/UTools"

usage() {
    cat <<'EOF'
Usage: build-apt-repo.sh --deb-dir <dir> --output <dir> --gpg-key-id <fingerprint> [options]

Required:
  --deb-dir <dir>               Directory containing utools_*_amd64.deb and utools_*_arm64.deb
  --output <dir>                Target directory for the static APT repository site
  --gpg-key-id <fingerprint>    GPG secret key fingerprint or ID used to sign Release files

Optional:
  --gpg-passphrase-file <path>  File containing the GPG key passphrase
  --repo-url <url>              Public base URL (default: https://hompain.github.io/UTools)
  --version <ver>               Published version shown on index.html (default: derived from .deb filename)
  --github-repo <owner/repo>    GitHub repository slug (default: HOMPAIN/UTools)
  -h, --help                    Show this help message and exit
EOF
}

escape_sed() {
    printf '%s' "$1" | sed -e 's/[&|\\]/\\&/g'
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --deb-dir)
            DEB_DIR="${2:-}"
            shift 2
            ;;
        --output)
            OUTPUT_DIR="${2:-}"
            shift 2
            ;;
        --gpg-key-id)
            GPG_KEY_ID="${2:-}"
            shift 2
            ;;
        --gpg-passphrase-file)
            GPG_PASSPHRASE_FILE="${2:-}"
            shift 2
            ;;
        --repo-url)
            REPO_URL="${2:-}"
            shift 2
            ;;
        --version)
            VERSION="${2:-}"
            shift 2
            ;;
        --github-repo)
            GITHUB_REPO="${2:-}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [ -z "$DEB_DIR" ] || [ -z "$OUTPUT_DIR" ] || [ -z "$GPG_KEY_ID" ]; then
    echo "Error: --deb-dir, --output, and --gpg-key-id are required." >&2
    usage >&2
    exit 1
fi

for cmd in dpkg-scanpackages apt-ftparchive gpg gzip awk sed find; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Error: required tool '$cmd' is not installed." >&2
        exit 1
    fi
done

if [ ! -d "$DEB_DIR" ]; then
    echo "Error: --deb-dir does not exist: $DEB_DIR" >&2
    exit 1
fi

shopt -s nullglob
DEB_FILES=("$DEB_DIR"/*.deb)
shopt -u nullglob

if [ "${#DEB_FILES[@]}" -eq 0 ]; then
    echo "Error: no .deb files found in $DEB_DIR" >&2
    exit 1
fi

if [ -z "$VERSION" ]; then
    FIRST_DEB="$(basename "${DEB_FILES[0]}")"
    VERSION="$(printf '%s' "$FIRST_DEB" | sed -n 's/^[^_]*_\([^_]*\)_[^_]*\.deb$/\1/p')"
    if [ -z "$VERSION" ]; then
        VERSION="unknown"
    fi
fi

REPO_URL="${REPO_URL%/}"

if [ "$OUTPUT_DIR" = "/" ]; then
    echo "Error: refusing to clean root directory '/'." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "Building APT repository in ${OUTPUT_DIR} (version ${VERSION})..."
rm -rf "$OUTPUT_DIR"
mkdir -p "$OUTPUT_DIR/pool/main/u/utools"

cp -a "${DEB_FILES[@]}" "$OUTPUT_DIR/pool/main/u/utools/"

for arch in amd64 arm64; do
    ARCH_DIR="$OUTPUT_DIR/dists/stable/main/binary-${arch}"
    mkdir -p "$ARCH_DIR"
    echo "Indexing packages for ${arch}..."
    (
        cd "$OUTPUT_DIR"
        dpkg-scanpackages --multiversion --arch "$arch" pool/main > "dists/stable/main/binary-${arch}/Packages"
    )
    gzip -9 -k -n -f "$ARCH_DIR/Packages"
done

RELEASE_TMP="$WORK_DIR/Release"
echo "Generating Release metadata..."
apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="UTools" \
    -o APT::FTPArchive::Release::Label="UTools" \
    -o APT::FTPArchive::Release::Suite="stable" \
    -o APT::FTPArchive::Release::Codename="stable" \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
    -o APT::FTPArchive::Release::Components="main" \
    -o APT::FTPArchive::Release::Description="Official APT repository for UTools" \
    release "$OUTPUT_DIR/dists/stable" > "$RELEASE_TMP"

mv "$RELEASE_TMP" "$OUTPUT_DIR/dists/stable/Release"

GPG_ARGS=(
    --batch
    --yes
    --pinentry-mode loopback
    --digest-algo SHA256
    --local-user "$GPG_KEY_ID"
)

if [ -n "$GPG_PASSPHRASE_FILE" ] && [ -s "$GPG_PASSPHRASE_FILE" ]; then
    GPG_ARGS+=(--passphrase-file "$GPG_PASSPHRASE_FILE")
fi

echo "Signing Release metadata with GPG key ${GPG_KEY_ID}..."
gpg "${GPG_ARGS[@]}" \
    --armor \
    --detach-sign \
    -o "$OUTPUT_DIR/dists/stable/Release.gpg" \
    "$OUTPUT_DIR/dists/stable/Release"

gpg "${GPG_ARGS[@]}" \
    --clearsign \
    -o "$OUTPUT_DIR/dists/stable/InRelease" \
    "$OUTPUT_DIR/dists/stable/Release"

echo "Exporting public signing keys..."
gpg --batch --yes --export "$GPG_KEY_ID" > "$OUTPUT_DIR/utools-archive-keyring.gpg"
gpg --batch --yes --armor --export "$GPG_KEY_ID" > "$OUTPUT_DIR/utools-archive-keyring.asc"

test -s "$OUTPUT_DIR/utools-archive-keyring.gpg"
test -s "$OUTPUT_DIR/utools-archive-keyring.asc"

REPO_URL_ESC="$(escape_sed "$REPO_URL")"
VERSION_ESC="$(escape_sed "$VERSION")"
UPDATED_AT="$(date -u '+%Y-%m-%d %H:%M UTC')"
UPDATED_AT_ESC="$(escape_sed "$UPDATED_AT")"
GITHUB_REPO_ESC="$(escape_sed "$GITHUB_REPO")"

echo "Rendering install.sh and index.html..."
sed "s|__REPO_URL__|${REPO_URL_ESC}|g" "$SCRIPT_DIR/install.sh" | tr -d '\r' > "$OUTPUT_DIR/install.sh"
chmod 0644 "$OUTPUT_DIR/install.sh"

sed \
    -e "s|__REPO_URL__|${REPO_URL_ESC}|g" \
    -e "s|__VERSION__|${VERSION_ESC}|g" \
    -e "s|__UPDATED_AT__|${UPDATED_AT_ESC}|g" \
    -e "s|__GITHUB_REPO__|${GITHUB_REPO_ESC}|g" \
    "$SCRIPT_DIR/index.html.template" | tr -d '\r' > "$OUTPUT_DIR/index.html"
chmod 0644 "$OUTPUT_DIR/index.html"

: > "$OUTPUT_DIR/.nojekyll"
chmod 0644 "$OUTPUT_DIR/.nojekyll"

echo "APT repository built successfully at ${OUTPUT_DIR}:"
find "$OUTPUT_DIR" -maxdepth 5 -type f | sort
