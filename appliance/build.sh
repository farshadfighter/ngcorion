#!/usr/bin/env bash
# Build the NGCorion virtual appliance as an OVA (VMware) and, with
# UPDATE_SIGNING_KEY, its signed update package, all from the current checkout.
# (Since 2.4.1 no VHDX or qcow2 is shipped: VMware is the supported platform.)
#
#   appliance/build.sh
#
# Needs on the build host: docker, packer (with the qemu plugin: `packer init`
# runs below), qemu-system-x86_64, qemu-img, xorriso (or mkisofs), python3.
# With /dev/kvm the VM build takes minutes; without it, set
# PACKER_ACCELERATOR=tcg and expect an hour or more.
#
# Environment (all optional):
#   BASE_REGISTRY, PYPI_INDEX, NPM_REGISTRY  image build mirrors, as for
#                                            docker-compose.yml (defaults: Iran)
#   NGCORION_BACKEND_IMAGE                   package this existing backend image
#                                            instead of building one
#   PACKER_ACCELERATOR                       kvm (default) or tcg
#   BASE_IMAGE_URL, BASE_IMAGE_CHECKSUM      another cloud image (e.g. Debian 13)
#   UPDATE_SIGNING_KEY                       also make the signed update package (.ngcupd)
#   UPDATE_MIN_FROM                          the oldest version it installs over (default 2.4.0)
#   UPDATE_PACKAGE_PYTHON                    a python with `cryptography` (default python3)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
VERSION="$(sed -n 's/^ *VERSION: str = "\(.*\)"/\1/p' "$REPO/app/core/config.py" | head -n1)"
OUT="$HERE/output/$VERSION"
STAGE="$OUT/stage"

: "${BASE_REGISTRY:=docker.arvancloud.ir}"
export BASE_REGISTRY PYPI_INDEX="${PYPI_INDEX:-https://mirror-pypi.runflare.com/simple}" NPM_REGISTRY="${NPM_REGISTRY:-}"

# The container images the appliance runs, by the names docker-compose.yml uses.
COMPOSE_IMAGES=(
    "docker.arvancloud.ir/traefik:v3.7"
    "docker.arvancloud.ir/postgres:17-alpine"
)

echo "[appliance] NGCorion $VERSION -> $OUT"
rm -rf "$OUT"
mkdir -p "$STAGE/bundle"

# The image carries the agent so the Agent page can hand it out (Dockerfile.ngcorion
# copies agent-dist/). Build it here when Go is available; otherwise leave an empty
# directory, which the image build needs and the download endpoint reports honestly as
# "this installation carries no agent".
AGENT_DIST="$REPO/agent-dist"
mkdir -p "$AGENT_DIST"
if [ -x "$AGENT_DIST/ngcorion-agent" ] && [ -f "$AGENT_DIST/ngcorion-agent-setup.exe" ]; then
    echo "[appliance] Using the agent binaries already in agent-dist/"
elif command -v go >/dev/null 2>&1 && command -v makensis >/dev/null 2>&1; then
    echo "[appliance] Building the inventory agent..."
    "$REPO/scripts/build_agent.sh"
else
    echo "[appliance] Go or NSIS missing: the image will not build the agent packages." >&2
    echo "[appliance] Build them with scripts/build_agent.sh (Go 1.22+ and NSIS 3+) and run this again to include them." >&2
fi

if [ -n "${NGCORION_BACKEND_IMAGE:-}" ]; then
    # An image built and tested elsewhere (e.g. by CI), packaged as it is.
    echo "[appliance] Using the backend image $NGCORION_BACKEND_IMAGE"
    docker tag "$NGCORION_BACKEND_IMAGE" "ngcorion/backend:$VERSION"
else
    echo "[appliance] Building the backend image..."
    NGCORION_TAG="$VERSION" docker compose -f "$REPO/docker-compose.yml" --project-directory "$REPO" build backend
fi
docker tag "ngcorion/backend:$VERSION" ngcorion/backend:latest

echo "[appliance] Fetching the other images..."
for image in "${COMPOSE_IMAGES[@]}"; do
    source_image="${BASE_REGISTRY}/${image#docker.arvancloud.ir/}"
    docker pull "$source_image"
    [ "$source_image" = "$image" ] || docker tag "$source_image" "$image"
done
docker save ngcorion/backend:latest "ngcorion/backend:$VERSION" "${COMPOSE_IMAGES[@]}" | gzip -1 > "$STAGE/images.tar.gz"

echo "[appliance] Staging /opt/ngcorion..."
B="$STAGE/bundle"
cp "$REPO/docker-compose.yml" "$B/"
mkdir -p "$B/db/postgres-main" "$B/traefik/dynamic" "$B/traefik/certs" "$B/data/cve" "$B/appliance"
cp "$REPO/db/postgres-main/init.sql" "$B/db/postgres-main/"
cp "$REPO/traefik/dynamic/tls.yml" "$B/traefik/dynamic/"
cp -r "$HERE/ngcorion_appliance" "$B/appliance/"
find "$B/appliance" -name __pycache__ -prune -exec rm -rf {} +
echo "$VERSION" > "$B/VERSION"

# The signed software update package (Administration > Backup and software update on an installed appliance):
# the backend image and the files above. Only where the signing key is given (CI: the
# UPDATE_SIGNING_KEY secret); it is read from the environment, never written to disk.
if [ -n "${UPDATE_SIGNING_KEY:-}" ]; then
    echo "[appliance] Making the signed update package..."
    docker save "ngcorion/backend:$VERSION" | gzip -1 > "$OUT/update-images.tar.gz"
    ${UPDATE_PACKAGE_PYTHON:-python3} "$REPO/scripts/make_update_package.py" \
        --version "$VERSION" --min-from "${UPDATE_MIN_FROM:-2.4.0}" \
        --images "$OUT/update-images.tar.gz" --image "ngcorion/backend:$VERSION" \
        --bundle "$B" --rootfs "$HERE/rootfs" --out "$OUT"
    rm -f "$OUT/update-images.tar.gz"
fi

echo "[appliance] Building the VM image (Packer)..."
# Passed through the environment, not the command line, so it does not show
# in the build host's process list.
PKR_VAR_build_password="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
export PKR_VAR_build_password
packer init "$HERE/packer"
PACKER_ARGS=(
    -var "version=$VERSION"
    -var "stage_dir=$STAGE"
    -var "output_dir=$OUT/qemu"
    -var "accelerator=${PACKER_ACCELERATOR:-kvm}"
)
[ -n "${BASE_IMAGE_URL:-}" ] && PACKER_ARGS+=(-var "base_image_url=$BASE_IMAGE_URL" -var "base_image_checksum=$BASE_IMAGE_CHECKSUM")
packer build "${PACKER_ARGS[@]}" "$HERE/packer"

QCOW2="$OUT/qemu/ngcorion-$VERSION.qcow2"
echo "[appliance] Making the OVA..."
"$HERE/make-ova.sh" "$QCOW2" "$VERSION" "$OUT"
rm -rf "$OUT/qemu" "$STAGE"

(cd "$OUT" && sha256sum ngcorion-"$VERSION".* > SHA256SUMS)
echo "[appliance] Done:"
ls -lh "$OUT"
