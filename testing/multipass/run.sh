#!/usr/bin/env bash
set -euo pipefail

VM_NAME="${KAVACH_MULTIPASS_VM:-kavach-security-test}"
PROJECT_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ARCHIVE="$(mktemp -t kavach-self-healing.XXXXXX.tar.gz)"
IMAGE_ARCHIVE="$(mktemp -t kavach-node-image.XXXXXX.tar)"
DOCKER_IMAGE="${KAVACH_DOCKER_IMAGE:-node:22-alpine}"
PINNED_DOCKER_IMAGE_ID="${KAVACH_MULTIPASS_DOCKER_IMAGE_ID:-sha256:0e1754758c2df4cfa3e68d59e2e1b7374bb7fd9ea6328eaaacf15cc934af8202}"
CREATED_VM=0
RESULT_DIR="${KAVACH_MULTIPASS_RESULT_DIR:-$PROJECT_ROOT/testing/results/multipass-$(date -u +%Y%m%dT%H%M%SZ)}"
cleanup() {
  local code=$?
  mkdir -p "$RESULT_DIR"
  if multipass info "$VM_NAME" >/dev/null 2>&1; then
    multipass exec "$VM_NAME" -- bash -lc 'tar -czf /home/ubuntu/multipass-evidence.tar.gz -C /home/ubuntu/kavach-project testing/results/multipass' >/dev/null 2>&1 || true
    multipass transfer "$VM_NAME:/home/ubuntu/multipass-evidence.tar.gz" "$RESULT_DIR/" >/dev/null 2>&1 || true
  fi
  if [[ "$CREATED_VM" == "1" && "${KAVACH_MULTIPASS_RETAIN:-false}" != "true" ]]; then
    multipass stop "$VM_NAME" >/dev/null 2>&1 || true
    multipass delete --purge "$VM_NAME" >/dev/null 2>&1 || true
  fi
  rm -f "$ARCHIVE"
  rm -f "$IMAGE_ARCHIVE"
  exit "$code"
}
trap cleanup EXIT

if ! command -v multipass >/dev/null 2>&1; then
  echo "Multipass is not installed. Install it on the host, then rerun this script." >&2
  exit 2
fi

if ! multipass info "$VM_NAME" >/dev/null 2>&1; then
  multipass launch 26.04 --name "$VM_NAME" --cpus 2 --memory 4G --disk 20G
  CREATED_VM=1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "Host Docker is required to transfer the approved pinned image into the isolated VM." >&2
  exit 2
fi
HOST_IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$DOCKER_IMAGE" 2>/dev/null || true)"
if [[ "$HOST_IMAGE_ID" != "$PINNED_DOCKER_IMAGE_ID" ]]; then
  echo "The host does not contain the approved Docker image $DOCKER_IMAGE with ID $PINNED_DOCKER_IMAGE_ID (found ${HOST_IMAGE_ID:-missing})." >&2
  exit 2
fi
docker save --output "$IMAGE_ARCHIVE" "$DOCKER_IMAGE"

COPYFILE_DISABLE=1 tar -czf "$ARCHIVE" \
  --exclude='./node_modules' \
  --exclude='./.git' \
  --exclude='./docx_render*' \
  --exclude='./kavach_doc_assets' \
  --exclude='./testing/results' \
  -C "$PROJECT_ROOT" \
  package.json package-lock.json *.mjs benchmarks public self_healing migrations tests testing vendor

multipass transfer "$ARCHIVE" "$VM_NAME:/home/ubuntu/kavach-self-healing.tar.gz"
multipass transfer "$IMAGE_ARCHIVE" "$VM_NAME:/home/ubuntu/kavach-node-image.tar"
multipass exec "$VM_NAME" -- env "DOCKER_IMAGE=$DOCKER_IMAGE" "PINNED_DOCKER_IMAGE_ID=$PINNED_DOCKER_IMAGE_ID" bash -lc '
  set -euo pipefail
  NODE_VERSION="22.14.0"
  NODE_ARCH="arm64"
  sudo apt-get update
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl git jq python3 python3-venv docker.io xz-utils
  curl -fsSLO "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"
  curl -fsSLO "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt"
  grep "  node-v${NODE_VERSION}-linux-${NODE_ARCH}\\.tar\\.xz$" SHASUMS256.txt | sha256sum -c -
  sudo tar -xJf "node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" -C /opt
  sudo ln -sfn "/opt/node-v${NODE_VERSION}-linux-${NODE_ARCH}" /opt/kavach-node
  sudo ln -sfn /opt/kavach-node/bin/node /usr/local/bin/node
  sudo ln -sfn /opt/kavach-node/bin/npm /usr/local/bin/npm
  sudo ln -sfn /opt/kavach-node/bin/npx /usr/local/bin/npx
  sudo ln -sfn /opt/kavach-node/bin/corepack /usr/local/bin/corepack
  export PATH="/opt/kavach-node/bin:$PATH"
  node --version
  npm --version
  node -p process.arch
  sudo systemctl enable --now docker
  sudo usermod -aG docker ubuntu
  sudo docker load --input /home/ubuntu/kavach-node-image.tar >/tmp/kavach-docker-load.log
  LOADED_IMAGE_ID="$(sudo docker image inspect --format "{{.Id}}" "${DOCKER_IMAGE:-node:22-alpine}")"
  test "$LOADED_IMAGE_ID" = "${PINNED_DOCKER_IMAGE_ID}"
  rm -rf /home/ubuntu/kavach-project
  mkdir -p /home/ubuntu/kavach-project
  tar -xzf /home/ubuntu/kavach-self-healing.tar.gz -C /home/ubuntu/kavach-project
  cd /home/ubuntu/kavach-project
  npm ci --ignore-scripts
  mkdir -p testing/results/multipass
  {
    echo "node=$(node --version)"
    echo "npm=$(npm --version)"
    echo "arch=$(node -p process.arch)"
    echo "node_requirement=>=22"
  } > testing/results/multipass/runtime.txt
  set +e
  python3 -m unittest discover -s self_healing -p "test_*.py" 2>&1 | tee testing/results/multipass/python.log
  PYTHON_RC=${PIPESTATUS[0]}
  sg docker -c "npm test" 2>&1 | tee testing/results/multipass/node.log
  NODE_RC=${PIPESTATUS[0]}
  sg docker -c "npm run benchmark:deterministic" 2>&1 | tee testing/results/multipass/benchmark.log
  BENCHMARK_RC=${PIPESTATUS[0]}
  sg docker -c "node testing/run-self-healing-passes.mjs --passes 3 --max-retries 2 --output testing/results/multipass" 2>&1 | tee testing/results/multipass/passes.log
  PASSES_RC=${PIPESTATUS[0]}
  set -e
  printf "python=%s\\nnode=%s\\nbenchmark=%s\\npasses=%s\\n" "$PYTHON_RC" "$NODE_RC" "$BENCHMARK_RC" "$PASSES_RC" > testing/results/multipass/exit-codes.txt
  if [[ "$PYTHON_RC" -ne 0 || "$NODE_RC" -ne 0 || "$BENCHMARK_RC" -ne 0 || "$PASSES_RC" -ne 0 ]]; then
    exit 1
  fi
'

echo "Multipass tests completed in $VM_NAME. Evidence copied to $RESULT_DIR."
