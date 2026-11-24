#!/usr/bin/env bash
set -euo pipefail

VM_NAME="${KAVACH_MULTIPASS_VM:-kavach-security-test}"
PROJECT_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ARCHIVE="$(mktemp -t kavach-self-healing.XXXXXX.tar.gz)"
CREATED_VM=0
RESULT_DIR="${KAVACH_MULTIPASS_RESULT_DIR:-$PROJECT_ROOT/testing/results/multipass-$(date -u +%Y%m%dT%H%M%SZ)}"
cleanup() {
  local code=$?
  mkdir -p "$RESULT_DIR"
  if multipass info "$VM_NAME" >/dev/null 2>&1; then
    multipass transfer "$VM_NAME:/home/ubuntu/kavach-project/testing/results/multipass" "$RESULT_DIR/" >/dev/null 2>&1 || true
  fi
  if [[ "$CREATED_VM" == "1" && "${KAVACH_MULTIPASS_RETAIN:-false}" != "true" ]]; then
    multipass stop "$VM_NAME" >/dev/null 2>&1 || true
    multipass delete --purge "$VM_NAME" >/dev/null 2>&1 || true
  fi
  rm -f "$ARCHIVE"
  exit "$code"
}
trap cleanup EXIT

if ! command -v multipass >/dev/null 2>&1; then
  echo "Multipass is not installed. Install it on the host, then rerun this script." >&2
  exit 2
fi

if ! multipass info "$VM_NAME" >/dev/null 2>&1; then
  multipass launch 24.04 --name "$VM_NAME" --cpus 2 --memory 4G --disk 20G
  CREATED_VM=1
fi

tar -czf "$ARCHIVE" \
  --exclude='./node_modules' \
  --exclude='./.git' \
  --exclude='./docx_render*' \
  --exclude='./kavach_doc_assets' \
  --exclude='./testing/results' \
  -C "$PROJECT_ROOT" \
  package.json package-lock.json server.mjs database.mjs self-healing.mjs repair-sandbox.mjs docker-sandbox.mjs audit-workflow.mjs kavach-cli.mjs public self_healing migrations tests testing

multipass transfer "$ARCHIVE" "$VM_NAME:/home/ubuntu/kavach-self-healing.tar.gz"
multipass exec "$VM_NAME" -- bash -lc '
  set -euo pipefail
  sudo apt-get update
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl git jq nodejs npm python3 python3-venv docker.io
  sudo systemctl enable --now docker
  sudo usermod -aG docker ubuntu
  rm -rf /home/ubuntu/kavach-project
  mkdir -p /home/ubuntu/kavach-project
  tar -xzf /home/ubuntu/kavach-self-healing.tar.gz -C /home/ubuntu/kavach-project
  cd /home/ubuntu/kavach-project
  npm ci --ignore-scripts
  python3 -m unittest discover -s self_healing -p "test_*.py"
  npm test
  sg docker -c "node testing/run-self-healing-passes.mjs --passes 3 --max-retries 2 --output testing/results/multipass"
'

echo "Multipass tests completed in $VM_NAME. Evidence copied to $RESULT_DIR."
