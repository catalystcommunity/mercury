#!/usr/bin/env bash
# Build and push the Mercury image, write the Kubernetes Secrets from the
# store, helm upgrade, then apply the bootstrap document. Secrets arrive in
# the environment; this script never prints them and never puts them in argv.
# See .reactorcide/jobs/deploy.yaml for the environment it reads.
set -euo pipefail
cd "${REACTORCIDE_REPOROOT:-${REACTORCIDE_CODE_DIR:-/job/src}}"

: "${K8S_NAMESPACE:?K8S_NAMESPACE is empty (store key catalystcommunity/mercury:namespace)}"
: "${REGISTRY:?REGISTRY is empty (store key catalystcommunity/mercury:registry)}"
: "${IMAGE_PATH:?IMAGE_PATH is empty (store key catalystcommunity/mercury:image-path)}"
: "${HELM_RELEASE:=mercury}"
DEPLOY_MODE="${DEPLOY_MODE:-release}"
git config --global --add safe.directory "$(pwd)" 2>/dev/null || true
SHA="${REACTORCIDE_SHA:-$(git rev-parse HEAD)}"
BASE_VERSION="$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)"/\1/')"
case "${DEPLOY_MODE}" in
    release) VERSION="${BASE_VERSION}-${SHA:0:12}"; PULL_POLICY="IfNotPresent" ;;
    dev)
        DIRTY=""
        git diff --quiet HEAD -- 2>/dev/null || DIRTY="-dirty"
        VERSION="dev-$(date -u +%Y%m%d-%H%M%S)-${SHA:0:7}${DIRTY}"
        PULL_POLICY="Always"
        ;;
    *) echo "DEPLOY_MODE must be release or dev" >&2; exit 1 ;;
esac
echo "mode ${DEPLOY_MODE}, version ${VERSION}"

export HOME="${HOME:-/home/runner}"
LOCAL_BIN="$HOME/.local/bin"
mkdir -p "$HOME/.docker" "$LOCAL_BIN"
export PATH="$LOCAL_BIN:$PATH" DOCKER_CONFIG="$HOME/.docker"

. "$(dirname "$0")/builder.sh"
ensure_builder "$LOCAL_BIN"
if ! command -v helm >/dev/null 2>&1; then
    curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | USE_SUDO=false HELM_INSTALL_DIR="$LOCAL_BIN" bash
fi
if ! command -v kubectl >/dev/null 2>&1; then
    KUBECTL_VERSION=$(curl -fsSL https://dl.k8s.io/release/stable.txt)
    curl -fsSL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" -o "$LOCAL_BIN/kubectl"
    chmod +x "$LOCAL_BIN/kubectl"
fi
registry_login

IMAGE="${REGISTRY}/${IMAGE_PATH}"
if [ "${DEPLOY_MODE}" = release ]; then NAMES="${IMAGE}:${VERSION},${IMAGE}:latest"; else NAMES="${IMAGE}:${VERSION}"; fi
echo "building ${IMAGE}:${VERSION}"
buildctl build \
    --frontend dockerfile.v0 \
    --opt filename=Containerfile \
    --opt target=runtime \
    --local context=. \
    --local dockerfile=. \
    --output "type=image,\"name=${NAMES}\",push=true"

mkdir -p ~/.kube
(umask 077; printf '%s' "${KUBECONFIG_CONTENT}" > ~/.kube/config)

kubectl create namespace "${K8S_NAMESPACE}" --dry-run=client -o yaml | kubectl apply -f -
kubectl create secret docker-registry regcred \
    --namespace "${K8S_NAMESPACE}" --save-config --dry-run=client \
    --docker-server="${REGISTRY}" --docker-username="${REGISTRY_USER}" --docker-password="${REGISTRY_PASSWORD}" \
    -o yaml | kubectl apply -f -

# The store is the truth: the Secret is written again at each deploy, so
# a rotation in the store reaches the pod at the next deploy. An empty
# value, or the value "unset", is left out (the feature stays off and the
# admin page says so). The store cannot hold an empty value, and a job
# fails on a missing key, so "unset" is the placeholder.
SECRET_DIR="$(mktemp -d)"
trap 'rm -rf "${SECRET_DIR}"' EXIT
ARGS=()
add_secret() {  # env name, store value
    if [ -n "$2" ] && [ "$2" != "unset" ]; then
        printf '%s' "$2" > "${SECRET_DIR}/$1"
        ARGS+=(--from-file="$1=${SECRET_DIR}/$1")
    else
        echo "note: $1 is empty; that feature stays off" >&2
    fi
}
add_secret SECRET_MERCURY__LINKKEYS_API_KEY "${LINKKEYS_API_KEY:-}"
add_secret SECRET_MERCURY__GITHUB_WEBHOOK_SECRET "${GITHUB_WEBHOOK_SECRET:-}"
add_secret SECRET_MERCURY__GITHUB_CLIENT_SECRET "${GITHUB_CLIENT_SECRET:-}"
add_secret SECRET_MERCURY__VCSSTAR_WEBHOOK_SECRET "${VCSSTAR_WEBHOOK_SECRET:-}"
add_secret SECRET_MERCURY__DISCORD_BOT_TOKEN "${DISCORD_BOT_TOKEN:-}"
add_secret SECRET_MERCURY__DISCORD_CLIENT_SECRET "${DISCORD_CLIENT_SECRET:-}"
kubectl create secret generic mercury-secrets \
    --namespace "${K8S_NAMESPACE}" --save-config --dry-run=client \
    "${ARGS[@]}" -o yaml | kubectl apply -f -

# The token sealing key is made one time per instance and never rotated by
# this job: a new key makes every stored provider token unreadable.
if ! kubectl -n "${K8S_NAMESPACE}" get secret mercury-token-key >/dev/null 2>&1; then
    head -c 32 /dev/urandom | base64 -w0 > "${SECRET_DIR}/token-key"
    kubectl -n "${K8S_NAMESPACE}" create secret generic mercury-token-key \
        --from-file=SECRET_MERCURY__TOKEN_KEY="${SECRET_DIR}/token-key"
fi

if [ -n "${DEPLOY_VALUES:-}" ]; then
    printf '%s\n' "${DEPLOY_VALUES}" > "${SECRET_DIR}/values.yaml"
elif [ -n "${VALUES_FILE:-}" ]; then
    cp "${VALUES_FILE}" "${SECRET_DIR}/values.yaml"
else
    echo "no instance values: set DEPLOY_VALUES (secret) or VALUES_FILE (path)" >&2
    exit 1
fi
cat > "${SECRET_DIR}/runtime.yaml" <<VALS
image:
  repository: ${IMAGE}
  tag: "${VERSION}"
  pullPolicy: ${PULL_POLICY}
VALS
helm upgrade --install --namespace "${K8S_NAMESPACE}" "${HELM_RELEASE}" ./helm/mercury \
    -f "${SECRET_DIR}/values.yaml" -f "${SECRET_DIR}/runtime.yaml" --wait --timeout 10m
kubectl -n "${K8S_NAMESPACE}" rollout status deploy/"${HELM_RELEASE}" --timeout=5m

# Settings, admin grants, and starter rules live in SQLite. The bootstrap
# document is safe to apply at each deploy: it sets settings, adds grants,
# and adds rules whose name is not in use.
if [ -n "${BOOTSTRAP_JSON:-}" ]; then
    printf '%s' "${BOOTSTRAP_JSON}" | kubectl -n "${K8S_NAMESPACE}" exec -i deploy/"${HELM_RELEASE}" -- mercuryd bootstrap
fi
echo "deployed ${HELM_RELEASE} ${VERSION}"
