#!/usr/bin/env bash
# unlock.sh — the Security Operators' side of the Unlock Ceremony, run from
# the operator workstation (the jump host in this POC).
#
# Each operator builds their own Operator Policy from the CVM's Init-Data and
# then releases their Share. The Operator Verifier runs on 127.0.0.1 in podman
# and reaches the CVM only through the relay the CLI opens outbound, so no
# inbound connection terminates on this machine.
#
# Requires: trustee-bootstrap (see scripts/trustee-bootstrap-poc/README.md), podman, oc (logged in, for
# the endpoint and the readiness check), and $XDG_RUNTIME_DIR on tmpfs — the
# Operator Verifier keeps the Share payload there and refuses a disk.
set -euo pipefail

STATE=${STATE:-$HOME/trustee-bootstrap-poc}
TB=${TB:-$STATE/bin/trustee-bootstrap}
OPERATORS=${OPERATORS:-alice,bob}
NS_TRUSTEE=${NS_TRUSTEE:-trustee-bootstrap}
NS_WORK=${NS_WORK:-hello-bootstrap}
KBS_HOST=${KBS_HOST:-trustee-bootstrap-kbs.trustee-bootstrap.svc.cluster.local}
TEE=${TEE:-tdx}

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ -x "$TB" ] || die "no trustee-bootstrap at $TB (see scripts/trustee-bootstrap-poc/README.md)"
[ -f "$STATE/cvm-init.toml" ] || die "no $STATE/cvm-init.toml — run materialise.sh first"
[ -f "$STATE/reference-values.json" ] || die "no $STATE/reference-values.json — run materialise.sh first"
[ -f "$STATE/cargo/bundle.age" ] || die "no $STATE/cargo/bundle.age — run materialise.sh first"
command -v podman >/dev/null || die "podman is required: the Operator Verifier runs the pinned KBS image"

# The run directory holds the Share payload while a verifier is up: tmpfs or
# nothing. /run/user/<uid> is tmpfs on systemd hosts; /dev/shm otherwise.
if [ -z "${XDG_RUNTIME_DIR:-}" ] || [ "$(df --output=fstype "$XDG_RUNTIME_DIR" 2>/dev/null | tail -1 | tr -d ' ')" != tmpfs ]; then
    XDG_RUNTIME_DIR=/dev/shm/trustee-bootstrap-xdg
    mkdir -p "$XDG_RUNTIME_DIR"
    chmod 700 "$XDG_RUNTIME_DIR"
    export XDG_RUNTIME_DIR
fi
log "run directory: $XDG_RUNTIME_DIR (tmpfs)"

BUNDLE_SHA=$(sha256sum "$STATE/cargo/bundle.age" | cut -d' ' -f1)
NODE_IP=$(oc get node -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' |
    tr ' ' '\n' | grep -E '^[0-9.]+$' | head -1)

# The helper Service exists from the moment the CVM's Application syncs. When
# this runs from e2e.sh the CVM may still be a wave away, so wait for it.
deadline=$((SECONDS + ${ENDPOINT_TIMEOUT:-60}))
NODE_PORT=""
while [ $SECONDS -lt "$deadline" ]; do
    NODE_PORT=$(oc get service trustee-bootstrap-helper -n "$NS_TRUSTEE" -o jsonpath='{.spec.ports[0].nodePort}' 2>/dev/null || true)
    [ -n "$NODE_PORT" ] && break
    sleep 10
done
[ -n "$NODE_PORT" ] || die "the trustee-bootstrap-helper Service did not appear: is the trustee-bootstrap Application synced?"
ENDPOINT=${ENDPOINT:-http://$NODE_IP:$NODE_PORT}
log "endpoint: $ENDPOINT (relay), bundle $BUNDLE_SHA"

# The guest takes a minute to boot the helper and OVN-Kubernetes a moment to
# program the NodePort: poll instead of failing on the first ECONNREFUSED.
log "waiting for the helper to answer at $ENDPOINT"
status_deadline=$((SECONDS + ${STATUS_TIMEOUT:-300}))
until "$TB" status --endpoint "$ENDPOINT" >/dev/null 2>&1; do
    [ $SECONDS -ge "$status_deadline" ] && die "the helper did not answer within ${STATUS_TIMEOUT:-300}s: check oc logs -n $NS_TRUSTEE trustee-bootstrap-cvm -c bootstrap-helper"
    sleep 10
done

log "helper status before"
"$TB" status --endpoint "$ENDPOINT"

for operator in ${OPERATORS//,/ }; do
    log "operator $operator: build policy"
    "$TB" policy build \
        --init-data "$STATE/cvm-init.toml" \
        --reference-values "$STATE/reference-values.json" \
        --accept-tee "$TEE" \
        --allow-untested-profiles \
        --bundle-sha256 "$BUNDLE_SHA" \
        --manifest "$STATE/ceremony/ceremony.json" \
        --share-file "$STATE/ceremony/$operator.share" \
        --out-dir "$STATE/policy/$operator"
    log "operator $operator: release share"
    "$TB" approve \
        --endpoint "$ENDPOINT" \
        --policy "$STATE/policy/$operator" \
        --share-file "$STATE/ceremony/$operator.share"
done

# All Shares accepted means the helper unseals, publishes and exits; its
# endpoint disappears with it. A refusal here is the success path, so only
# report what happened.
if ! "$TB" status --endpoint "$ENDPOINT"; then
    log "the helper is no longer answering: it published Trustee's tree and exited"
fi

log "waiting for Trustee to serve"
oc wait --for=condition=Available deployment/trustee-bootstrap-cvm -n "$NS_TRUSTEE" --timeout=180s

log "hello-bootstrap"
ROUTE=$(oc get route hello-bootstrap -n "$NS_WORK" -o jsonpath='{.spec.host}' 2>/dev/null || true)
if [ -n "$ROUTE" ]; then
    printf 'secret served by the workload: '
    curl -s "http://$ROUTE/secret.txt"
    echo
else
    printf 'workload not deployed yet: '
    oc get deployment hello-bootstrap -n "$NS_WORK" >/dev/null 2>&1 && echo "deployment exists, route missing" || echo "waiting for the hello-bootstrap Application"
fi

printf '\nKBS endpoint (in cluster): https://%s:8080\n' "$KBS_HOST"
