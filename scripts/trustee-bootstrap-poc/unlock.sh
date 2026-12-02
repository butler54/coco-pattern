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
# The Share payload the Operator Verifier leaves behind — when XDG_RUNTIME_DIR
# has to fall back to /dev/shm — and anything else written here is the
# operators' material: owner-only from creation.
umask 077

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
STATUS_JSON=$STATE/helper-status.json
"$TB" status --endpoint "$ENDPOINT" >"$STATUS_JSON" 2>/dev/null ||
    die "could not read the helper's status from $ENDPOINT"
cat "$STATUS_JSON"

# A partial unlock is normal (one operator approves, the next run is a minute
# later) and the CLI refuses an index it has already accepted in this boot, so
# read the accepted indices once and skip those operators instead of failing on
# them. Any operator not listed still builds a policy and approves.
ALREADY_ACCEPTED=$(python3 - "$STATUS_JSON" <<'PY'
import json, sys
try:
    status = json.load(open(sys.argv[1]))
except Exception:
    # A status we cannot parse means nothing to resume from: approve every
    # operator, which is what this script did before it could resume at all.
    sys.exit(0)
accepted = status.get("accepted") or []
print(" ".join(str(a["index"] if isinstance(a, dict) else a) for a in accepted))
PY
)
if [ -n "$ALREADY_ACCEPTED" ]; then
    log "indices already accepted this boot: $ALREADY_ACCEPTED"
fi

for operator in ${OPERATORS//,/ }; do
    # The index is what the helper counts, so it is what the skip list names.
    # A share whose index cannot be read is approved as before.
    index=$(python3 - "$STATE/ceremony/$operator.share" <<'PY'
import json, sys
try:
    print(json.load(open(sys.argv[1]))["index"])
except Exception:
    print("")
PY
)
    if [ -n "$index" ]; then
        case " $ALREADY_ACCEPTED " in
            *" $index "*)
                log "operator $operator: index $index already accepted this boot, skipping"
                continue
                ;;
        esac
    fi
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
    # One retry, on purpose: the guest's CDH always makes a first attempt with a
    # stale token (401) and then re-authenticates, which can exhaust the relay's
    # single-inner-connection budget on the second operator of a boot. The same
    # share is accepted on the next relay; observed on every run.
    attempt=1
    until "$TB" approve \
        --endpoint "$ENDPOINT" \
        --policy "$STATE/policy/$operator" \
        --share-file "$STATE/ceremony/$operator.share"; do
        [ "$attempt" -ge "${APPROVE_ATTEMPTS:-2}" ] && die "operator $operator: the helper refused the share $attempt times"
        attempt=$((attempt + 1))
        log "operator $operator: retrying the release (attempt $attempt)"
        sleep 5
    done
done

# All Shares accepted means the helper unseals, publishes and exits; its
# endpoint disappears with it. A refusal here is the success path, so only
# report what happened.
if ! "$TB" status --endpoint "$ENDPOINT"; then
    log "the helper is no longer answering: it published Trustee's tree and exited"
fi

log "waiting for Trustee to serve"
# Not 180 s: after the helper publishes, the guest still has to unpack the KBS
# image, which takes ~10-12 minutes on this platform. Anything shorter reports a
# healthy unlock as a failure.
oc wait --for=condition=Available deployment/trustee-bootstrap-cvm -n "$NS_TRUSTEE" --timeout=900s

log "hello-bootstrap"
ROUTE=$(oc get route hello-bootstrap -n "$NS_WORK" -o jsonpath='{.spec.host}' 2>/dev/null || true)
if [ -n "$ROUTE" ]; then
    # The body is the secret: report only that it was served, and let the
    # operator fetch the value into their own hands if they need it.
    body=$(mktemp)
    result=$(curl -s -o "$body" -w '%{http_code} %{size_download}' "http://$ROUTE/secret.txt" || true)
    rm -f "$body"
    # curl prints nothing at all when it cannot connect.
    result=${result:-000 0}
    printf 'workload route: HTTP %s, %s bytes; the body is the secret and is not printed here (fetch it yourself if you need it: curl -s http://%s/secret.txt)\n' \
        "${result% *}" "${result#* }" "$ROUTE"
else
    printf 'workload not deployed yet: '
    oc get deployment hello-bootstrap -n "$NS_WORK" >/dev/null 2>&1 && echo "deployment exists, route missing" || echo "waiting for the hello-bootstrap Application"
fi

printf '\nKBS endpoint (in cluster): https://%s:8080\n' "$KBS_HOST"
