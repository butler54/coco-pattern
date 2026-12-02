#!/usr/bin/env bash
# e2e.sh — the POC's operator path.
#
#   ./e2e.sh          materialise, install the pattern (in the background:
#                     it cannot finish before the unlock), unlock, and prove
#                     the workload receives the secret
#   ./e2e.sh unlock   just the Unlock Ceremony, against a deployed pattern
#
# The Security Operators' half (unlock): each operator builds their own
# Operator Policy from the CVM's Init-Data and releases their Share. The
# Operator Verifier runs on 127.0.0.1 in podman and reaches the CVM only
# through the relay the CLI opens outbound, so no inbound connection
# terminates on this machine.
#
# Requires: oc (logged in), podman, trustee-bootstrap (see README.md), and
# $XDG_RUNTIME_DIR on tmpfs (the Operator Verifier keeps the Share payload
# there and refuses a disk).
set -euo pipefail
umask 077 # the Share payload and the operators' material stay owner-only

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
STATE=${STATE:-$HOME/trustee-bootstrap-poc}
TB=${TB:-$STATE/bin/trustee-bootstrap}
OPERATORS=${OPERATORS:-alice,bob}
TEE=${TEE:-tdx}
NS_TRUSTEE=${NS_TRUSTEE:-trustee-bootstrap}
NS_WORK=${NS_WORK:-hello-bootstrap}
TARGET_ORIGIN=${TARGET_ORIGIN:-origin}
TARGET_BRANCH=${TARGET_BRANCH:-feat/trustee-bootstrap-poc}
INSTALL_TIMEOUT=${INSTALL_TIMEOUT:-5400}
LOG=${LOG:-$STATE/e2e-$(date -u +%Y%m%dT%H%M%SZ).log}

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "missing $1"; }

preflight() {
    need oc; need podman; need git
    oc whoami >/dev/null || die "oc is not logged in"
    [ -x "$TB" ] || die "no trustee-bootstrap at $TB (see scripts/trustee-bootstrap-poc/README.md)"
    mkdir -p "$STATE"
}

# The Unlock Ceremony. The helper Service exists from the moment the
# trustee-bootstrap Application syncs; the guest then takes a minute to boot
# the helper and OVN-Kubernetes a moment to program the NodePort, so poll.
unlock() {
    local bundle_sha node_ip port endpoint status_json already operator index attempt
    [ -f "$STATE/cvm-init.toml" ] || die "no $STATE/cvm-init.toml — run materialise.sh first"
    [ -f "$STATE/reference-values.json" ] || die "no $STATE/reference-values.json — run materialise.sh first"
    # The run directory holds the Share payload while a verifier is up:
    # tmpfs or nothing.
    if [ -z "${XDG_RUNTIME_DIR:-}" ] || [ "$(df --output=fstype "$XDG_RUNTIME_DIR" 2>/dev/null | tail -1 | tr -d ' ')" != tmpfs ]; then
        XDG_RUNTIME_DIR=/dev/shm/trustee-bootstrap-xdg
        mkdir -p "$XDG_RUNTIME_DIR"; chmod 700 "$XDG_RUNTIME_DIR"; export XDG_RUNTIME_DIR
    fi
    bundle_sha=$(sha256sum "$STATE/cargo/bundle.age" | cut -d' ' -f1)
    node_ip=$(oc get node -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' |
        tr ' ' '\n' | grep -E '^[0-9.]+$' | head -1)
    port="" deadline=$((SECONDS + 300))
    while [ -z "$port" ]; do
        [ $SECONDS -ge $deadline ] && die "the trustee-bootstrap-helper Service did not appear: is the trustee-bootstrap Application synced?"
        port=$(oc get service trustee-bootstrap-helper -n "$NS_TRUSTEE" \
            -o jsonpath='{.spec.ports[0].nodePort}' 2>/dev/null || true)
        [ -n "$port" ] || { sleep 10; log "waiting for the trustee-bootstrap-helper Service"; }
    done
    endpoint=${ENDPOINT:-http://$node_ip:$port}
    log "endpoint: $endpoint (relay), bundle $bundle_sha"
    local deadline=$((SECONDS + 300))
    until "$TB" status --endpoint "$endpoint" >/dev/null 2>&1; do
        [ $SECONDS -ge $deadline ] &&
            die "the helper did not answer within 300s: oc logs -n $NS_TRUSTEE -l app=trustee-bootstrap-cvm -c bootstrap-helper"
        sleep 10
    done
    status_json=$STATE/helper-status.json
    "$TB" status --endpoint "$endpoint" >"$status_json" 2>/dev/null || die "could not read the helper's status"
    # A partial unlock is normal (one operator approves, the next run is a
    # minute later) and the CLI refuses an index it has already accepted in
    # this boot, so skip those operators instead of failing on them.
    already=$(python3 - "$status_json" <<'PY'
import json, sys
try:
    accepted = json.load(open(sys.argv[1])).get("accepted") or []
except Exception:
    sys.exit(0) # nothing to resume from: approve every operator
print(" ".join(str(a["index"] if isinstance(a, dict) else a) for a in accepted))
PY
)
    for operator in ${OPERATORS//,/ }; do
        index=$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1]))["index"])
except Exception: pass' "$STATE/ceremony/$operator.share")
        case " $already " in
            *" $index "*) log "operator $operator: already accepted this boot, skipping"; continue;;
        esac
        log "operator $operator: build policy, release share"
        "$TB" policy build \
            --init-data "$STATE/cvm-init.toml" \
            --reference-values "$STATE/reference-values.json" \
            --accept-tee "$TEE" --allow-untested-profiles \
            --bundle-sha256 "$bundle_sha" \
            --manifest "$STATE/ceremony/ceremony.json" \
            --share-file "$STATE/ceremony/$operator.share" \
            --out-dir "$STATE/policy/$operator"
        # One retry: the guest's CDH makes a first attempt with a stale token
        # (401) which can exhaust the relay's single-inner-connection budget.
        attempt=1
        until "$TB" approve --endpoint "$endpoint" --policy "$STATE/policy/$operator" \
            --share-file "$STATE/ceremony/$operator.share"; do
            [ "$attempt" -ge 2 ] && die "operator $operator: the helper refused the share twice"
            attempt=$((attempt + 1)); log "operator $operator: retrying the release"; sleep 5
        done
    done
    # All Shares accepted means the helper unseals, publishes and exits; its
    # endpoint disappearing is the success path.
    "$TB" status --endpoint "$endpoint" >/dev/null 2>&1 ||
        log "the helper published Trustee's tree and exited"
    log "waiting for Trustee to serve (the guest unpacks the KBS image, ~10 min on this platform)"
    oc wait --for=condition=Available deployment/trustee-bootstrap-cvm -n "$NS_TRUSTEE" --timeout=900s
}

# The workload's route: the body is the secret, so report only the status
# and the length.
workload_status() {
    local route result
    route=$(oc get route hello-bootstrap -n "$NS_WORK" -o jsonpath='{.spec.host}' 2>/dev/null || true)
    [ -n "$route" ] || { log "hello-bootstrap is not deployed yet"; return 0; }
    result=$(curl -s -o /dev/null -w '%{http_code} %{size_download}' -m 30 "http://$route/secret.txt" || true)
    printf 'workload route: HTTP %s, %s bytes (the body is the secret and is not printed)\n' \
        "${result% *}" "${result#* }"
}

# The CVM's Application is at wave 40, so the pod appears only after the
# earlier waves converged, and stays Pending (helper init container running)
# until the unlock.
wait_for_cvm() {
    local deadline=$((SECONDS + INSTALL_TIMEOUT)) phase
    log "waiting for the Trustee CVM to be scheduled and locked (up to $((INSTALL_TIMEOUT / 60)) min)"
    while [ $SECONDS -lt $deadline ]; do
        if oc get deployment trustee-bootstrap-cvm -n "$NS_TRUSTEE" >/dev/null 2>&1; then
            # The API can drop out mid-run (MCO reboots the node when kata is
            # installed): never let that kill the orchestrator.
            phase=$(oc get pod -l app=trustee-bootstrap-cvm -n "$NS_TRUSTEE" \
                -o jsonpath='{.items[0].status.phase}' 2>/dev/null || true)
            if [ "$phase" = Pending ] || [ "$phase" = Running ]; then
                oc get service trustee-bootstrap-helper -n "$NS_TRUSTEE" >/dev/null 2>&1 &&
                    { log "CVM is up and locked (phase $phase)"; return 0; }
            fi
            [ "$phase" = Failed ] && die "the Trustee CVM pod failed; see oc describe pods -l app=trustee-bootstrap-cvm -n $NS_TRUSTEE"
        fi
        sleep 15
    done
    die "timed out waiting for the Trustee CVM"
}

# ArgoCD deploys from Git, not from this working tree: an unpushed manifest
# digest means the helper refuses a manifest the cluster serves it. Fail
# here instead of three waves later.
assert_pinned_digest_is_pushed() {
    local values=charts/coco-supported/trustee-bootstrap/values.yaml local_digest remote_digest
    local extract='s/^ceremonyManifestSha256: *"\([0-9a-f]*\)".*/\1/p'
    git -C "$REPO_ROOT" diff --quiet -- "$values" ||
        die "materialise.sh changed the pinned manifest digest: commit and push it, then re-run"
    git -C "$REPO_ROOT" fetch --quiet "$TARGET_ORIGIN" "$TARGET_BRANCH" ||
        die "could not fetch $TARGET_ORIGIN $TARGET_BRANCH: the digest the cluster will deploy cannot be checked"
    local_digest=$(sed -n "$extract" "$REPO_ROOT/$values")
    remote_digest=$(git -C "$REPO_ROOT" show "$TARGET_ORIGIN/$TARGET_BRANCH:$values" 2>/dev/null |
        sed -n "$extract")
    [ "$local_digest" = "$remote_digest" ] ||
        die "the pinned manifest digest is $local_digest here but $remote_digest on $TARGET_ORIGIN/$TARGET_BRANCH: commit and push it, then re-run"
    log "pinned manifest digest on $TARGET_ORIGIN/$TARGET_BRANCH matches this checkout ($local_digest)"
}

assert_install_finished() {
    local pid=$1 deadline=$((SECONDS + INSTALL_TIMEOUT))
    log "waiting for pattern.sh make install to finish (it cannot until the unlock lands)"
    while kill -0 "$pid" 2>/dev/null; do
        if [ $SECONDS -gt "$deadline" ]; then
            die "pattern.sh make install is still running after $((INSTALL_TIMEOUT / 60)) min; see $STATE/install.log"
        fi
        sleep 15
    done
    wait "$pid" || die "pattern.sh make install failed; see $STATE/install.log"
}

assert_workload_serves_secret() {
    local deadline=$((SECONDS + 900)) host out
    log "waiting for hello-bootstrap to serve the secret"
    while [ $SECONDS -lt $deadline ]; do
        host=$(oc get route hello-bootstrap -n "$NS_WORK" -o jsonpath='{.spec.host}' 2>/dev/null || true)
        if [ -n "$host" ]; then
            # Compared, never echoed: only the length is printed.
            out=$(curl -s -m 30 "http://$host/secret.txt" || true)
            if [ -n "$out" ]; then
                [ "$out" = "${SECRET_VALUE:-}" ] ||
                    die "the workload served something other than the sealed secret"
                log "hello-bootstrap served the sealed secret (${#out} bytes)"
                return 0
            fi
        fi
        sleep 15
    done
    die "hello-bootstrap never served the secret; see oc logs -n $NS_WORK deploy/hello-bootstrap"
}

main() {
    preflight
    log "log file: $LOG"
    {
        log "1/3 materialise the sealed bundle and the out-of-band ConfigMaps"
        "$REPO_ROOT/scripts/trustee-bootstrap-poc/materialise.sh"
        assert_pinned_digest_is_pushed

        log "2/3 deploy the pattern (in the background: it waits for the unlock)"
        # The install gets its own file: this script's own output is being
        # tee'd into $LOG, and two writers to one file interleave.
        "$REPO_ROOT/pattern.sh" make install >"$STATE/install.log" 2>&1 &
        local install_pid=$!

        wait_for_cvm

        log "3/3 unlock: two Security Operators release their Shares"
        unlock

        assert_install_finished "$install_pid"
        assert_workload_serves_secret

        log "applications"
        oc get applications.argoproj.io -n vp-gitops
    } 2>&1 | tee -a "$LOG"
}

case "${1:-}" in
    unlock) preflight; unlock; workload_status;;
    "") main;;
    *) die "usage: $0 [unlock]";;
esac
