#!/usr/bin/env bash
# e2e.sh — one command from a bare OpenShift cluster to a workload that has
# proved its Init-Data to a Trustee inside a CoCo pod.
#
# It orchestrates the three pieces in the only order that works:
#
#   1. materialise  — the Infrastructure Operator seals the bundle and creates
#                     the ConfigMaps (needs the cluster, not the pattern)
#   2. install      — the pattern deploys; the Trustee CVM comes up locked
#   3. unlock       — the Security Operators release their Shares, and only
#                     then can hello-bootstrap's Application sync
#
# `pattern.sh make install` is expected to finish only after step 3: the
# parent Application cannot be Healthy while the CVM is locked. That is why
# the install runs in the background here.
#
# Out of scope, on purpose: installing OpenShift itself (labctl/openshift-
# install on the lab) and the Security Operators' own machines (this POC runs
# both of them from the jump host).
#
# Requires: oc (logged in to the target cluster), podman, trustee-bootstrap
# (see scripts/trustee-bootstrap-poc/README.md), and the reference values either collected
# (make collect-firmware-refvals) or present in the cluster's RVPS.
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
STATE=${STATE:-$HOME/trustee-bootstrap-poc}
NS_TRUSTEE=${NS_TRUSTEE:-trustee-bootstrap}
NS_WORK=${NS_WORK:-hello-bootstrap}
TARGET_ORIGIN=${TARGET_ORIGIN:-origin}
TARGET_BRANCH=${TARGET_BRANCH:-feat/trustee-bootstrap-poc}
INSTALL_TIMEOUT=${INSTALL_TIMEOUT:-5400}
UNLOCK_TIMEOUT=${UNLOCK_TIMEOUT:-900}
LOG=${LOG:-$STATE/e2e-$(date -u +%Y%m%dT%H%M%SZ).log}

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "missing $1"; }

preflight() {
    need oc; need podman; need git
    oc whoami >/dev/null || die "oc is not logged in"
    [ -x "${TB:-$STATE/bin/trustee-bootstrap}" ] || die "no trustee-bootstrap (see scripts/trustee-bootstrap-poc/README.md)"
    [ -f "$REPO_ROOT/values-global.yaml" ] || die "run from a pattern checkout"
    grep -q 'clusterGroupName: baremetal' "$REPO_ROOT/values-global.yaml" ||
        die "values-global.yaml is not on the baremetal cluster group"
    mkdir -p "$STATE"
}

# The CVM's Application is at wave 40, so the pod appears only after the
# earlier waves have converged; and it stays Pending (helper init container
# running) until the unlock.
wait_for_cvm() {
    local deadline=$((SECONDS + INSTALL_TIMEOUT))
    log "waiting for the Trustee CVM to be scheduled and locked (up to $((INSTALL_TIMEOUT / 60)) min)"
    while [ $SECONDS -lt $deadline ]; do
        # The CVM is a Deployment (a bare Pod is re-applied by every sync and
        # Pods are immutable, so a sync used to replace it): look for the
        # Deployment, then at the pod it owns.
        if oc get deployment trustee-bootstrap-cvm -n "$NS_TRUSTEE" >/dev/null 2>&1; then
            local phase
            # The API can drop out mid-run (MCO reboots the node when kata is
            # installed): never let that kill the orchestrator.
            phase=$(oc get pod -l app=trustee-bootstrap-cvm -n "$NS_TRUSTEE" \
                -o jsonpath='{.items[0].status.phase}' 2>/dev/null || true)
            if [ "$phase" = Pending ] || [ "$phase" = Running ]; then
                if oc get service trustee-bootstrap-helper -n "$NS_TRUSTEE" >/dev/null 2>&1; then
                    log "CVM is up and locked (phase $phase); helper endpoint exists"
                    return 0
                fi
            fi
            [ "$phase" = Failed ] && die "the Trustee CVM pod failed; see oc describe pods -l app=trustee-bootstrap-cvm -n $NS_TRUSTEE"
        fi
        sleep 15
    done
    die "timed out waiting for the Trustee CVM"
}

assert_install_finished() {
    local pid=$1 deadline=$((SECONDS + INSTALL_TIMEOUT))
    log "waiting for pattern.sh make install to finish (it cannot until the unlock lands)"
    while kill -0 "$pid" 2>/dev/null; do
        if [ $SECONDS -gt "$deadline" ]; then
            die "pattern.sh make install is still running after $((INSTALL_TIMEOUT / 60)) min; see $INSTALL_LOG"
        fi
        sleep 15
    done
    wait "$pid" || die "pattern.sh make install failed; see $INSTALL_LOG"
    log "pattern.sh make install finished"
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

# ArgoCD deploys from Git, not from this working tree: an unpushed manifest
# digest means the helper refuses a manifest the cluster serves it. A local
# commit is not enough — the digest in the remote branch and the one in this
# working tree must agree. Fail here instead of three waves later.
assert_pinned_digest_is_pushed() {
    local values=charts/coco-supported/trustee-bootstrap/values.yaml local_digest remote_digest
    local extract='s/^ceremonyManifestSha256: *"\([0-9a-f]*\)".*/\1/p'
    if ! git -C "$REPO_ROOT" diff --quiet -- "$values"; then
        die "materialise.sh changed the pinned manifest digest: commit and push it, then re-run"
    fi
    git -C "$REPO_ROOT" fetch --quiet "$TARGET_ORIGIN" "$TARGET_BRANCH" ||
        die "could not fetch $TARGET_ORIGIN $TARGET_BRANCH: the digest the cluster will deploy cannot be checked"
    local_digest=$(sed -n "$extract" "$REPO_ROOT/$values")
    remote_digest=$(git -C "$REPO_ROOT" show "$TARGET_ORIGIN/$TARGET_BRANCH:$values" 2>/dev/null |
        sed -n "$extract")
    [ -n "$remote_digest" ] ||
        die "no ceremonyManifestSha256 in $TARGET_ORIGIN/$TARGET_BRANCH:$values"
    [ "$local_digest" = "$remote_digest" ] ||
        die "the pinned manifest digest is $local_digest here but $remote_digest on $TARGET_ORIGIN/$TARGET_BRANCH: commit and push it, then re-run"
    log "pinned manifest digest on $TARGET_ORIGIN/$TARGET_BRANCH matches this checkout ($local_digest)"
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
        INSTALL_LOG=$STATE/install.log
        TARGET_ORIGIN=$TARGET_ORIGIN TARGET_BRANCH=$TARGET_BRANCH \
            "$REPO_ROOT/pattern.sh" make install >"$INSTALL_LOG" 2>&1 &
        local install_pid=$!

        wait_for_cvm

        log "3/3 unlock: two Security Operators release their Shares"
        ENDPOINT_TIMEOUT=$UNLOCK_TIMEOUT "$REPO_ROOT/scripts/trustee-bootstrap-poc/unlock.sh"

        assert_install_finished "$install_pid"
        assert_workload_serves_secret

        log "applications"
        oc get applications.argoproj.io -n vp-gitops
    } 2>&1 | tee -a "$LOG"
}

main "$@"
