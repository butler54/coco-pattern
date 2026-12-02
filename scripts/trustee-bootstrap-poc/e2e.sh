#!/usr/bin/env bash
# e2e.sh — the POC's operator path.
#
#   ./e2e.sh          materialise, install the pattern (in the background:
#                     it cannot finish before the unlock), unlock, and prove
#                     the workload receives the canary
#   ./e2e.sh unlock   just the Unlock Ceremony, against a deployed pattern
#
# The Security Operators' half (unlock): each operator builds their own
# Operator Policy from the CVM's Init-Data and releases their Share. The
# Operator Verifier runs on 127.0.0.1 in podman and reaches the CVM only
# through the relay the CLI opens outbound, so no inbound connection
# terminates on this machine.
#
# Fixed contract — shared with materialise.sh, both Init-Data files and the
# two charts, so none of it is an option here: the namespaces
# trustee-bootstrap and hello-bootstrap, the roster alice and bob (2-of-2),
# the helper's NodePort 30890 and its 8081 guest-loopback proxy, the CVM's
# KBS on 8080, and Intel TDX.
#
# Requires: oc (logged in), podman, openssl, trustee-bootstrap (see
# README.md), and $XDG_RUNTIME_DIR on tmpfs (the Operator Verifier keeps the
# Share payload there and refuses a disk).
set -euo pipefail
umask 077 # the Share payload and the operators' material stay owner-only

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
STATE=${STATE:-$HOME/trustee-bootstrap-poc}
TB=${TB:-$STATE/bin/trustee-bootstrap}
NS_TRUSTEE=trustee-bootstrap NS_WORK=hello-bootstrap
ROSTER=(alice bob) # fixed 2-of-2: materialise.sh splits the ceremony for these two
TARGET_ORIGIN=${TARGET_ORIGIN:-origin}
TARGET_BRANCH=${TARGET_BRANCH:-feat/trustee-bootstrap-poc}
INSTALL_TIMEOUT=${INSTALL_TIMEOUT:-5400}
# Every network call is bounded: an endpoint that accepts TCP and never
# answers must not outlive the overall deadline around it.
STATUS_TIMEOUT=30 APPROVE_TIMEOUT=180 CVM_WAIT=300 SERVE_WAIT=900
LOG=${LOG:-$STATE/e2e-$(date -u +%Y%m%dT%H%M%SZ).log}

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "missing $1"; }

# The POC's four images are pulled inside the guest, from registries that
# allow anonymous pulls; nothing mirrors them, and the CVM's own pull cannot
# get credentials because the KBS that hands them out is exactly what is
# locked. A mirrored cluster ends in ImagePullBackOff minutes into the
# install, so refuse it before anything starts.
assert_connected() {
    local sets
    sets=$(oc get imagedigestmirrorset,imagetagmirrorset -o name 2>/dev/null || true)
    [ -z "$sets" ] ||
        die "this cluster mirrors images ($(printf '%s' "$sets" | tr '\n' ' ')): the POC's images are not in the mirror and a confined guest cannot pull them — the seeding problem in .planning/phases/30-trustee-bootstrap-poc/08-GUEST-IMAGE-SEEDING.md (coco-gsd). Run the POC on a connected cluster."
}

preflight() {
    need oc; need podman; need openssl; need git
    oc whoami >/dev/null || die "oc is not logged in"
    [ -x "$TB" ] || die "no trustee-bootstrap at $TB (see scripts/trustee-bootstrap-poc/README.md)"
    grep -qx '  clusterGroupName: baremetal' "$REPO_ROOT/values-global.yaml" ||
        die "values-global.yaml is not the baremetal topology: this POC is bare metal with Intel TDX only"
    assert_connected
    mkdir -p "$STATE"
}

# --- is this generation already unlocked and serving? --------------------
# The workload namespace's trustee-bootstrap-kbs-cert ConfigMap holds the
# public half of the certificate inside the sealed bundle, so a KBS that
# answers /healthz with it is serving *this* materialisation's tree and has
# therefore been unlocked.

cvm_available() {
    [ "$(oc get deployment trustee-bootstrap-cvm -n "$NS_TRUSTEE" \
        -o jsonpath='{.status.conditions[?(@.type=="Available")].status}' 2>/dev/null)" = True ]
}

kbs_serving() {
    local cert=$STATE/.kbs-cert.pem host served
    cvm_available || return 1
    oc -n "$NS_WORK" get configmap trustee-bootstrap-kbs-cert \
        -o jsonpath='{.data.tls\.crt}' >"$cert" 2>/dev/null && [ -s "$cert" ] || return 1
    host=$(oc get route trustee-bootstrap-kbs -n "$NS_TRUSTEE" -o jsonpath='{.spec.host}' 2>/dev/null || true)
    if [ -n "$host" ]; then
        # The Route is passthrough and its host is not in the certificate
        # (`seal` refuses a name a public CA could certify), so curl cannot
        # check the hostname: compare the served leaf with the published
        # certificate first, then ask /healthz with that identity established.
        served=$(openssl s_client -connect "$host:443" -servername "$host" </dev/null 2>/dev/null |
            openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)
        [ "$served" = "$(openssl x509 -in "$cert" -noout -fingerprint -sha256 2>/dev/null)" ] || return 1
        curl -fsS -k -m "$STATUS_TIMEOUT" "https://$host/healthz" >/dev/null 2>&1
        return
    fi
    # Without the Route nothing on this machine reaches the KBS. The
    # workload's own sync gate curls this same certificate against the
    # in-cluster hostname before the workload may deploy, so an Available
    # workload is the remaining proof — weaker: no certificate is compared.
    log "no Route for the KBS: relying on the workload's unlock gate (certificate not compared)"
    oc get deployment hello-bootstrap -n "$NS_WORK" \
        -o jsonpath='{.status.availableReplicas}' 2>/dev/null | grep -qx '[1-9]'
}

wait_serving() {
    local deadline=$((SECONDS + SERVE_WAIT))
    log "waiting up to $((SERVE_WAIT / 60)) min for Trustee to serve (the guest unpacks the KBS image, ~10 min on this platform)"
    while [ $SECONDS -lt "$deadline" ]; do
        if kbs_serving; then
            log "Trustee is serving the published certificate"
            return 0
        fi
        sleep 15
    done
    return 1
}

# Has this boot accepted my Share? The relay's normal closure says so, but
# that response can be lost while the helper keeps the Share, and a retry is
# then refused: "my index is in accepted for the same boot" is the answer.
helper_accepted() {
    local endpoint=$1 boot=$2 index=$3 st=$STATE/.helper-status.json
    timeout "$STATUS_TIMEOUT" "$TB" status --endpoint "$endpoint" >"$st" 2>/dev/null || return 1
    python3 - "$st" "$boot" "$index" <<'PY'
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(1)  # unreadable or already gone: nothing proves acceptance
# A different boot is a different helper: its accepted set is not this run's.
if doc.get("boot_id") != sys.argv[2]:
    sys.exit(1)
accepted = [int(a["index"] if isinstance(a, dict) else a) for a in doc.get("accepted") or []]
sys.exit(0 if int(sys.argv[3]) in accepted else 1)
PY
}

# The Unlock Ceremony. The helper Service exists from the moment the
# trustee-bootstrap Application syncs; the guest then takes a minute to boot
# the helper and OVN-Kubernetes a moment to program the NodePort, so poll.
unlock() {
    local bundle_sha node_ip port endpoint status_json already boot operator index attempt
    # An already unlocked, still serving generation is success, not failure:
    # the ceremony cannot be repeated (that helper exited, its Shares are
    # spent for this boot), so a rerun after a failed workload assertion must
    # not report the unlock as the problem.
    if kbs_serving; then
        log "the CVM is already unlocked and serving this generation's certificate: skipping the ceremony"
        return 0
    fi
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
    port="" deadline=$((SECONDS + CVM_WAIT))
    while [ -z "$port" ]; do
        [ $SECONDS -ge "$deadline" ] && die "the trustee-bootstrap-helper Service did not appear: is the trustee-bootstrap Application synced?"
        port=$(oc get service trustee-bootstrap-helper -n "$NS_TRUSTEE" \
            -o jsonpath='{.spec.ports[0].nodePort}' 2>/dev/null || true)
        [ -n "$port" ] || { sleep 10; log "waiting for the trustee-bootstrap-helper Service"; }
    done
    endpoint=${ENDPOINT:-http://$node_ip:$port}
    log "endpoint: $endpoint (relay), bundle $bundle_sha"
    deadline=$((SECONDS + CVM_WAIT))
    until timeout "$STATUS_TIMEOUT" "$TB" status --endpoint "$endpoint" >/dev/null 2>&1; do
        [ $SECONDS -ge "$deadline" ] &&
            die "the helper did not answer within ${CVM_WAIT}s (after a re-seal the CVM must be recreated: see README, Lifecycle): oc logs -n $NS_TRUSTEE -l app=trustee-bootstrap-cvm -c bootstrap-helper"
        sleep 10
    done
    status_json=$STATE/helper-status.json
    timeout "$STATUS_TIMEOUT" "$TB" status --endpoint "$endpoint" >"$status_json" 2>/dev/null ||
        die "could not read the helper's status"
    boot=$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("boot_id", ""))
except Exception: pass' "$status_json")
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
    for operator in "${ROSTER[@]}"; do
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
            --accept-tee tdx --allow-untested-profiles \
            --bundle-sha256 "$bundle_sha" \
            --manifest "$STATE/ceremony/ceremony.json" \
            --share-file "$STATE/ceremony/$operator.share" \
            --out-dir "$STATE/policy/$operator"
        # One retry: the guest's CDH makes a first attempt with a stale token
        # (401) which can exhaust the relay's single-inner-connection budget.
        # A refusal that is not in the status is not necessarily a refusal:
        # the acceptance can land while the response is lost, and the CLI can
        # fail on verifier cleanup after accepting.
        attempt=1
        while :; do
            if timeout "$APPROVE_TIMEOUT" "$TB" approve --endpoint "$endpoint" \
                --policy "$STATE/policy/$operator" \
                --share-file "$STATE/ceremony/$operator.share"; then
                break
            fi
            if helper_accepted "$endpoint" "$boot" "$index"; then
                log "operator $operator: the helper holds this Share for boot $boot; the release's response was lost"
                break
            fi
            if [ "$attempt" -ge 2 ]; then
                # Neither the release nor the status says what happened, and
                # the helper exits once the last Share is in: only the
                # serving state can decide before this is called a failure.
                log "operator $operator: the release reported an error twice; checking whether Trustee is serving"
                wait_serving ||
                    die "operator $operator: the helper refused the Share twice and Trustee is not serving: oc logs -n $NS_TRUSTEE -l app=trustee-bootstrap-cvm -c bootstrap-helper"
                log "Trustee is serving: the Share was accepted even though the release reported an error"
                return 0
            fi
            attempt=$((attempt + 1)); log "operator $operator: retrying the release"; sleep 5
        done
    done
    # All Shares accepted means the helper unseals, publishes and exits; its
    # endpoint disappearing is the success path.
    timeout "$STATUS_TIMEOUT" "$TB" status --endpoint "$endpoint" >/dev/null 2>&1 ||
        log "the helper published Trustee's tree and exited"
    wait_serving || die "the CVM is not serving after the unlock: oc logs -n $NS_TRUSTEE -l app=trustee-bootstrap-cvm"
}

# The workload's route: the body is the canary, so report only the status
# and the length.
workload_status() {
    local route result
    route=$(oc get route hello-bootstrap -n "$NS_WORK" -o jsonpath='{.spec.host}' 2>/dev/null || true)
    [ -n "$route" ] || { log "hello-bootstrap is not deployed yet"; return 0; }
    result=$(curl -s -o /dev/null -w '%{http_code} %{size_download}' -m "$STATUS_TIMEOUT" "http://$route/secret.txt" || true)
    printf 'workload route: HTTP %s, %s bytes (the body is the canary and is not printed)\n' \
        "${result% *}" "${result#* }"
}

# The CVM's Application is at wave 40, so the pod appears only after the
# earlier waves converged, and stays Pending (helper init container running)
# until the unlock.
wait_for_cvm() {
    local pid=$1 deadline=$((SECONDS + INSTALL_TIMEOUT)) phase install_rc=0
    log "waiting for the Trustee CVM to be scheduled and locked (up to $((INSTALL_TIMEOUT / 60)) min)"
    while [ $SECONDS -lt "$deadline" ]; do
        # An installer that has exited will never produce the CVM: report its
        # status now instead of polling for another hour and a half.
        if ! kill -0 "$pid" 2>/dev/null; then
            if wait "$pid"; then install_rc=0; else install_rc=$?; fi
            install_pid="" # reaped here: the later wait must not touch the pid
            [ "$install_rc" = 0 ] ||
                die "pattern.sh make install exited ($install_rc) before the CVM appeared; see $STATE/install.log"
            # A quick successful install is a rerun on an already unlocked
            # cluster (the unlock gate was not blocking this time).
            oc get deployment trustee-bootstrap-cvm -n "$NS_TRUSTEE" >/dev/null 2>&1 ||
                die "pattern.sh make install finished without deploying the Trustee CVM; see $STATE/install.log"
            log "pattern.sh make install finished and the Trustee CVM is deployed"
            return 0
        fi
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
    local pid=${1:-} deadline=$((SECONDS + INSTALL_TIMEOUT))
    [ -n "$pid" ] || return 0 # already finished and reaped by the CVM wait
    log "waiting for pattern.sh make install to finish (it cannot until the unlock lands)"
    while kill -0 "$pid" 2>/dev/null; do
        if [ $SECONDS -gt "$deadline" ]; then
            die "pattern.sh make install is still running after $((INSTALL_TIMEOUT / 60)) min; see $STATE/install.log"
        fi
        sleep 15
    done
    wait "$pid" || die "pattern.sh make install failed; see $STATE/install.log"
}

# The served value must be a disposable canary: the workload serves it
# unauthenticated over cleartext HTTP. materialise.sh writes SECRET_VALUE
# with no trailing newline, and this comparison is byte for byte, so the
# canary must be one line. Only the length is ever printed.
assert_workload_serves_secret() {
    local deadline=$((SECONDS + SERVE_WAIT)) host body=$STATE/.served.txt size noted=0
    : "${SECRET_VALUE:?set SECRET_VALUE to the disposable canary the workload serves}"
    case "$SECRET_VALUE" in
        *$'\n'*) die "SECRET_VALUE must be a single line: the served body is compared byte for byte" ;;
    esac
    log "waiting for hello-bootstrap to serve the canary"
    while [ $SECONDS -lt "$deadline" ]; do
        host=$(oc get route hello-bootstrap -n "$NS_WORK" -o jsonpath='{.spec.host}' 2>/dev/null || true)
        if [ -n "$host" ]; then
            # -f: the router's 503 page while the route warms up is not the
            # canary, so a failed request retries instead of comparing.
            if curl -fsS -m "$STATUS_TIMEOUT" -o "$body" "http://$host/secret.txt" 2>/dev/null &&
                printf '%s' "$SECRET_VALUE" | cmp -s - "$body"; then
                size=$(stat -c %s "$body"); rm -f "$body"
                log "hello-bootstrap served the sealed canary ($size bytes)"
                return 0
            fi
            if [ "$noted" = 0 ]; then
                noted=1
                log "the workload route answered, but not with the canary yet: retrying"
            fi
        fi
        sleep 15
    done
    rm -f "$body"
    die "hello-bootstrap never served the canary; see oc logs -n $NS_WORK deploy/hello-bootstrap"
}

# The install must not outlive this script: a failure that leaves an
# installer applying waves while the operator believes the command stopped is
# worse than the failure.
stop_installer() {
    local pid=${install_pid:-}
    [ -n "$pid" ] || return 0
    kill -0 "$pid" 2>/dev/null || return 0
    log "stopping pattern.sh make install (pid $pid): this run will not unlock the CVM"
    kill -TERM "$pid" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true # reap it: no orphan behind the tee
}

# EXIT handling for the install's owning subshell: keep the failure status,
# stop the installer, and leave exactly once.
on_exit() {
    local rc=$?
    stop_installer
    trap - EXIT
    exit "$rc"
}

main() {
    preflight
    log "log file: $LOG"
    {
        install_pid=""
        trap on_exit EXIT
        trap 'log "interrupted"; exit 130' INT TERM

        log "1/3 materialise the sealed bundle and the out-of-band ConfigMaps"
        "$REPO_ROOT/scripts/trustee-bootstrap-poc/materialise.sh"
        assert_pinned_digest_is_pushed

        log "2/3 deploy the pattern (in the background: it waits for the unlock)"
        # The install gets its own file: this script's own output is being
        # tee'd into $LOG, and two writers to one file interleave.
        "$REPO_ROOT/pattern.sh" make install >"$STATE/install.log" 2>&1 &
        install_pid=$!

        wait_for_cvm "$install_pid"

        log "3/3 unlock: alice and bob release their Shares"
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
