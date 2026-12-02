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
# Per-call caps inside the serving check. Each call actually gets the smaller
# of its own cap and what is left of the caller's deadline, so a handshake
# that accepts TCP and stalls ends in a retry, never in a hang (N01).
NET_API_TIMEOUT=30 NET_TLS_TIMEOUT=15 NET_HTTP_TIMEOUT=15
BUNDLE_CM=trustee-sealed-bundle # the published bundle: the generation's bytes
STOP_GRACE=${STOP_GRACE:-10}    # SIGTERM -> SIGKILL grace for the installer group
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
    need python3; need setsid; need timeout
    oc whoami >/dev/null || die "oc is not logged in"
    [ -x "$TB" ] || die "no trustee-bootstrap at $TB (see scripts/trustee-bootstrap-poc/README.md)"
    grep -qx '  clusterGroupName: baremetal' "$REPO_ROOT/values-global.yaml" ||
        die "values-global.yaml is not the baremetal topology: this POC is bare metal with Intel TDX only"
    assert_connected
    mkdir -p "$STATE"
}

# --- is *this generation* unlocked and serving? ---------------------------
# A published certificate is not evidence of a generation: an ordinary re-seal
# reuses the TLS key, so the old pod from before a `rollout restart` answers
# with exactly the same certificate. Identity is two independent facts, both
# checked before the already-serving shortcut is allowed:
#   1. the bytes the cluster stores in the trustee-sealed-bundle ConfigMap hash
#      to the `bundle` digest recorded in $STATE/cargo/generation; and
#   2. every trustee-bootstrap CVM pod was created no earlier than the last
#      write of that ConfigMap (`metadata.managedFields[].time`, which
#      server-side apply refreshes on every publish — `creationTimestamp` only
#      records the create, so it cannot show a re-seal).
# The CVM Deployment's rollout must also have settled, otherwise a restart that
# has not replaced its pod would be judged. The workload's availability is
# never evidence of a new generation: the no-Route fallback below runs only
# after these checks pass.

# Reports why the last check answered no, so a repeated 15s poll logs once.
SERVE_WHY=""

# The smaller of a per-call cap and the caller's remaining budget (N01).
cap() { local n=$1; [ "${2:-$1}" -lt "$n" ] && n=${2:-$1}; [ "$n" -ge 1 ] || n=1; printf '%s' "$n"; }
left_of() { local left=$(($1 - SECONDS)); [ "$left" -ge 1 ] && printf '%s' "$left" || printf 1; }
# A bounded `oc`: every call in this section is a network call.
oc_q() {
    local deadline=$1; shift
    timeout "$(cap "$NET_API_TIMEOUT" "$(left_of "$deadline")")" oc "$@"
}

gen_field() { awk -v k="$1" '$1 == k { print $2 }' "$STATE/cargo/generation" 2>/dev/null; }

# (1) the deployed bundle is this generation's, and (2) no CVM pod predates it.
cvm_generation_ready() {
    local deadline=$1 want bundle=$STATE/.serving-bundle.json pods=$STATE/.serving-pods.json
    want=$(gen_field bundle)
    if [ -z "$want" ]; then
        SERVE_WHY="no recorded generation in $STATE/cargo/generation: run materialise.sh here"
        return 1
    fi
    oc_q "$deadline" -n "$NS_TRUSTEE" get configmap "$BUNDLE_CM" -o json >"$bundle" 2>/dev/null || {
        SERVE_WHY="the deployed bundle could not be read"
        return 1
    }
    oc_q "$deadline" -n "$NS_TRUSTEE" get pods -l app=trustee-bootstrap-cvm -o json >"$pods" 2>/dev/null || {
        SERVE_WHY="the CVM pods could not be read"
        return 1
    }
    if SERVE_WHY=$(python3 - "$bundle" "$pods" "$want" <<'PY'
import base64, hashlib, json, sys
from datetime import datetime

def epoch(ts):
    return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp())

def stored_bundle(cm):
    blob = (cm.get("binaryData") or {}).get("bundle.age")
    raw = base64.b64decode(blob) if blob is not None else (cm.get("data") or {}).get("bundle.age", "").encode()
    return hashlib.sha256(raw).hexdigest()

def last_write(cm):
    meta = cm.get("metadata") or {}
    times = [f["time"] for f in meta.get("managedFields") or [] if f.get("time")]
    return max(epoch(t) for t in times) if times else epoch(meta["creationTimestamp"])

cm = json.load(open(sys.argv[1]))
if stored_bundle(cm) != sys.argv[3]:
    print("the deployed bundle is not this generation's")
    sys.exit(1)
stamp = last_write(cm)
items = (json.load(open(sys.argv[2]))).get("items") or []
if not items:
    print("no Trustee CVM pod exists")
    sys.exit(1)
if min(epoch(p["metadata"]["creationTimestamp"]) for p in items) < stamp:
    print("a Trustee CVM pod predates the deployed bundle: it cannot be unlocked for this generation")
    sys.exit(1)
PY
    ); then
        SERVE_WHY=""
        return 0
    fi
    return 1
}

cvm_settled() {
    local deadline=$1 out gen="" obs="" replicas="" updated=""
    # `oc jsonpath` writes no trailing newline, so `read` reports EOF even when
    # it filled every field: capture first, then split.
    out=$(oc_q "$deadline" -n "$NS_TRUSTEE" get deployment trustee-bootstrap-cvm \
        -o jsonpath='{.metadata.generation} {.status.observedGeneration} {.spec.replicas} {.status.updatedReplicas}' 2>/dev/null) || out=""
    if [ -z "$out" ]; then
        SERVE_WHY="the CVM Deployment could not be read"
        return 1
    fi
    read -r gen obs replicas updated <<<"$out" || true
    if [ -z "$gen" ] || [ "$gen" != "${obs:-}" ]; then
        SERVE_WHY="the CVM rollout is not observed yet (generation ${gen:-?}, observed ${obs:-none})"
        return 1
    fi
    if [ "${updated:-0}" -lt "${replicas:-1}" ]; then
        SERVE_WHY="the CVM rollout has not replaced every pod yet (${updated:-0}/${replicas:-1} updated)"
        return 1
    fi
}

cvm_available() {
    local deadline=$1
    [ "$(oc_q "$deadline" get deployment trustee-bootstrap-cvm -n "$NS_TRUSTEE" \
        -o jsonpath='{.status.conditions[?(@.type=="Available")].status}' 2>/dev/null)" = True ] ||
        { SERVE_WHY="the Trustee CVM Deployment is not Available"; return 1; }
}

kbs_serving() {
    local deadline=${1:-$((SECONDS + STATUS_TIMEOUT))} cert=$STATE/.kbs-cert.pem host served
    SERVE_WHY=""
    cvm_generation_ready "$deadline" || return 1
    cvm_settled "$deadline" || return 1
    cvm_available "$deadline" || return 1
    oc_q "$deadline" -n "$NS_WORK" get configmap trustee-bootstrap-kbs-cert \
        -o jsonpath='{.data.tls\.crt}' >"$cert" 2>/dev/null && [ -s "$cert" ] ||
        { SERVE_WHY="the published certificate could not be read"; return 1; }
    host=$(oc_q "$deadline" get route trustee-bootstrap-kbs -n "$NS_TRUSTEE" -o jsonpath='{.spec.host}' 2>/dev/null || true)
    if [ -n "$host" ]; then
        # The Route is passthrough and its host is not in the certificate
        # (`seal` refuses a name a public CA could certify), so curl cannot
        # check the hostname: compare the served leaf with the published
        # certificate first, then ask /healthz with that identity established.
        # Both calls are bounded, and each by what is left of the deadline. The
        # handshake writes to a file rather than a pipe: a timed-out `openssl`
        # whose child still holds the pipe would keep this wait open (N01).
        timeout "$(cap "$NET_TLS_TIMEOUT" "$(left_of "$deadline")")" \
            openssl s_client -connect "$host:443" -servername "$host" </dev/null \
            >"$STATE/.served-cert.pem" 2>/dev/null || true
        served=$(openssl x509 -in "$STATE/.served-cert.pem" -noout -fingerprint -sha256 2>/dev/null || true)
        if [ "$served" != "$(openssl x509 -in "$cert" -noout -fingerprint -sha256 2>/dev/null)" ]; then
            SERVE_WHY="the served certificate is not the published one"
            return 1
        fi
        local health
        health=$(cap "$NET_HTTP_TIMEOUT" "$(left_of "$deadline")")
        timeout "$health" curl -fsS -k -m "$health" "https://$host/healthz" >/dev/null 2>&1 ||
            { SERVE_WHY="/healthz did not answer with this generation's certificate"; return 1; }
        return 0
    fi
    # Without the Route nothing on this machine reaches the KBS. The
    # workload's own sync gate curls this same certificate against the
    # in-cluster hostname before the workload may deploy, so an Available
    # workload is the remaining proof — weaker (no certificate is compared),
    # but still only accepted for a generation the two checks above confirmed.
    log "no Route for the KBS: the generation checks passed, relying on the workload's unlock gate"
    oc_q "$deadline" get deployment hello-bootstrap -n "$NS_WORK" \
        -o jsonpath='{.status.availableReplicas}' 2>/dev/null | grep -qx '[1-9]' ||
        { SERVE_WHY="the workload is not Available (no Route to compare a certificate on)"; return 1; }
}

wait_serving() {
    local deadline=$((SECONDS + SERVE_WAIT)) noted=""
    log "waiting up to $((SERVE_WAIT / 60)) min for this generation to serve (the guest unpacks the KBS image, ~10 min on this platform)"
    while [ $SECONDS -lt "$deadline" ]; do
        if kbs_serving "$deadline"; then
            log "Trustee is serving this generation's bundle and certificate"
            return 0
        fi
        # Report a change of reason, not the same line every 15 seconds.
        if [ "$SERVE_WHY" != "$noted" ]; then
            log "not serving yet: ${SERVE_WHY:-no answer}"
            noted=$SERVE_WHY
        fi
        sleep "$(cap 15 "$(left_of "$deadline")")"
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

# A `rollout restart` returns before its replacement exists; the old pod would
# answer for the previous generation, so the requested rollout must be observed
# and complete before the ceremony decides anything (R11).
wait_cvm_rollout() {
    local deadline=$((SECONDS + CVM_WAIT))
    log "waiting up to $((CVM_WAIT / 60)) min for the Trustee CVM rollout to settle"
    while [ $SECONDS -lt "$deadline" ]; do
        cvm_settled "$((SECONDS + STATUS_TIMEOUT))" && return 0
        sleep 5
    done
    die "the Trustee CVM rollout did not settle within ${CVM_WAIT}s: ${SERVE_WHY:-no answer} — oc -n $NS_TRUSTEE rollout status deployment/trustee-bootstrap-cvm"
}

# The Unlock Ceremony. The helper Service exists from the moment the
# trustee-bootstrap Application syncs; the guest then takes a minute to boot
# the helper and OVN-Kubernetes a moment to program the NodePort, so poll.
unlock() {
    local bundle_sha node_ip port endpoint status_json already boot operator index attempt
    oc get deployment trustee-bootstrap-cvm -n "$NS_TRUSTEE" >/dev/null 2>&1 ||
        die "no Trustee CVM Deployment in $NS_TRUSTEE: install the pattern first (README, Deploy)"
    wait_cvm_rollout
    # An already unlocked, still serving generation is success, not failure:
    # the ceremony cannot be repeated (that helper exited, its Shares are
    # spent for this boot), so a rerun after a failed workload assertion must
    # not report the unlock as the problem. `kbs_serving` answers for the
    # generation in $STATE/cargo/generation and a pod younger than its
    # published bundle, so an old CVM left over from before a re-seal or a
    # `rollout restart` cannot take this shortcut.
    if kbs_serving; then
        log "the CVM is already unlocked and serving generation $(gen_field bundle): skipping the ceremony"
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
        # status now instead of polling for another hour and a half. Liveness
        # is the whole process group: a wrapper that died while `podman run`
        # kept installing is not a finished install (R14).
        if ! installer_alive "$pid"; then
            if wait "$pid"; then install_rc=0; else install_rc=$?; fi
            install_pid="" install_pgid="" # reaped: never signal a recycled group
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
    while installer_alive "$pid"; do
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

# --- the installer's process group ---------------------------------------
# pattern.sh runs `podman run` without `exec`, so the wrapper's PID is not the
# work: killing it leaves the container installing. The install is therefore
# started with `setsid` and owned, checked and stopped as a process group
# (R14). A dead wrapper is not a dead install.
installer_pgid() {
    [ -n "${1:-}" ] || return 0
    ps -o pgid= -p "$1" 2>/dev/null | tr -d ' '
}
group_pids() { ps -e -o pid=,pgid= 2>/dev/null | awk -v g="$1" '$2 == g { print $1 }'; }
group_alive() { [ -n "$(group_pids "$1")" ]; }
# Signal the whole group: the group signal is atomic and also catches a member
# forked between listing and killing; the per-member pass covers a host or
# sandbox that refuses a process-group signal (kill(-pgid) → EPERM).
signal_group() {
    local sig=$1 pgid=$2 pid
    kill "-$sig" -- "-$pgid" 2>/dev/null || true
    for pid in $(group_pids "$pgid"); do
        kill "-$sig" "$pid" 2>/dev/null || true
    done
}
installer_alive() { # liveness of the group, not of the wrapper
    local pid=${1:-} pgid=${install_pgid:-}
    [ -n "$pid" ] || return 1
    kill -0 "$pid" 2>/dev/null && return 0
    [ -n "$pgid" ] && group_alive "$pgid"
}

# The install must not outlive this script: a failure that leaves an
# installer applying waves while the operator believes the command stopped is
# worse than the failure.
stop_installer() {
    local pid=${install_pid:-} pgid=${install_pgid:-} own
    [ -n "$pid" ] || return 0
    # The launch may have raced the detach: ask the leader again.
    [ -n "$pgid" ] || pgid=$(installer_pgid "$pid")
    own=$(ps -o pgid= -p $$ 2>/dev/null | tr -d ' ')
    [ -n "$own" ] && [ "$pgid" = "$own" ] && pgid=""
    if [ -z "$pgid" ]; then
        # Already finished, or never detached: only the wrapper itself can be
        # signalled — never the group, which may be this script's own.
        if kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
            for _ in $(seq "$STOP_GRACE"); do
                kill -0 "$pid" 2>/dev/null || break
                sleep 1
            done
            kill -KILL "$pid" 2>/dev/null || true
        fi
        wait "$pid" 2>/dev/null || true
        install_pid="" install_pgid=""
        return 0
    fi
    log "stopping pattern.sh make install (process group $pgid): this run will not unlock the CVM"
    signal_group TERM "$pgid"
    for _ in $(seq "$STOP_GRACE"); do
        group_alive "$pgid" || break
        sleep 1
        group_alive "$pgid" && signal_group TERM "$pgid" # catch a late fork
    done
    if group_alive "$pgid"; then
        signal_group KILL "$pgid"
        for _ in 1 2 3 4 5; do
            group_alive "$pgid" || break
            sleep 1
        done
    fi
    wait "$pid" 2>/dev/null || true # reap the leader: no orphan behind the log
    if group_alive "$pgid"; then
        log "error: process group $pgid survived SIGKILL ($(group_pids "$pgid" | tr '\n' ' ')): inspect it with ps -e -o pid=,pgid=,args="
        return 1
    fi
    install_pid="" install_pgid=""
    log "stopped pattern.sh make install: process group $pgid is gone"
}

# EXIT handling for the install's owning subshell: keep the failure status,
# stop the installer, and leave exactly once.
on_exit() {
    local rc=$?
    stop_installer || true # its report must not replace the failure status
    trap - EXIT
    exit "$rc"
}

main() {
    preflight
    log "log file: $LOG"
    {
        install_pid="" install_pgid=""
        trap on_exit EXIT
        trap 'log "interrupted"; exit 130' INT TERM

        log "1/3 materialise the sealed bundle and the out-of-band ConfigMaps"
        "$REPO_ROOT/scripts/trustee-bootstrap-poc/materialise.sh"
        assert_pinned_digest_is_pushed

        log "2/3 deploy the pattern (in the background: it waits for the unlock)"
        # The install gets its own file: this script's own output is being
        # tee'd into $LOG, and two writers to one file interleave.
        # setsid: pattern.sh runs `podman run` without exec, so only the whole
        # process group can be stopped (R14).
        setsid "$REPO_ROOT/pattern.sh" make install >"$STATE/install.log" 2>&1 &
        install_pid=$!
        # setsid detaches one syscall after the fork: wait for it rather than
        # racing it, and never mistake this script's own group for the install's.
        own_pgid=$(ps -o pgid= -p $$ | tr -d ' ')
        install_pgid=""
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            install_pgid=$(installer_pgid "$install_pid")
            [ -n "$install_pgid" ] && [ "$install_pgid" != "$own_pgid" ] && break
            install_pgid=""
            sleep 0.2
        done
        [ -n "$install_pgid" ] ||
            log "warning: the installer did not detach into its own process group: cleanup could only stop the wrapper"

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
