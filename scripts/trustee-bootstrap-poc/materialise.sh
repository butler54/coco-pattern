#!/usr/bin/env bash
# materialise.sh — build the Trustee CVM's sealed material and hand it to the
# cluster.
#
# Run this once per deployment, from a pattern checkout, before the
# trustee-bootstrap Application syncs. It performs the Infrastructure
# Operator's side of the Unlock Ceremony (key ceremony, sealing) and the
# workload side of the attestation setup (Init-Data, reference values), then
# creates the ConfigMaps the charts deliberately do not render.
#
# Everything secret it produces stays on this machine: the shares (0600), the
# plaintext config tree, and the ceremony key, which is never written at all.
# Only the sealed bundle, the public manifest and the public certificate reach
# the cluster.
#
# Idempotent: re-running with unchanged inputs reuses the Ceremony Manifest,
# the PKI and the bundle. Changed inputs need RESEAL=1, which rotates the
# bundle digest and so invalidates every Operator Policy built before it.
#
# Requires: trustee-bootstrap (see scripts/trustee-bootstrap-poc/README.md), oc (logged in), openssl,
# python3, gzip, base64.
set -euo pipefail
# Everything written here is the operators' material (the shares, Trustee's TLS
# key, the resource). Owner-only from the moment it is created, so there is no
# window where another local user can read it.
umask 077

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
STATE=${STATE:-$HOME/trustee-bootstrap-poc}
TB=${TB:-$STATE/bin/trustee-bootstrap}
TB_SRC=${TB_SRC:-$STATE/trustee-bootstrap}
TREE=$STATE/tree
CARGO=$STATE/cargo
# Where Trustee sees the published tree (the Bootstrap Helper's --out).
TRUSTEE_ROOT=${TRUSTEE_ROOT:-/trustee/config}

NS_TRUSTEE=${NS_TRUSTEE:-trustee-bootstrap}
NS_WORK=${NS_WORK:-hello-bootstrap}
KBS_HOST=${KBS_HOST:-trustee-bootstrap-kbs.trustee-bootstrap.svc.cluster.local}
KBS_PORT=${KBS_PORT:-8080}
RESOURCE=${RESOURCE:-default/hello/bootstrap}
THRESHOLD=${THRESHOLD:-2}
HOLDERS=${HOLDERS:-alice,bob}
# KBS's admin API mode. AuthenticatedAuthorization is what the upstream image
# and `seal` expect by default; DenyAll is for the Red Hat build-of-trustee
# image, which predates AuthenticatedAuthorization. DenyAll removes the admin
# API entirely and needs no admin key; the CLI's POC branch accepts it.
ADMIN_MODE=${ADMIN_MODE:-AuthenticatedAuthorization}
# TDX collateral for the CVM's Attestation Service: "pcs" fetches it from
# Intel's PCS over the internet; "file" seals the pattern's collected
# collateral into the bundle, so the guest needs no egress. Use file in a lab
# whose guests cannot (or should not) reach the internet.
COLLATERAL=${COLLATERAL:-pcs}
COLLATERAL_SECRET=${COLLATERAL_SECRET:-tdx-collateral}
COLLATERAL_SECRET_KEY=${COLLATERAL_SECRET_KEY:-platform_collaterals.json}
CERT_CM=${CERT_CM:-trustee-bootstrap-kbs-cert}
CVM_INITDATA_CM=${CVM_INITDATA_CM:-trustee-bootstrap-cvm-initdata}
WORK_INITDATA_CM=${WORK_INITDATA_CM:-initdata}
RVPS_CM=${RVPS_CM:-rvps-reference-values}
RVPS_NS=${RVPS_NS:-trustee-operator-system}
# Collected before the cluster exists (make collect-firmware-refvals); falls
# back to the cluster's RVPS ConfigMap when absent.
REFVALUES_FILE=${REFVALUES_FILE:-$HOME/.coco-pattern/firmware-reference-values.json}
# Overridable so tests (and a caller with a second checkout) never write into
# the repository's own chart.
VALUES=${VALUES:-$REPO_ROOT/charts/coco-supported/trustee-bootstrap/values.yaml}
POLICY=$REPO_ROOT/scripts/trustee-bootstrap-poc/agent-policy.rego

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "missing $1"; }

# umask 077 only covers what this run creates: an earlier run, or a state
# directory made by hand, may already be readable by others.
tighten_state() { chmod -R go-rwx "$STATE" 2>/dev/null || true; }

preflight() {
    need oc; need openssl; need python3; need gzip; need base64; need sha256sum
    [ -x "$TB" ] || die "no trustee-bootstrap at $TB (build it: see scripts/trustee-bootstrap-poc/README.md)"
    [ -f "$TB_SRC/deploy/examples/trustee-config/kbs.toml" ] || die "no trustee-bootstrap source at $TB_SRC"
    [ -f "$POLICY" ] || die "no agent policy at $POLICY"
    oc whoami >/dev/null || die "oc is not logged in"
    mkdir -p "$TREE/storage/kbs" "$TREE/storage/repository" "$TREE/storage/reference_value" "$CARGO"
    tighten_state
}

# One Key Ceremony per deployment. The shares are the Security Operators'
# material: they never leave this machine and never enter Git.
key_ceremony() {
    local dir=$STATE/ceremony
    if [ ! -f "$dir/ceremony.json" ]; then
        log "key ceremony: K=$THRESHOLD of N=${HOLDERS//,/ }"
        mkdir -p "$dir"
        "$TB" ceremony split --threshold "$THRESHOLD" --holders "$HOLDERS" --out-dir "$dir"
    else
        log "key ceremony: reusing $dir/ceremony.json"
    fi
    MANIFEST_SHA=$(sha256sum "$dir/ceremony.json" | cut -d' ' -f1)
    log "manifest sha256 $MANIFEST_SHA"
}

# The chart pins the digest, and the pod's argument is what the helper checks
# the mounted manifest against. Publish it by committing this value: it is
# the channel the cluster host cannot change.
# The Trustee image inside the CVM is the one thing a second run changes: the
# upstream built-in-AS image for the reference run, the Red Hat
# build-of-trustee image for the downstream one. Pin it the same way as the
# manifest digest — in the chart, so ArgoCD and the sealed tree agree.
pin_kbs_image() {
    [ -n "${KBS_IMAGE:-}" ] || return 0
    python3 - "$VALUES" "$KBS_IMAGE" <<'PY2'
import re, sys
path, image = sys.argv[1], sys.argv[2]
text = open(path).read()
new, n = re.subn(r"(?m)^kbsImage:.*$", f"kbsImage: {image}", text)
if n != 1:
    sys.exit(f"expected exactly one kbsImage line in {path}, found {n}")
open(path, "w").write(new)
PY2
    log "pinned kbsImage in ${VALUES#"$REPO_ROOT"/} — commit it"
}

pin_manifest_digest() {
    python3 - "$VALUES" "$MANIFEST_SHA" <<'PY'
import re, sys
path, digest = sys.argv[1], sys.argv[2]
text = open(path).read()
new, n = re.subn(r"(?m)^ceremonyManifestSha256:.*$", f'ceremonyManifestSha256: "{digest}"', text)
if n != 1:
    sys.exit(f"expected exactly one ceremonyManifestSha256 line in {path}, found {n}")
open(path, "w").write(new)
PY
    log "pinned ceremonyManifestSha256 in ${VALUES#"$REPO_ROOT"/} — commit it"
}

# The admin mode is the one config key the two Trustee images disagree on: the
# Red Hat build predates AuthenticatedAuthorization, so a tree sealed for the
# upstream image cannot boot the downstream one. DenyAll needs no admin key.
set_admin_mode() {
    python3 - "$TREE/kbs.toml" "$ADMIN_MODE" <<'PY'
import re, sys
path, mode = sys.argv[1], sys.argv[2]
out, skip = [], False
for line in open(path).read().splitlines():
    if line.startswith("[["):
        skip = mode == "DenyAll" and line.startswith("[[admin.")
        if skip:
            continue
    elif line.startswith("["):
        skip = False
    if skip:
        continue
    if re.match(r"^authorization_mode\s*=", line):
        line = f'authorization_mode = "{mode}"'
    out.append(line)
open(path, "w").write("\n".join(out) + "\n")
PY
    log "admin mode: $ADMIN_MODE"
}

# Trustee's TLS certificate must name a host no public CA can certify: guests
# pin it as kbs_cert, so a public name would let that CA's customers
# impersonate Trustee. `seal` enforces this too.
pki() {
    cp "$TB_SRC/deploy/examples/trustee-config/kbs.toml" "$TREE/kbs.toml"
    # Collateral for the TDX verifier, stated rather than inherited from
    # Trustee's compiled-in default (which is the same URL). An airgap
    # deployment would use Trustee's file:// backend with the collaterals
    # inside the tree; see the POC report.
    local collateral_service="https://api.trustedservices.intel.com/sgx/certification/v4/"
    if [ "$COLLATERAL" != file ]; then
        # A tree sealed for PCS must not carry a previous run's collateral file.
        rm -rf "$TREE/dcap"
    fi
    if [ "$COLLATERAL" = file ]; then
        mkdir -p "$TREE/dcap"
        oc -n "$RVPS_NS" get secret "$COLLATERAL_SECRET" \
            -o jsonpath="{.data.platform_collaterals\.json}" | base64 -d >"$TREE/dcap/platform_collaterals.json"
        [ -s "$TREE/dcap/platform_collaterals.json" ] || die "no $COLLATERAL_SECRET_KEY in $COLLATERAL_SECRET/$RVPS_NS"
        # KBS sees the tree at TRUSTEE_ROOT, not at the sealing machine's path.
        collateral_service="file://$TRUSTEE_ROOT/dcap/platform_collaterals.json"
        log "collateral: sealed from Secret $COLLATERAL_SECRET/$RVPS_NS ($(stat -c %s "$TREE/dcap/platform_collaterals.json") bytes)"
    fi
    cat >>"$TREE/kbs.toml" <<EOF

[attestation_service.verifier_config.dcap_verifier]
collateral_service = "$collateral_service"
tcb_update_type = "early"
EOF
    set_admin_mode
    if [ -f "$TREE/tls.key" ] && [ "${ROTATE_TLS:-0}" != 1 ]; then
        log "pki: reusing Trustee's TLS key and certificate"
        return
    fi
    log "pki: Trustee TLS leaf for $KBS_HOST, AS signer, admin key"
    openssl ecparam -name prime256v1 -genkey -noout -out "$TREE/tls.key"
    openssl req -new -key "$TREE/tls.key" -subj "/CN=$KBS_HOST" -out "$STATE/tls.csr"
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s,DNS:%s.cluster.local\n' \
        "$KBS_HOST" "$KBS_HOST" >"$STATE/tls.ext"
    openssl x509 -req -in "$STATE/tls.csr" -signkey "$TREE/tls.key" -days 365 \
        -extfile "$STATE/tls.ext" -out "$TREE/tls.crt"
    openssl ecparam -name prime256v1 -genkey -noout -out "$TREE/as-signer.key"
    openssl req -x509 -new -key "$TREE/as-signer.key" -subj "/CN=Trustee AS signer" \
        -days 365 -out "$TREE/as-signer.crt"
    openssl genpkey -algorithm ed25519 | openssl pkey -pubout -out "$TREE/admin.pub"
    rm -f "$STATE/tls.csr" "$STATE/tls.ext"
}

# The CVM's own Init-Data: no attestation of anything outside the guest. Its
# CDH talks to the Bootstrap Helper's guest-loopback proxy, which relays RCAR
# to whichever Security Operator is releasing a Share.
write_cvm_initdata() {
    {
        cat <<EOF
version = "0.1.0"
algorithm = "sha256"

[data]
"aa.toml" = '''
[token_configs.kbs]
url = "http://127.0.0.1:8081"
'''

"cdh.toml" = '''
socket = "unix:///run/confidential-containers/cdh.sock"
credentials = []

[kbc]
name = "cc_kbc"
url = "http://127.0.0.1:8081"
'''

"policy.rego" = '''
EOF
        cat "$POLICY"
        printf "'''\n"
    } >"$STATE/cvm-init.toml"
    log "cvm init-data: $STATE/cvm-init.toml ($(sha256sum "$STATE/cvm-init.toml" | cut -d' ' -f1))"
}

# The workload's Init-Data: it pins the CVM's certificate and nothing else
# about the CVM, and its digest is what the CVM's resource policy releases the
# secret to.
write_work_initdata() {
    local cert
    cert=$(cat "$TREE/tls.crt")
    {
        cat <<EOF
version = "0.1.0"
algorithm = "sha256"

[data]
"aa.toml" = '''
[token_configs]
[token_configs.coco_as]
url = "https://$KBS_HOST:$KBS_PORT"

[token_configs.kbs]
url = "https://$KBS_HOST:$KBS_PORT"
cert = """
$cert"""

'''

"cdh.toml" = '''
socket = 'unix:///run/confidential-containers/cdh.sock'
credentials = []

[kbc]
name = "cc_kbc"
url = "https://$KBS_HOST:$KBS_PORT"
kbs_cert = """
$cert"""

'''

"policy.rego" = '''
EOF
        cat "$POLICY"
        printf "'''\n"
    } >"$STATE/work-init.toml"
    WORK_INIT_SHA=$(sha256sum "$STATE/work-init.toml" | cut -d' ' -f1)
    log "workload init-data: $STATE/work-init.toml (sha256 $WORK_INIT_SHA)"
}

# Reference values come from the pattern's own collection: the same node, Kata
# and firmware appraise the CVM as appraise the existing CoCo workloads, so
# the pattern's values are the right ones. Two sources, in order:
#   1. ~/.coco-pattern/firmware-reference-values.json — produced by
#      `make collect-firmware-refvals` before the cluster exists. This is what
#      makes a from-scratch deployment possible: the material can be sealed
#      before the pattern's RVPS ConfigMap exists.
#   2. the pattern's rvps-reference-values ConfigMap, already populated.
reference_values() {
    local needed # the tdx claim profile's values, as one space-separated list
    needed="rtmr_1 rtmr_2 mr_td xfam"
    if [ -f "$REFVALUES_FILE" ]; then
        log "reference values: from $REFVALUES_FILE"
        python3 - "$REFVALUES_FILE" "$TREE" "$needed" <<'PY'
import json, sys
path, tree = sys.argv[1:3]
needed = sys.argv[3].split()
values = json.load(open(path))
missing = [n for n in needed if not values.get(n)]
if missing:
    sys.exit(f"{path} has no reference value for {', '.join(missing)}")
for name in needed:
    entry = {"version": "0.1.0", "name": name, "expiration": "2099-12-31T00:00:00Z",
             "value": values[name]}
    with open(f"{tree}/storage/reference_value/{name}", "w") as f:
        json.dump(entry, f, sort_keys=True)
with open(f"{tree}/../reference-values.json", "w") as f:
    json.dump({n: values[n] for n in needed}, f, indent=2, sort_keys=True)
    f.write("\n")
print("\n".join(f"    {n} = {values[n][0][:32]}…" for n in needed))
PY
        return
    fi
    log "reference values: from ConfigMap $RVPS_CM/$RVPS_NS"
    python3 - "$TREE" "$RVPS_CM" "$RVPS_NS" "$needed" <<'PY'
import base64, json, subprocess, sys
tree, cm, ns = sys.argv[1:4]
needed = sys.argv[4].split()
raw = subprocess.check_output(
    ["oc", "get", "configmap", cm, "-n", ns, "-o", "jsonpath={.data.reference_value}"], text=True)
entries = {name: json.loads(base64.b64decode(blob)) for name, blob in json.loads(raw).items()}
missing = [n for n in needed if n not in entries]
if missing:
    sys.exit(f"{cm}/{ns} has no reference value for {', '.join(missing)}")
for name in needed:
    with open(f"{tree}/storage/reference_value/{name}", "w") as f:
        json.dump(entries[name], f, sort_keys=True)
with open(f"{tree}/../reference-values.json", "w") as f:
    json.dump({n: entries[n]["value"] for n in needed}, f, indent=2, sort_keys=True)
    f.write("\n")
print("\n".join(f"    {n} = {entries[n]['value'][0][:32]}…" for n in needed))
PY
}

# The Attestation Service's EAR policy. Upstream's compiled-in default marks
# TDX hardware affirming only when tcb_status is "UpToDate"; this lab's TCB is
# "OutOfDate" (outstanding Intel advisories), so the default would make every
# appraisal contraindicated. The policy below is the pattern's own TDX
# decision, including its OutOfDate fallback. It is also what each Security
# Operator's Operator Verifier runs (see the fork patch in scripts/trustee-bootstrap-poc/README.md).
as_policy() {
    mkdir -p "$TREE/storage/attestation_service_policy"
    cp "$REPO_ROOT/scripts/trustee-bootstrap-poc/as-policy.rego" \
        "$TREE/storage/attestation_service_policy/default_cpu.rego"
    log "as policy: storage/attestation_service_policy/default_cpu.rego"
}

# One resource, one rule: the secret is released only to a TEE whose evidence
# the Attestation Service marked affirming and whose Init-Data digest is the
# workload's. The AS policy below has already checked the reference values;
# this adds the binding the pattern's own resource policy does not make.
resource_policy() {
    local padded
    padded=$(python3 -c 'import sys; print(sys.argv[1] + "0" * 32)' "$WORK_INIT_SHA")
    log "resource policy: init_data = $WORK_INIT_SHA (tdx-padded $padded)"
    cat >"$TREE/storage/kbs/resource-policy.rego" <<EOF
# The Trustee CVM's resource policy, written by materialise.sh.
# Releases $RESOURCE to a TDX guest whose Init-Data is exactly the workload's.
package policy

import rego.v1

default allow := false

allow if {
	cpu := input.submods.cpu0
	cpu["ear.status"] == "affirming"
	evidence := cpu["ear.veraison.annotated-evidence"]
	evidence.init_data == "$padded"
	evidence.tdx.td_attributes.debug == false
}
EOF
}

# The resource itself. Its path on disk is KBS's LocalFs layout: a "/" in the
# resource path is the literal four characters \x2F in the file name.
write_resource() {
    local safe=${RESOURCE//\//\\x2F}
    : "${SECRET_VALUE:?set SECRET_VALUE to the value the workload should receive}"
    # A bundle must not carry resources from an earlier run.
    rm -rf "$TREE/storage/repository"
    mkdir -p "$TREE/storage/repository"
    printf '%s' "$SECRET_VALUE" >"$TREE/storage/repository/$safe"
    log "resource: $RESOURCE ($(stat -c %s "$TREE/storage/repository/$safe") bytes, value not printed)"
}

# Everything the bundle binds, as one digest, over every file in the tree: the
# workload Init-Data reaches it through the resource policy, and kbs.toml, the
# AS policy, the collateral, the reference values and the resource are all
# files. Anything the bundle carries is therefore part of the fingerprint.
# Re-sealing with different inputs without telling anyone would leave the CVM
# releasing a secret to evidence that can never match, so a changed
# fingerprint is an error unless RESEAL=1.
tree_fingerprint() {
    find "$TREE" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1
}

seal_bundle() {
    local fingerprint
    fingerprint=$(tree_fingerprint)
    if [ -f "$CARGO/bundle.age" ] && [ "${RESEAL:-0}" != 1 ]; then
        if [ "$(cat "$CARGO/inputs.sha256" 2>/dev/null)" = "$fingerprint" ]; then
            BUNDLE_SHA=$(sha256sum "$CARGO/bundle.age" | cut -d' ' -f1)
            cp "$TREE/tls.crt" "$CARGO/tls.crt"
            log "bundle: reusing $CARGO/bundle.age ($BUNDLE_SHA); RESEAL=1 re-seals"
            # A protected plaintext tree must go even when nothing was re-sealed:
            # the operator asked for the plaintext to be destroyed, not for a
            # seal to happen.
            if [ "${PURGE_PLAINTEXT:-0}" = 1 ]; then
                purge_plaintext
            fi
            return
        fi
        die "the sealed inputs changed (Init-Data, resource, AS policy or reference values); re-run with RESEAL=1 and tell the Security Operators the bundle digest moved"
    fi
    log "sealing"
    "$TB" seal --manifest "$STATE/ceremony/ceremony.json" --output "$CARGO/bundle.age" "$TREE" >"$CARGO/seal.out"
    BUNDLE_SHA=$(sha256sum "$CARGO/bundle.age" | cut -d' ' -f1)
    echo "$fingerprint" >"$CARGO/inputs.sha256"
    log "sealed: sha256 $BUNDLE_SHA ($(stat -c %s "$CARGO/bundle.age") bytes, cap 1048576)"
    cp "$TREE/tls.crt" "$CARGO/tls.crt"
    # Sealing is the last step that writes into the tree, so tighten once more:
    # `seal` itself may have left something with the umask it was started with.
    tighten_state
    if [ "${PURGE_PLAINTEXT:-0}" = 1 ]; then
        purge_plaintext
    fi
}

# Opt-in, because re-sealing and the negative control both need the tree. Once
# the bundle exists nothing here is needed again: Trustee's copy of the TLS
# material is inside the sealed bundle, and `$CARGO/tls.crt` is the public one.
purge_plaintext() {
    local f
    rm -rf "$TREE"
    log "purged: $TREE (plaintext config, TLS key, resource)"
    for f in "$STATE"/tls.*; do
        [ -e "$f" ] || continue
        rm -f "$f"
        log "purged: $f"
    done
}

# ConfigMaps, not Secrets: both ceremony artifacts are untrusted by design
# (the helper checks the manifest digest, every Share names the bundle
# digest), and the certificate is public. The Init-Data ConfigMaps carry the
# pattern's usual fields so its Kyverno policies accept them.
publish() {
    local ns
    for ns in "$NS_TRUSTEE" "$NS_WORK"; do
        oc get namespace "$ns" >/dev/null 2>&1 || oc create namespace "$ns"
    done

    oc create configmap trustee-ceremony-manifest -n "$NS_TRUSTEE" \
        --from-file=ceremony.json="$STATE/ceremony/ceremony.json" \
        --dry-run=client -o yaml | oc apply -f -
    # Replace, not apply: the bundle is binaryData, and a ConfigMap's 1 MiB
    # limit means a too-large bundle must fail loudly here rather than leave a
    # stale one mounted in the CVM (which is how a Share gets rejected later).
    oc delete configmap trustee-sealed-bundle -n "$NS_TRUSTEE" --ignore-not-found >/dev/null
    oc create configmap trustee-sealed-bundle -n "$NS_TRUSTEE" \
        --from-file=bundle.age="$CARGO/bundle.age" >/dev/null
    local stored
    stored=$(oc get configmap trustee-sealed-bundle -n "$NS_TRUSTEE" \
        -o jsonpath='{.binaryData.bundle\.age}' | base64 -d | sha256sum | cut -d' ' -f1)
    [ "$stored" = "$BUNDLE_SHA" ] ||
        die "the cluster stored a different bundle ($stored) than the one sealed ($BUNDLE_SHA)"
    for ns in "$NS_TRUSTEE" "$NS_WORK"; do
        oc create configmap "$CERT_CM" -n "$ns" --from-file=tls.crt="$CARGO/tls.crt" \
            --dry-run=client -o yaml | oc apply -f -
    done

    publish_initdata "$NS_TRUSTEE" "$CVM_INITDATA_CM" "$STATE/cvm-init.toml"
    publish_initdata "$NS_WORK" "$WORK_INITDATA_CM" "$STATE/work-init.toml"
}

# INITDATA is the gzip+base64 form Kyverno injects as
# io.katacontainers.config.hypervisor.cc_init_data; the sibling keys are the
# pattern's convention and are what its ValidatingPolicy checks. Built as JSON
# so no YAML library is needed on the operator's machine.
publish_initdata() {
    local ns=$1 name=$2 toml=$3
    python3 - "$ns" "$name" "$toml" <<'PY' | oc apply -f -
import base64, gzip, json, sys, tomllib
ns, name, path = sys.argv[1:4]
raw = open(path, "rb").read()
data = tomllib.loads(raw.decode())["data"]
cm = {
    "apiVersion": "v1",
    "kind": "ConfigMap",
    "metadata": {"name": name, "namespace": ns, "labels": {"coco.io/type": "initdata"}},
    "data": {
        "aa.toml": data["aa.toml"],
        "cdh.toml": data["cdh.toml"],
        "policy.rego": data["policy.rego"],
        "INITDATA": base64.b64encode(gzip.compress(raw, mtime=0)).decode(),
        "version": "0.1.0",
        "algorithm": "sha256",
    },
}
json.dump(cm, sys.stdout)
PY
}

summary() {
    local ip port
    ip=$(oc get node -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' |
        tr ' ' '\n' | grep -E '^[0-9.]+$' | head -1)
    port=$(oc get service trustee-bootstrap-helper -n "$NS_TRUSTEE" \
        -o jsonpath='{.spec.ports[0].nodePort}' 2>/dev/null || true)
    cat <<EOF

material ready
  ceremony manifest : $STATE/ceremony/ceremony.json
  manifest sha256   : $MANIFEST_SHA   (pinned in the chart; commit that change)
  sealed bundle     : $CARGO/bundle.age (sha256 $BUNDLE_SHA)
  shares            : $STATE/ceremony/*.share  (mode 0600, never commit)
  cvm init-data     : $STATE/cvm-init.toml
  workload init-data: $STATE/work-init.toml (sha256 $WORK_INIT_SHA)

next
  1. commit the ceremonyManifestSha256 change and push the branch
  2. sync the trustee-bootstrap Application
  3. unlock from this machine: ./scripts/trustee-bootstrap-poc/unlock.sh
     endpoint: http://$ip:${port:-<nodePort after sync>}
EOF
}

preflight
key_ceremony
pin_manifest_digest
pin_kbs_image
pki
write_cvm_initdata
write_work_initdata
reference_values
as_policy
resource_policy
write_resource
seal_bundle
publish
summary
