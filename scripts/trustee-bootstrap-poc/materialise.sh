#!/usr/bin/env bash
# materialise.sh — the Infrastructure Operator's half of the POC: key
# ceremony, seal, and the ConfigMaps the charts do not render. Everything
# else here is the pattern glue the CLI does not provide: the two Init-Data
# TOMLs, the CVM's resource policy, the tree's reference values and
# collateral. Everything secret stays on this machine (the shares and the
# plaintext tree at 0600; the ceremony key is never written at all);
# re-running is idempotent, and changed inputs need RESEAL=1, which
# invalidates every Operator Policy. Requires trustee-bootstrap (README.md), oc (logged in), openssl, python3.
set -euo pipefail
umask 077 # everything written here is operator material

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
STATE=${STATE:-$HOME/trustee-bootstrap-poc}
TB=${TB:-$STATE/bin/trustee-bootstrap} TB_SRC=${TB_SRC:-$STATE/trustee-bootstrap}
TREE=$STATE/tree CARGO=$STATE/cargo
TRUSTEE_ROOT=${TRUSTEE_ROOT:-/trustee/config} # where the CVM sees the tree
NS_TRUSTEE=${NS_TRUSTEE:-trustee-bootstrap} NS_WORK=${NS_WORK:-hello-bootstrap}
KBS_HOST=${KBS_HOST:-trustee-bootstrap-kbs.trustee-bootstrap.svc.cluster.local}
RESOURCE=${RESOURCE:-default/hello/bootstrap}
THRESHOLD=${THRESHOLD:-2} HOLDERS=${HOLDERS:-alice,bob}
# TDX collateral, trimmed from the Secret the pattern already collects.
COLLATERAL_SECRET=${COLLATERAL_SECRET:-tdx-collateral} COLLATERAL_NS=${COLLATERAL_NS:-trustee-operator-system}
FMSPC=${FMSPC:-B0C06F000000} # this node's PCK; the quote's fmspc must be in the trim
REFVALUES_FILE=${REFVALUES_FILE:-$HOME/.coco-pattern/firmware-reference-values.json}
VALUES=${VALUES:-$REPO_ROOT/charts/coco-supported/trustee-bootstrap/values.yaml} # overridable for tests
POC=$REPO_ROOT/scripts/trustee-bootstrap-poc

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { for c in "$@"; do command -v "$c" >/dev/null || die "missing $c"; done; }
tighten_state() { chmod -R go-rwx "$STATE" 2>/dev/null || true; } # umask covers only this run

preflight() {
    need oc openssl python3 base64
    [ -x "$TB" ] || die "no trustee-bootstrap at $TB (see $POC/README.md)"
    [ -f "$TB_SRC/deploy/examples/trustee-config/kbs.toml" ] || die "no trustee-bootstrap source at $TB_SRC"
    [ -f "$REFVALUES_FILE" ] || die "no $REFVALUES_FILE (run: make collect-firmware-refvals)"
    oc whoami >/dev/null || die "oc is not logged in"
    mkdir -p "$TREE/storage/kbs" "$TREE/storage/repository" "$TREE/storage/reference_value" "$CARGO"
    tighten_state
}

# One Key Ceremony per deployment; the shares never leave this machine. The
# chart pins the manifest digest (the helper checks it): committing it is
# the channel the cluster host cannot change.
key_ceremony() {
    local dir=$STATE/ceremony
    if [ ! -f "$dir/ceremony.json" ]; then
        log "key ceremony: K=$THRESHOLD of N=${HOLDERS//,/ }"
        mkdir -p "$dir"
        "$TB" ceremony split --threshold "$THRESHOLD" --holders "$HOLDERS" --out-dir "$dir"
    fi
    MANIFEST_SHA=$(sha256sum "$dir/ceremony.json" | cut -d' ' -f1)
    sed -i "s/^ceremonyManifestSha256: .*/ceremonyManifestSha256: \"$MANIFEST_SHA\"/" "$VALUES"
    grep -q "^ceremonyManifestSha256: \"$MANIFEST_SHA\"$" "$VALUES" || die "could not pin the digest in $VALUES"
}

# The CVM's verifier reads collaterals from this file (pki points kbs.toml
# at it), so the guest needs no egress. The Secret's copy covers every FMSPC
# Intel lists, which would not fit the bundle's 1 MiB ConfigMap cap: keep
# this platform's FMSPC and the TEE-wide entries — exactly the keys the
# verifier reads (deps/verifier/src/intel_dcap, Trustee v0.22.0).
collateral() {
    mkdir -p "$TREE/dcap"
    oc -n "$COLLATERAL_NS" get secret "$COLLATERAL_SECRET" \
        -o jsonpath="{.data.platform_collaterals\.json}" | base64 -d \
        >"$TREE/dcap/platform_collaterals.json"
    [ -s "$TREE/dcap/platform_collaterals.json" ] || die "no platform_collaterals.json in $COLLATERAL_SECRET/$COLLATERAL_NS"
    python3 - "$TREE/dcap/platform_collaterals.json" "$FMSPC" <<'PY'
import json, sys
path, fmspc = sys.argv[1:3]
doc = json.load(open(path))
col = doc["collaterals"]
mine = [e for e in col["tcbinfos"] if e["fmspc"].upper() == fmspc.upper()]
if len(mine) != 1:
    sys.exit(f"FMSPC {fmspc}: {len(mine)} tcbinfo entries in the collateral")
keep = ("pckcacrl", "qeidentity", "qeidentity_early", "tdqeidentity",
        "tdqeidentity_early", "certificates", "rootcacrl", "rootcacrl_cdp")
out = {"platforms": doc.get("platforms", []), "collaterals": {"tcbinfos": mine, **{k: col[k] for k in keep if k in col}}}
json.dump(out, open(path, "w"), separators=(",", ":"))
PY
    log "collateral: FMSPC $FMSPC only ($(stat -c %s "$TREE/dcap/platform_collaterals.json") bytes)"
}

# Trustee's TLS certificate must name a host no public CA can certify (`seal`
# enforces this too): guests pin it as kbs_cert.
pki() {
    cp "$TB_SRC/deploy/examples/trustee-config/kbs.toml" "$TREE/kbs.toml"
    collateral
    cat >>"$TREE/kbs.toml" <<EOF

[attestation_service.verifier_config.dcap_verifier]
collateral_service = "file://$TRUSTEE_ROOT/dcap/platform_collaterals.json"
tcb_update_type = "early"
EOF
    if [ -f "$TREE/tls.key" ] && [ "${ROTATE_TLS:-0}" != 1 ]; then
        log "pki: reusing Trustee's TLS key and certificate"
        return
    fi
    openssl ecparam -name prime256v1 -genkey -noout -out "$TREE/tls.key"
    openssl req -new -key "$TREE/tls.key" -subj "/CN=$KBS_HOST" |
        openssl x509 -req -signkey "$TREE/tls.key" -days 365 -out "$TREE/tls.crt" -extfile \
            <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s,DNS:%s.cluster.local\n' "$KBS_HOST" "$KBS_HOST")
    openssl ecparam -name prime256v1 -genkey -noout -out "$TREE/as-signer.key"
    openssl req -x509 -new -key "$TREE/as-signer.key" -subj "/CN=Trustee AS signer" -days 365 -out "$TREE/as-signer.crt"
    openssl genpkey -algorithm ed25519 | openssl pkey -pubout -out "$TREE/admin.pub"
}

# The Init-Data TOMLs come from the templates next to this script; the
# reference values go in the KBS RVPS layout the CLI's policy build expects.
# KBS's LocalFs layout encodes "/" in the resource path as \x2F.
build_tree() {
    : "${SECRET_VALUE:?set SECRET_VALUE to the value the workload should receive}"
    WORK_INIT_SHA=$(python3 - "$STATE" "$KBS_HOST" "$REFVALUES_FILE" "$POC" <<'PY'
import hashlib, json, sys
state, host, refvals, poc = sys.argv[1:5]
subs = {"POLICY": open(f"{poc}/agent-policy.rego").read(),
        "KBS_HOST": host, "CERT": open(f"{state}/tree/tls.crt").read()}
for name in ("cvm", "work"):
    body = open(f"{poc}/{name}-init.toml.tpl").read()
    for k, v in subs.items():
        body = body.replace("{{" + k + "}}", v)
    open(f"{state}/{name}-init.toml", "w").write(body)
values = json.load(open(refvals))
# The four claims the stock policy needs for `hardware`/`configuration`; the
# two event-log claims let its `executables` rule take the stronger tier
# instead of the fallback (they are in the same collected file).
needed = "rtmr_1 rtmr_2 mr_td xfam tdvfkernel tdvfkernelparams".split()
missing = [n for n in needed if not values.get(n)]
if missing:
    sys.exit(f"{refvals} has no reference value for {', '.join(missing)}")
for name in needed:
    json.dump({"version": "0.1.0", "name": name, "expiration": "2099-12-31T00:00:00Z",
               "value": values[name]}, open(f"{state}/tree/storage/reference_value/{name}", "w"),
              sort_keys=True)
json.dump({n: values[n] for n in needed}, open(f"{state}/reference-values.json", "w"),
          indent=2, sort_keys=True)
# The CVM's KBS resource policy — the piece trustee-bootstrap does not
# provide (its policy build writes the *Operator Verifier's* policy, not the
# CVM's): the secret goes only to a TEE the Attestation Service marked
# affirming whose Init-Data digest is exactly the workload's. TDX pads the
# digest to MRCONFIGID's 48 bytes.
work_sha = hashlib.sha256(open(f"{state}/work-init.toml", "rb").read()).hexdigest()
open(f"{state}/tree/storage/kbs/resource-policy.rego", "w").write('''package policy

import rego.v1

default allow := false

allow if {
	cpu := input.submods.cpu0
	cpu["ear.status"] == "affirming"
	evidence := cpu["ear.veraison.annotated-evidence"]
	evidence.init_data == "%s"
	evidence.tdx.td_attributes.debug == false
}
''' % (work_sha + "0" * 32))
print(work_sha)
PY
)
    # The resource itself; the shell writes it so the value never becomes
    # an argument. KBS installs its compiled-in default AS policy only when
    # the key is absent: never seal a stale policy from an earlier run.
    local safe=${RESOURCE//\//\\x2F}
    rm -rf "$TREE/storage/repository" "$TREE/storage/attestation_service_policy"
    mkdir -p "$TREE/storage/repository"
    printf '%s' "$SECRET_VALUE" >"$TREE/storage/repository/$safe"
    log "init-data: cvm + workload TOMLs in $STATE (workload sha256 $WORK_INIT_SHA), resource $RESOURCE"
}

# One digest over every file in the tree (the workload Init-Data reaches it
# through the resource policy); a changed one is an error unless RESEAL=1.
seal_bundle() {
    local fingerprint
    fingerprint=$(find "$TREE" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)
    if [ -f "$CARGO/bundle.age" ] && [ "${RESEAL:-0}" != 1 ]; then
        if [ "$(cat "$CARGO/inputs.sha256" 2>/dev/null)" = "$fingerprint" ]; then
            BUNDLE_SHA=$(sha256sum "$CARGO/bundle.age" | cut -d' ' -f1)
            log "bundle: reusing $CARGO/bundle.age; RESEAL=1 re-seals"
            if [ "${PURGE_PLAINTEXT:-0}" = 1 ]; then purge_plaintext; fi
            return
        fi
        die "the sealed inputs changed; re-run with RESEAL=1 and tell the Security Operators the bundle digest moved"
    fi
    "$TB" seal --manifest "$STATE/ceremony/ceremony.json" --output "$CARGO/bundle.age" "$TREE" >"$CARGO/seal.out"
    BUNDLE_SHA=$(sha256sum "$CARGO/bundle.age" | cut -d' ' -f1)
    echo "$fingerprint" >"$CARGO/inputs.sha256"
    log "sealed: sha256 $BUNDLE_SHA ($(stat -c %s "$CARGO/bundle.age") bytes, cap 1048576)"
    cp "$TREE/tls.crt" "$CARGO/tls.crt"
    tighten_state # `seal` may run with a different umask
    if [ "${PURGE_PLAINTEXT:-0}" = 1 ]; then purge_plaintext; fi
}

# Opt-in: re-sealing needs the tree, and once the bundle exists nothing here
# is needed again ($CARGO/tls.crt is public).
purge_plaintext() {
    rm -rf "$TREE" "$STATE"/tls.*
    log "purged: the plaintext tree and the TLS signing material"
}

# ConfigMaps, not Secrets: both ceremony artifacts are untrusted by design
# (the helper checks the manifest digest, each Share names the bundle
# digest), and the certificate is public.
publish() {
    local ns
    for ns in "$NS_TRUSTEE" "$NS_WORK"; do
        oc get namespace "$ns" >/dev/null 2>&1 || oc create namespace "$ns"
    done
    oc create configmap trustee-ceremony-manifest -n "$NS_TRUSTEE" \
        --from-file=ceremony.json="$STATE/ceremony/ceremony.json" \
        --dry-run=client -o yaml | oc apply -f -
    # Replace, not apply: a too-large bundle (1 MiB cap) must fail loudly
    # here rather than leave a stale one mounted in the CVM.
    oc delete configmap trustee-sealed-bundle -n "$NS_TRUSTEE" --ignore-not-found >/dev/null
    oc create configmap trustee-sealed-bundle -n "$NS_TRUSTEE" \
        --from-file=bundle.age="$CARGO/bundle.age" >/dev/null
    for ns in "$NS_TRUSTEE" "$NS_WORK"; do
        oc create configmap trustee-bootstrap-kbs-cert -n "$ns" \
            --from-file=tls.crt="$CARGO/tls.crt" --dry-run=client -o yaml | oc apply -f -
    done
    publish_initdata "$NS_TRUSTEE" trustee-bootstrap-cvm-initdata "$STATE/cvm-init.toml"
    publish_initdata "$NS_WORK" initdata "$STATE/work-init.toml"
}

# INITDATA is the gzip+base64 form Kyverno injects as
# io.katacontainers.config.hypervisor.cc_init_data; the sibling keys are the
# pattern's convention.
publish_initdata() {
    python3 - "$1" "$2" "$3" <<'PY' | oc apply -f -
import base64, gzip, json, sys, tomllib
ns, name, path = sys.argv[1:4]
raw = open(path, "rb").read()
data = tomllib.loads(raw.decode())["data"]
cm = {"apiVersion": "v1", "kind": "ConfigMap",
      "metadata": {"name": name, "namespace": ns, "labels": {"coco.io/type": "initdata"}},
      "data": {"aa.toml": data["aa.toml"], "cdh.toml": data["cdh.toml"],
               "policy.rego": data["policy.rego"], "version": "0.1.0", "algorithm": "sha256",
               "INITDATA": base64.b64encode(gzip.compress(raw, mtime=0)).decode()}}
json.dump(cm, sys.stdout)
PY
}

preflight
key_ceremony
pki
build_tree
seal_bundle
publish
log "material ready"
log "  ceremony manifest sha256 $MANIFEST_SHA — pinned in the chart, commit it"
log "  sealed bundle sha256 $BUNDLE_SHA, workload init-data sha256 $WORK_INIT_SHA"
log "next: commit the digest, sync the pattern, then ./scripts/trustee-bootstrap-poc/e2e.sh unlock"
