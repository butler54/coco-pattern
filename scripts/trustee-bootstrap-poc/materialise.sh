#!/usr/bin/env bash
# materialise.sh — the Infrastructure Operator's half of the POC: key
# ceremony, seal, and the ConfigMaps the charts do not render. Everything
# else here is the pattern glue the CLI does not provide: the two Init-Data
# TOMLs, the CVM's resource policy, the tree's reference values and
# collateral. Everything secret stays on this machine (the shares and the
# plaintext tree at 0600; the ceremony key is never written at all);
# re-running is idempotent, a purged tree republishes from the committed
# generation, and changed inputs need RESEAL=1, which invalidates every
# Operator Policy. Requires trustee-bootstrap (README.md), oc (logged in), openssl, python3.
set -euo pipefail
umask 077 # everything written here is operator material

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
STATE=${STATE:-$HOME/trustee-bootstrap-poc}
TB=${TB:-$STATE/bin/trustee-bootstrap} TB_SRC=${TB_SRC:-$STATE/trustee-bootstrap}
TREE=$STATE/tree CARGO=$STATE/cargo STAGE=$STATE/.staging
# Fixed contract; the chart and the sealed tree must agree.
TRUSTEE_ROOT=/trustee/config # where the CVM sees the tree
NS_TRUSTEE=trustee-bootstrap NS_WORK=hello-bootstrap
RESOURCE=default/hello/bootstrap
KBS_HOST=${KBS_HOST:-trustee-bootstrap-kbs.trustee-bootstrap.svc.cluster.local}
ROSTER=(alice bob) # fixed 2-of-2: e2e.sh unlocks with the same two operators
# TDX collateral: a locally collected file first, the pattern's Secret second.
COLLATERAL_SECRET=tdx-collateral COLLATERAL_NS=trustee-operator-system
COLLATERAL_LOCAL=$HOME/.coco-pattern/dcap-offline/platform_collaterals.json
COLLATERAL_FILE=${COLLATERAL_FILE:-}
FMSPC=${FMSPC:-} # required: this platform's PCK family (see preflight)
REFVALUES_FILE=${REFVALUES_FILE:-$HOME/.coco-pattern/firmware-reference-values.json}
VALUES=${VALUES:-$REPO_ROOT/charts/coco-supported/trustee-bootstrap/values.yaml} # overridable for tests
POC=$REPO_ROOT/scripts/trustee-bootstrap-poc

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { for c in "$@"; do command -v "$c" >/dev/null || die "missing $c"; done; }
tighten_state() { chmod -R go-rwx "$STATE" 2>/dev/null || true; } # umask covers only this run
PHASE=start PUBLISH_ONLY=0 TREE_EXISTED=1

# PURGE_PLAINTEXT=1 says "no plaintext on disk": a generation that did not
# commit is scratch, so a failed run removes what it created. A run that only
# failed to publish keeps its tree — the cluster still needs those bytes.
purge_failed_run() {
    local rc=$?
    if [ "$rc" -eq 0 ] || [ "$PHASE" != generate ] || [ "$TREE_EXISTED" != 0 ] ||
        [ "${PURGE_PLAINTEXT:-0}" != 1 ]; then
        return 0
    fi
    rm -rf "$TREE" "$STAGE"
    printf 'purged: the plaintext this failed run created\n' >&2
    return 0
}
trap purge_failed_run EXIT

preflight() {
    need oc openssl python3 base64 sha256sum
    [ -x "$TB" ] || die "no trustee-bootstrap at $TB (see $POC/README.md)"
    [ -f "$TB_SRC/deploy/examples/trustee-config/kbs.toml" ] || die "no trustee-bootstrap source at $TB_SRC"
    [ -f "$REFVALUES_FILE" ] || die "no $REFVALUES_FILE (run: make collect-firmware-refvals)"
    oc whoami >/dev/null || die "oc is not logged in"
    if [ -e "$TREE" ]; then TREE_EXISTED=1; else TREE_EXISTED=0; fi
    # A purged generation is still the generation the cluster names: republish
    # the committed cargo and Init-Data instead of regenerating PKI that would
    # fingerprint differently and need RESEAL=1 (R04). RESEAL=1 asks for a new
    # generation, which needs the plaintext again.
    if [ "$TREE_EXISTED" = 0 ] && [ "${RESEAL:-0}" != 1 ] && [ -s "$CARGO/generation" ] &&
        [ -s "$CARGO/bundle.age" ] && [ -s "$CARGO/tls.crt" ] && [ -s "$STATE/cvm-init.toml" ] &&
        [ -s "$STATE/work-init.toml" ] && [ -s "$STATE/reference-values.json" ]; then
        PUBLISH_ONLY=1
        log "publish-only: $TREE is purged and the generation is committed; republishing it unchanged"
        tighten_state
        return
    fi
    [ -n "$FMSPC" ] || die "set FMSPC to this platform's PCK FMSPC (12 hex digits, e.g. B0C06F000000): it is a tcbinfos[].fmspc in the collateral, and the PCK certificate inside any TDX quote"
    mkdir -p "$TREE/storage/kbs" "$TREE/storage/repository" "$TREE/storage/reference_value" "$CARGO"
    tighten_state
}

# One Key Ceremony per deployment; the shares never leave this machine. The
# chart pins the manifest digest (the helper checks it): committing it is
# the channel the cluster host cannot change.
key_ceremony() {
    local dir=$STATE/ceremony holders reason
    holders=$(printf '%s,' "${ROSTER[@]}")
    if [ -f "$dir/ceremony.json" ]; then
        if ! reason=$(ceremony_ok "$dir"); then
            die "the ceremony in $dir is incomplete or not 2-of-2 (${ROSTER[*]}): $reason; move $dir aside (do not delete it) and re-run"
        fi
    else
        log "key ceremony: K=2 of N=${ROSTER[*]}"
        mkdir -p "$dir"
        "$TB" ceremony split --threshold 2 --holders "${holders%,}" --out-dir "$dir"
        if ! reason=$(ceremony_ok "$dir"); then
            die "the ceremony split in $dir is incomplete or not 2-of-2 (${ROSTER[*]}): $reason; move $dir aside (do not delete it) and re-run"
        fi
    fi
    MANIFEST_SHA=$(sha256sum "$dir/ceremony.json" | cut -d' ' -f1)
    sed -i "s/^ceremonyManifestSha256: .*/ceremonyManifestSha256: \"$MANIFEST_SHA\"/" "$VALUES"
    grep -q "^ceremonyManifestSha256: \"$MANIFEST_SHA\"$" "$VALUES" || die "could not pin the digest in $VALUES"
}

# The CLI writes the manifest before the shares, so a manifest alone is not a
# ceremony and cannot unlock the bundle. The manifest is the whole roster,
# though: a 2-of-3, another holder set or shares from another key all pass a
# file-existence check and then seal to a recipient the shares do not match.
# Prints why the ceremony is unusable; succeeds silently when it is usable.
ceremony_ok() {
    local dir=$1 h reason
    [ -s "$dir/ceremony.json" ] || { echo "no ceremony.json"; return 1; }
    for h in "${ROSTER[@]}"; do [ -s "$dir/$h.share" ] || { echo "no $h.share"; return 1; }; done
    reason=$(python3 - "$dir" "${ROSTER[@]}" <<'PY'
import json, sys
d, roster = sys.argv[1], sys.argv[2:]
def bad(msg):
    print(msg)
    sys.exit(0)
def load(path, what):
    try:
        return json.load(open(path))
    except Exception as e:
        bad(f"{what} does not parse: {e}")
doc = load(f"{d}/ceremony.json", "ceremony.json")
if doc.get("threshold") != 2:
    bad(f"threshold is {doc.get('threshold')}, not 2")
shares = doc.get("shares")
if not isinstance(shares, list) or len(shares) != 2:
    bad(f"the manifest lists {len(shares) if isinstance(shares, list) else 'no'} shares, not exactly 2")
if [s.get("index") for s in shares] != [1, 2]:
    bad(f"the manifest share indices are {[s.get('index') for s in shares]}, not [1, 2]")
if [s.get("holder") for s in shares] != roster:
    bad(f"the manifest holders are {[s.get('holder') for s in shares]}, not {roster}")
commitments = [s.get("commitment") for s in shares]
if any(not isinstance(c, str) or not c for c in commitments) or len(set(commitments)) != 2:
    bad("the manifest does not carry two distinct non-empty share commitments")
for i, h in enumerate(roster):
    share = load(f"{d}/{h}.share", f"{h}.share")
    if share.get("index") != shares[i]["index"]:
        bad(f"{h}.share is index {share.get('index')}, the manifest {shares[i]['index']}")
    if share.get("key_id") != doc.get("key_id"):
        bad(f"{h}.share names key {share.get('key_id')}, the manifest {doc.get('key_id')}")
PY
)
    [ -z "$reason" ] || { printf '%s\n' "$reason"; return 1; }
}

# The CVM's verifier reads collaterals from this file (pki points kbs.toml
# at it), so the guest needs no PCS egress. Only this platform's FMSPC and
# the TEE-wide entries are kept — exactly the keys the verifier reads
# (deps/verifier/src/intel_dcap, Trustee v0.22.0) — because the Secret's
# copy covers every FMSPC Intel lists and would not fit the bundle's cap.
collateral() {
    local dest=$TREE/dcap/platform_collaterals.json src
    mkdir -p "$TREE/dcap"
    if [ -n "$COLLATERAL_FILE" ]; then
        [ -f "$COLLATERAL_FILE" ] || die "no collateral file at $COLLATERAL_FILE (run: make collect-dcap-collateral)"
        cp "$COLLATERAL_FILE" "$dest"
        src=$COLLATERAL_FILE
    elif [ -f "$COLLATERAL_LOCAL" ]; then
        cp "$COLLATERAL_LOCAL" "$dest"
        src=$COLLATERAL_LOCAL
    elif oc -n "$COLLATERAL_NS" get secret "$COLLATERAL_SECRET" \
        -o jsonpath="{.data.platform_collaterals\.json}" 2>/dev/null |
        base64 -d >"$dest" 2>/dev/null && [ -s "$dest" ]; then
        src="Secret $COLLATERAL_SECRET/$COLLATERAL_NS"
    else
        die "no TDX collateral: set COLLATERAL_FILE, or run 'make collect-dcap-collateral' (writes $COLLATERAL_LOCAL), or have Secret $COLLATERAL_SECRET/$COLLATERAL_NS from an installed pattern"
    fi
    log "collateral: from $src"
    python3 - "$dest" "$FMSPC" <<'PY'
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
    log "collateral: FMSPC $FMSPC only ($(stat -c %s "$dest") bytes)"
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
    local f any=0
    for f in tls.key tls.crt as-signer.key as-signer.crt admin.pub; do
        if [ -e "$TREE/$f" ]; then any=1; fi
    done
    if [ "$any" = 1 ] && [ "${ROTATE_TLS:-0}" != 1 ]; then
        pki_reusable || die "the local PKI is incomplete or does not name $KBS_HOST; re-run with ROTATE_TLS=1 to reissue"
        log "pki: reusing Trustee's TLS key, certificate and signers ($KBS_HOST)"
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

# A key without its certificate, a missing signer, or a certificate for another
# host all surface later as TLS errors, so only a complete matching set is reused.
pki_reusable() {
    local f
    for f in tls.key tls.crt as-signer.key as-signer.crt admin.pub; do
        [ -s "$TREE/$f" ] || return 1
    done
    [ "$(openssl x509 -in "$TREE/tls.crt" -noout -pubkey)" = "$(openssl pkey -in "$TREE/tls.key" -pubout)" ] || return 1
    openssl x509 -in "$TREE/tls.crt" -noout -ext subjectAltName |
        tr ',' '\n' | tr -d ' \t' | grep -qxF "DNS:$KBS_HOST"
}

# The Init-Data TOMLs come from the templates next to this script; the
# reference values go in the KBS RVPS layout the CLI's policy build expects.
# KBS's LocalFs layout encodes "/" in the resource path as \x2F.
build_tree() {
    : "${SECRET_VALUE:?set SECRET_VALUE to the value the workload should receive}"
    rm -rf "$STAGE"
    mkdir -p "$STAGE"
    WORK_INIT_SHA=$(python3 - "$TREE" "$STAGE" "$KBS_HOST" "$REFVALUES_FILE" "$POC" <<'PY'
import hashlib, json, sys
tree, stage, host, refvals, poc = sys.argv[1:6]
subs = {"POLICY": open(f"{poc}/agent-policy.rego").read(),
        "KBS_HOST": host, "CERT": open(f"{tree}/tls.crt").read()}
for name in ("cvm", "work"):
    body = open(f"{poc}/{name}-init.toml.tpl").read()
    for k, v in subs.items():
        body = body.replace("{{" + k + "}}", v)
    open(f"{stage}/{name}-init.toml", "w").write(body)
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
               "value": values[name]}, open(f"{tree}/storage/reference_value/{name}", "w"),
              sort_keys=True)
json.dump({n: values[n] for n in needed}, open(f"{stage}/reference-values.json", "w"),
          indent=2, sort_keys=True)
# The CVM's KBS resource policy — the piece trustee-bootstrap does not
# provide (its policy build writes the *Operator Verifier's* policy, not the
# CVM's): the secret goes only to a TEE the Attestation Service marked
# affirming whose Init-Data digest is exactly the workload's. TDX pads the
# digest to MRCONFIGID's 48 bytes.
work_sha = hashlib.sha256(open(f"{stage}/work-init.toml", "rb").read()).hexdigest()
open(f"{tree}/storage/kbs/resource-policy.rego", "w").write('''package policy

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
}

# Local inputs must describe the generation the cluster has: they only leave
# staging once the seal has committed.
commit_state() {
    mv -f "$STAGE/cvm-init.toml" "$STAGE/work-init.toml" "$STAGE/reference-values.json" "$STATE"
    rm -rf "$STAGE"
    log "init-data: cvm + workload TOMLs in $STATE (workload sha256 $WORK_INIT_SHA), resource $RESOURCE"
}

# One digest over every file in the tree (the workload Init-Data reaches it
# through the resource policy); a changed one is an error unless RESEAL=1.
# The generation commits in one step — bundle, certificate, and the metadata
# naming both — so a crash cannot pair a new bundle with old inputs.
tree_fingerprint() { find "$TREE" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1; }
gen_field() { awk -v k="$1" '$1 == k {print $2}' "$CARGO/generation"; }

# What a generation *is*: the tree's fingerprint, the ceremony manifest (its
# recipient decrypts the bundle) and the bundle digest. All three are compared:
# a ceremony moved aside and re-split produces a new recipient, and reusing the
# old ciphertext would publish a bundle the new shares cannot decrypt (R03).
# A purged tree leaves nothing to fingerprint, so the recorded one stands.
check_generation() {
    local want_in want_bundle want_cer
    want_in=$(gen_field inputs)
    want_bundle=$(gen_field bundle)
    want_cer=$(gen_field ceremony)
    if [ "$want_cer" != "$MANIFEST_SHA" ]; then
        die "the ceremony manifest changed since this generation was sealed (recorded ${want_cer:-nothing}, now $MANIFEST_SHA), so the ciphertext is for another recipient; re-run with RESEAL=1 and tell the Security Operators the bundle digest moved"
    fi
    if [ ! -s "$CARGO/bundle.age" ] || [ "$(sha256sum "$CARGO/bundle.age" | cut -d' ' -f1)" != "$want_bundle" ]; then
        die "the sealed inputs or the committed bundle changed; re-run with RESEAL=1 and tell the Security Operators the bundle digest moved"
    fi
    if [ -n "${1:-}" ] && [ "$want_in" != "$1" ]; then
        die "the sealed inputs or the committed bundle changed; re-run with RESEAL=1 and tell the Security Operators the bundle digest moved"
    fi
    BUNDLE_SHA=$want_bundle
}

seal_bundle() {
    local fingerprint
    fingerprint=$(tree_fingerprint)
    if [ -f "$CARGO/generation" ] && [ "${RESEAL:-0}" != 1 ]; then
        check_generation "$fingerprint"
        log "bundle: reusing $CARGO/bundle.age (sha256 $BUNDLE_SHA); RESEAL=1 re-seals"
        return
    fi
    "$TB" seal --manifest "$STATE/ceremony/ceremony.json" --output "$CARGO/.bundle.age.tmp" "$TREE" >"$CARGO/seal.out"
    [ -s "$CARGO/.bundle.age.tmp" ] || die "seal produced no bundle"
    BUNDLE_SHA=$(sha256sum "$CARGO/.bundle.age.tmp" | cut -d' ' -f1)
    cp "$TREE/tls.crt" "$CARGO/.tls.crt.tmp"
    # The Init-Data the bundle binds, by digest: the resource policy inside the
    # bundle names the workload digest, so a publish-only run must refuse
    # Init-Data that differ from the ones sealed.
    local cvm_sha work_sha
    cvm_sha=$(sha256sum "$STAGE/cvm-init.toml" 2>/dev/null || sha256sum "$STATE/cvm-init.toml")
    work_sha=$(sha256sum "$STAGE/work-init.toml" 2>/dev/null || sha256sum "$STATE/work-init.toml")
    # The certificate is published to the workload's gate, so it belongs to the
    # generation too: an interrupted promotion that left a new certificate next
    # to an old bundle must not be publishable.
    local cert_sha
    cert_sha=$(sha256sum "$CARGO/.tls.crt.tmp" | cut -d' ' -f1)
    printf 'inputs %s\nceremony %s\nbundle %s\ncvm_init %s\nwork_init %s\ncert %s\n' \
        "$fingerprint" "$MANIFEST_SHA" "$BUNDLE_SHA" \
        "${cvm_sha%% *}" "${work_sha%% *}" "$cert_sha" >"$CARGO/.generation.tmp"
    mv -f "$CARGO/.tls.crt.tmp" "$CARGO/tls.crt"
    mv -f "$CARGO/.bundle.age.tmp" "$CARGO/bundle.age"
    mv -f "$CARGO/.generation.tmp" "$CARGO/generation" # the commit: metadata last
    tighten_state # `seal` may run with a different umask
    log "sealed: sha256 $BUNDLE_SHA ($(stat -c %s "$CARGO/bundle.age") bytes)"
}

# R04: with the tree purged there is no PKI to regenerate and nothing to seal.
# The committed generation is authoritative: verify the ceremony and the bundle
# digest, then publish those exact bytes (and read them back).
adopt_generation() {
    check_generation
    # The bundle is sealed; the Init-Data it binds must be the committed ones,
    # not files edited after the seal (the policy inside the bundle names the
    # digest, and a different TOML would publish a binding nothing can match).
    local f want got
    for f in cvm_init work_init; do
        case $f in
        cvm_init) want=$(gen_field "$f"); got=$(sha256sum "$STATE/cvm-init.toml" | cut -d' ' -f1) ;;
        work_init) want=$(gen_field "$f"); got=$(sha256sum "$STATE/work-init.toml" | cut -d' ' -f1) ;;
        esac
        [ -n "$want" ] && [ "$want" = "$got" ] ||
            die "$STATE/${f%%_*}-init.toml differs from the sealed generation: re-run with RESEAL=1 (and tell the Security Operators the bundle digest moved)"
    done
    want=$(gen_field cert); got=$(sha256sum "$CARGO/tls.crt" | cut -d' ' -f1)
    [ -n "$want" ] && [ "$want" = "$got" ] ||
        die "$CARGO/tls.crt differs from the sealed generation: re-run with RESEAL=1 (and tell the Security Operators the bundle digest moved)"
    WORK_INIT_SHA=$(sha256sum "$STATE/work-init.toml" | cut -d' ' -f1)
    log "publish-only: committed generation bundle sha256 $BUNDLE_SHA, workload init-data sha256 $WORK_INIT_SHA"
}

# Opt-in, and only after the cluster stores the bundle: the tree is plaintext
# while it exists, but a failure before publication must not destroy it.
purge_plaintext() {
    [ "${PURGE_PLAINTEXT:-0}" = 1 ] || return 0
    rm -rf "$TREE" "$STATE"/tls.*
    log "purged: the plaintext tree and the TLS signing material"
}

# ConfigMaps, not Secrets: both ceremony artifacts are untrusted by design
# (the helper checks the manifest digest, each Share names the bundle
# digest), and the certificate is public.
publish() {
    local ns size
    size=$(stat -c %s "$CARGO/bundle.age")
    # Server-side apply stores the object itself (no
    # last-applied-configuration annotation), so the binding limit is the
    # ConfigMap's 1048576 bytes plus base64's 4/3; 700000 leaves room for the
    # object envelope. A client-side apply would cap the annotation at 262144.
    [ "$size" -le 700000 ] ||
        die "the sealed bundle is $size bytes, over the 700000-byte cap: base64 needs $(( (size + 2) * 4 / 3 )) of a ConfigMap's 1048576 bytes; collect less collateral or re-seal"
    for ns in "$NS_TRUSTEE" "$NS_WORK"; do
        oc get namespace "$ns" >/dev/null 2>&1 || oc create namespace "$ns" >/dev/null
    done
    publish_cm "$NS_TRUSTEE" trustee-ceremony-manifest "ceremony.json=$STATE/ceremony/ceremony.json"
    publish_cm "$NS_TRUSTEE" trustee-sealed-bundle "bundle.age=$CARGO/bundle.age"
    # Only the workload's unlock gate mounts the certificate.
    publish_cm "$NS_WORK" trustee-bootstrap-kbs-cert "tls.crt=$CARGO/tls.crt"
    publish_initdata "$NS_TRUSTEE" trustee-bootstrap-cvm-initdata "$STATE/cvm-init.toml"
    publish_initdata "$NS_WORK" initdata "$STATE/work-init.toml"
    assert_stored_bundle
}

# Create-or-update in place, server-side: a delete first would drop the last
# usable copy, and a client-side apply would store the object in
# kubernetes.io/last-applied-configuration, which is capped at 262144 bytes —
# smaller than the bundle (R22). Forcing conflicts is safe because this script
# is the only writer of these ConfigMaps, and it is what upgrades objects the
# earlier client-side apply created (that field manager would otherwise win).
publish_cm() {
    oc create configmap "$2" -n "$1" --from-file="$3" --dry-run=client -o yaml |
        oc apply --server-side=true --force-conflicts=true -f - >/dev/null
}

# The cluster must store the bytes that were sealed, not something near them.
assert_stored_bundle() {
    local stored
    stored=$(oc -n "$NS_TRUSTEE" get configmap trustee-sealed-bundle -o json | python3 -c '
import base64, hashlib, json, sys
cm = json.load(sys.stdin)
b = (cm.get("binaryData") or {}).get("bundle.age")
raw = base64.b64decode(b) if b is not None else (cm.get("data") or {}).get("bundle.age", "").encode()
print(hashlib.sha256(raw).hexdigest())')
    [ "$stored" = "$BUNDLE_SHA" ] || die "the published bundle reads back as $stored, not $BUNDLE_SHA"
}

# INITDATA is the gzip+base64 form Kyverno injects as
# io.katacontainers.config.hypervisor.cc_init_data; the sibling keys are the
# pattern's convention.
publish_initdata() {
    python3 - "$1" "$2" "$3" <<'PY' | oc apply --server-side=true --force-conflicts=true -f -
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
if [ "$PUBLISH_ONLY" = 1 ]; then
    key_ceremony
    adopt_generation
else
    PHASE=generate # a failure here leaves only this run's plaintext behind
    key_ceremony
    pki
    build_tree
    seal_bundle
    commit_state
fi
PHASE=publish
publish
purge_plaintext
log "material ready"
log "  ceremony manifest sha256 $MANIFEST_SHA — pinned in the chart, commit it"
log "  sealed bundle sha256 $BUNDLE_SHA, workload init-data sha256 $WORK_INIT_SHA"
log "next: commit the digest, sync the pattern, then ./scripts/trustee-bootstrap-poc/e2e.sh unlock"
