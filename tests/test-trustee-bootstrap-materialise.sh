#!/usr/bin/env bash
# Offline test for materialise.sh (fake oc + trustee-bootstrap, no cluster): the
# sealed Init-Data must reach the ConfigMap byte-identically, the fake store may
# change only when a publication succeeds, and a changed input, ceremony or bundle,
# a non-roster ceremony, a rejected or oversized publication and a purged
# generation must fail loudly, keep the last generation, or republish it.
set -uo pipefail
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT=$REPO/scripts/trustee-bootstrap-poc/materialise.sh
TMP=$(mktemp -d "${TMPDIR:-/tmp}/tb-test.XXXXXX"); trap 'rm -rf "$TMP"' EXIT; fail=0
ok() { printf 'ok    %s\n' "$*"; }; bad() { printf 'FAIL  %s\n' "$*"; fail=1; }
mkdir -p "$TMP/bin" "$TMP/tb-src/deploy/examples/trustee-config" "$TMP/state" "$TMP/store" "$TMP/home"
printf 'session_storage_type = "Memory"\n' >"$TMP/tb-src/deploy/examples/trustee-config/kbs.toml"
printf '%s\n' '{"rtmr_1":["aa11"],"rtmr_2":["bb22"],"mr_td":["cc33"],"xfam":["dd44"],"tdvfkernel":["ee55"],"tdvfkernelparams":["ff66"]}' >"$TMP/refvals.json"
cat >"$TMP/collateral.json" <<'EOF'
{"platforms": [], "collaterals": {"version": 4, "pck_certs": [], "qveidentity_early": {"x": 1}, "pckcacrl": {"processorCrl": "ab", "platformCrl": "cd"},
 "tcbinfos": [{"fmspc": "B0C06F000000", "tdx_tcbinfo_early": {}}, {"fmspc": "00906F000000", "t": {}}], "qeidentity_early": {"e": {}}, "tdqeidentity_early": {"e": {}},
 "rootcacrl": "ab", "rootcacrl_cdp": "http://x", "certificates": {"TCB-Info-Issuer-Chain": "%0A", "SGX-Enclave-Identity-Issuer-Chain": "%0A", "SGX-PCK-Certificate-Issuer-Chain": {"PROCESSOR": "%0A", "PLATFORM": "%0A"}}}}
EOF
# Fake CLI in the real artifact format (pkg/ceremony); it encodes the tree, so a wrong tree or a needless re-seal changes the bundle.
cat >"$TMP/bin/trustee-bootstrap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$FAKE_TB_LOG"
args=$* cmd=$1 out=; while [ $# -gt 0 ]; do case "$1" in --out-dir|--output) out=$2;; esac; shift; done
[ -n "$out" ] || { echo "fake cli: no output argument" >&2; exit 2; }
case "$cmd" in
  ceremony) case "$args" in *"--threshold 2 --holders alice,bob"*) ;; *) echo "fake cli: bad args: $*" >&2; exit 2;; esac
    printf '%s\n' '{"version":1,"key_id":"00","threshold":2,"recipient":"age1t","shares":[' '{"index":1,"holder":"alice","commitment":"sha256:a1"},' '{"index":2,"holder":"bob","commitment":"sha256:b2"}]}' >"$out/ceremony.json"
    printf '%s\n' '{"version":1,"key_id":"00","index":1,"share":"AA=="}' >"$out/alice.share"
    printf '%s\n' '{"version":1,"key_id":"00","index":2,"share":"BB=="}' >"$out/bob.share";;
  seal) tree=${args##* }; [ -f "$tree/kbs.toml" ] || { echo "fake cli: no tree at $tree" >&2; exit 2; }
    { printf 'sealed:'; find "$tree" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum; } >"$out"
    [ -z "${FAKE_SEAL_BYTES:-}" ] || python3 -c 'import sys; sys.stdout.write("x"*int(sys.argv[1]))' "$FAKE_SEAL_BYTES" >>"$out";;
  *) echo "fake cli: unexpected command $cmd" >&2; exit 2;;
esac
EOF
# Fake oc: the store is written only when an apply succeeds (a removed or broken
# publish step fails the read-back), FAKE_REJECT_APPLY names a ConfigMap the cluster
# rejects, and only server-side apply is modelled: client-side apply adds the 256 KiB
# last-applied annotation.
cat >"$TMP/bin/oc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "oc $*" >>"$FAKE_OC_LOG"
case "$*" in
  whoami) echo system:admin;;
  "get namespace "*) [ -f "$FAKE_OC_LOG.ns.$3" ];;
  "create namespace "*) : >"$FAKE_OC_LOG.ns.$3"; echo created;;
  *"get secret tdx-collateral"*) base64 -w0 "$FAKE_COLLATERAL";;
  *"get configmap trustee-sealed-bundle -o json"*) python3 -c 'import base64,json,sys;r=open(sys.argv[1],"rb").read();print(json.dumps({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"trustee-sealed-bundle","namespace":"trustee-bootstrap"},"binaryData":{"bundle.age":base64.b64encode(r).decode()}}))' "$FAKE_STORE/bundle.age";;
  "apply --server-side=true --force-conflicts=true -f -") cat >"$FAKE_OC_LOG.in"
    stored=$(python3 -c 'import base64,json,os,sys
s,p,r=sys.argv[1:4];cm=json.load(open(p));n=cm["metadata"]["name"]
if n==r: sys.exit("Error from server (Conflict): the test rejected "+n)
d={k:base64.b64decode(v) for k,v in (cm.get("binaryData") or {}).items()}
d.update({k:v.encode() for k,v in (cm.get("data") or {}).items()})
[open(os.path.join(s,k),"wb").write(v) for k,v in d.items()]
print("stored "+cm["metadata"]["namespace"]+"/"+n)' "$FAKE_STORE" "$FAKE_OC_LOG.in" "${FAKE_REJECT_APPLY:-}") || exit 1
    printf '%s\n' "$stored" >>"$FAKE_OC_LOG"; { cat "$FAKE_OC_LOG.in"; echo; } >>"$FAKE_OC_CM"; echo configured;;
  *) [ "$1" = create ] && [ "$2" = configmap ] || { echo "fake oc: unexpected: $*" >&2; exit 2; }
    name=$3; shift 3; ns= from=
    while [ $# -gt 0 ]; do case "$1" in -n) ns=$2;; --from-file=*) from=${1#--from-file=};; esac; shift; done
    python3 -c 'import base64,json,sys;print(json.dumps({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":sys.argv[1],"namespace":sys.argv[2]},"binaryData":{sys.argv[3]:base64.b64encode(open(sys.argv[4],"rb").read()).decode()}}))' "$name" "$ns" "${from%%=*}" "${from#*=}";;
esac
EOF
chmod +x "$TMP/bin/trustee-bootstrap" "$TMP/bin/oc"
export PATH="$TMP/bin:$PATH" HOME="$TMP/home" FAKE_OC_LOG="$TMP/oc.log" FAKE_OC_CM="$TMP/oc.cm"
export FAKE_STORE="$TMP/store" FAKE_TB_LOG="$TMP/tb.log" FAKE_COLLATERAL="$TMP/collateral.json"
export REFVALUES_FILE="$TMP/refvals.json" COLLATERAL_FILE="$TMP/collateral.json" VALUES="$TMP/values.yaml"
export STATE="$TMP/state" TB="$TMP/bin/trustee-bootstrap" TB_SRC="$TMP/tb-src" SECRET_VALUE=shh-1 FMSPC=B0C06F000000
: >"$FAKE_OC_LOG"; : >"$FAKE_OC_CM"; : >"$FAKE_TB_LOG"; cp "$REPO/charts/coco-supported/trustee-bootstrap/values.yaml" "$VALUES"
L="$TMP/last.log"
run_ok() { local n=$1; shift; if env "$@" "$SCRIPT" >"$L" 2>&1; then ok "$n"; else bad "$n"; tail -5 "$L"; fi; }
run_bad() { local n=$1; shift; if env "$@" "$SCRIPT" >"$L" 2>&1; then bad "$n"; else ok "$n"; fi; }
say() { if grep -q -- "$1" "$L"; then ok "$2"; else bad "$2"; fi; }; deny() { if grep -q -- "$1" "$L"; then bad "$2"; else ok "$2"; fi; }
stored_bundle() { sha256sum "$FAKE_STORE/bundle.age" | cut -d' ' -f1; }

run_ok "materialise.sh exits 0"
deny shh-1 "the secret value never printed"
say "collateral: from $TMP/collateral.json" "the collateral source is logged"
if python3 - "$TMP" <<'PY'
import base64, gzip, hashlib, json, os, sys, tomllib
t = sys.argv[1]
ck = lambda n, c: sys.exit(f"FAIL: {n}") if not c else None
raw = open(f"{t}/state/work-init.toml", "rb").read(); cvm = open(f"{t}/state/cvm-init.toml", "rb").read()
ck("both Init-Data TOMLs parse", tomllib.loads(raw.decode()) and tomllib.loads(cvm.decode()))
ck("the committed local inputs are not staged leftovers", not os.path.exists(f"{t}/state/.staging"))
docs = [json.loads(l) for l in open(f"{t}/oc.cm").read().splitlines() if l.startswith("{")]
cms = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "ConfigMap"}
ck("both Init-Data ConfigMaps created", {"initdata", "trustee-bootstrap-cvm-initdata"} <= set(cms))
mine = cms["initdata"]
ck("the ConfigMap's INITDATA decodes byte-identically to the TOML whose digest the policy binds", gzip.decompress(base64.b64decode(mine["data"]["INITDATA"])) == raw)
ck("the CVM's Init-Data points at the helper proxy", b"127.0.0.1:8081" in cvm)
ck("the workload pins kbs_cert and carries the agent policy and label", "kbs_cert" in mine["data"]["cdh.toml"] and mine["data"]["policy.rego"].startswith("package agent_policy") and mine["metadata"]["labels"]["coco.io/type"] == "initdata")
ck("the resource policy binds the TDX-padded Init-Data digest", hashlib.sha256(raw).hexdigest() + "0" * 32 in open(f"{t}/state/tree/storage/kbs/resource-policy.rego").read())
for n, v in {"rtmr_1": ["aa11"], "rtmr_2": ["bb22"], "mr_td": ["cc33"], "xfam": ["dd44"], "tdvfkernel": ["ee55"], "tdvfkernelparams": ["ff66"]}.items():
    e = json.load(open(f"{t}/state/tree/storage/reference_value/{n}"))
    ck(f"RVPS entry {n}", e["name"] == n and e["value"] == v and "expiration" in e)
c = json.load(open(f"{t}/state/tree/dcap/platform_collaterals.json"))["collaterals"]
ck("the collateral is trimmed to this FMSPC and the verifier's keys", [e["fmspc"] for e in c["tcbinfos"]] == ["B0C06F000000"] and {"pckcacrl", "qeidentity_early", "tdqeidentity_early", "certificates", "rootcacrl", "rootcacrl_cdp"} <= set(c) and not {"qveidentity_early", "pck_certs", "version"} & set(c))
ck("kbs.toml points the verifier at the sealed collateral", 'collateral_service = "file:///trustee/config/dcap/platform_collaterals.json"' in open(f"{t}/state/tree/kbs.toml").read())
sealed = open(f"{t}/state/cargo/bundle.age", "rb").read()
ck("the published bundle is the sealed one", open(f"{t}/store/bundle.age", "rb").read() == sealed)
ck("the bundle ConfigMap stores those bytes", base64.b64decode(cms["trustee-sealed-bundle"]["binaryData"]["bundle.age"]) == sealed)
ck("the gate certificate is the published one", open(f"{t}/store/tls.crt", "rb").read() == open(f"{t}/state/cargo/tls.crt", "rb").read())
meta = dict(l.split() for l in open(f"{t}/state/cargo/generation").read().splitlines())
# Three keys now: R03 adds the ceremony manifest (its recipient) to the identity.
ck("the generation metadata records the inputs, ceremony, bundle, both Init-Data digests and the certificate", meta["bundle"] == hashlib.sha256(sealed).hexdigest() and len(meta["inputs"]) == 64 and not set(meta["inputs"]) - set("0123456789abcdef") and meta["ceremony"] == hashlib.sha256(open(f"{t}/state/ceremony/ceremony.json", "rb").read()).hexdigest() and meta["cvm_init"] == hashlib.sha256(open(f"{t}/state/cvm-init.toml", "rb").read()).hexdigest() and meta["work_init"] == hashlib.sha256(open(f"{t}/state/work-init.toml", "rb").read()).hexdigest() and meta["cert"] == hashlib.sha256(open(f"{t}/state/cargo/tls.crt", "rb").read()).hexdigest() and len(meta) == 6)
PY
then ok "the sealed material is self-consistent"; else bad "the sealed material is self-consistent"; fi
if grep -qx "stored hello-bootstrap/trustee-bootstrap-kbs-cert" "$FAKE_OC_LOG" && ! grep -qx "stored trustee-bootstrap/trustee-bootstrap-kbs-cert" "$FAKE_OC_LOG"; then ok "the gate certificate is published only into the workload namespace"; else bad "the gate certificate namespace"; fi
if grep -q "delete configmap" "$FAKE_OC_LOG"; then bad "publication deleted the previous ConfigMap"; else ok "publication does not delete first"; fi
if grep -q "apply --server-side=true --force-conflicts=true -f -" "$FAKE_OC_LOG" && ! grep -qx "oc apply -f -" "$FAKE_OC_LOG"; then ok "publication is server-side, so nothing lands in last-applied-configuration"; else bad "publication is not server-side"; fi

b0=$(sha256sum "$STATE/cargo/bundle.age" | cut -d' ' -f1)
if "$SCRIPT" >"$L" 2>&1 && [ "$b0" = "$(sha256sum "$STATE/cargo/bundle.age" | cut -d' ' -f1)" ] && [ "$(grep -c '^seal ' "$FAKE_TB_LOG")" = 1 ]; then ok "re-running is idempotent and re-seals nothing"; else bad "re-run re-sealed or failed"; fi

run_bad "FMSPC is required" FMSPC=; say "set FMSPC" "the failure names FMSPC"
run_ok "the collateral falls back to the pattern's Secret" COLLATERAL_FILE=; say "collateral: from Secret tdx-collateral/trustee-operator-system" "the Secret fallback is logged"
mkdir -p "$TMP/home/.coco-pattern/dcap-offline"; cp "$TMP/collateral.json" "$TMP/home/.coco-pattern/dcap-offline/platform_collaterals.json"
run_ok "the locally collected collateral is preferred" COLLATERAL_FILE=; say "collateral: from $TMP/home/.coco-pattern/dcap-offline/platform_collaterals.json" "the local file is the source"
rm -rf "$TMP/home/.coco-pattern"
run_bad "materialising without collateral fails loudly" COLLATERAL_FILE= FAKE_COLLATERAL="$TMP/none"
if grep -q "collect-dcap-collateral" "$L" && grep -q "tdx-collateral" "$L"; then ok "the failure names both sources and the collection command"; else bad "the no-collateral failure is not actionable"; fi
w0=$(sha256sum "$STATE/work-init.toml" | cut -d' ' -f1)
run_bad "a changed input fails loudly" SECRET_VALUE=shh-2; say "RESEAL=1" "the failure names RESEAL=1"
if [ "$w0" = "$(sha256sum "$STATE/work-init.toml" | cut -d' ' -f1)" ]; then ok "a failed run leaves the committed local inputs alone"; else bad "a failed run overwrote the local inputs"; fi
cp "$STATE/cargo/bundle.age" "$TMP/bundle.keep"; printf 'x' >>"$STATE/cargo/bundle.age"
run_bad "a tampered bundle is not reused"; say "RESEAL=1" "the tampered bundle failure names RESEAL=1"
cp "$TMP/bundle.keep" "$STATE/cargo/bundle.age"
cp -a "$STATE" "$TMP/state-noshare"; rm "$TMP/state-noshare/ceremony/bob.share"
run_bad "an incomplete ceremony fails loudly" STATE="$TMP/state-noshare"
if grep -q "move .* aside" "$L" && [ -f "$TMP/state-noshare/ceremony/alice.share" ]; then ok "the failure says to move the ceremony aside and keeps the shares"; else bad "the ceremony failure is not actionable"; fi
cp -a "$STATE" "$TMP/state-threshold"; sed -i 's/"threshold":2/"threshold":3/' "$TMP/state-threshold/ceremony/ceremony.json"
run_bad "a threshold mismatch fails loudly" STATE="$TMP/state-threshold"; say "not 2-of-2" "the threshold failure names the fixed roster"

# R17: a prior 2-of-3 and shares from another key both pass a file-existence
# check; neither may be pinned or sealed against.
cp -a "$STATE" "$TMP/state-roster"
python3 -c 'import json,sys; p=sys.argv[1]; m=json.load(open(p)); m["shares"].append({"index":3,"holder":"carol","commitment":"sha256:c3"}); json.dump(m,open(p,"w"))' "$TMP/state-roster/ceremony/ceremony.json"
run_bad "a ceremony with a third holder fails loudly" STATE="$TMP/state-roster"; say "not exactly 2" "the roster failure names the share count"
cp -a "$STATE" "$TMP/state-keyid"
python3 -c 'import json,sys; p=sys.argv[1]; s=json.load(open(p)); s["key_id"]="other"; json.dump(s,open(p,"w"))' "$TMP/state-keyid/ceremony/bob.share"
run_bad "a share from another key fails loudly" STATE="$TMP/state-keyid"; say "names key other" "the share/manifest key mismatch is named"
# R03: a ceremony moved aside and re-split is a different recipient; reusing the
# old ciphertext would publish a bundle the new shares cannot decrypt.
cp -a "$STATE" "$TMP/state-ceremony"
python3 -c 'import json,sys
d=sys.argv[1]; m=json.load(open(d+"/ceremony.json")); m.update({"key_id":"f00d","recipient":"age1new"}); json.dump(m,open(d+"/ceremony.json","w"))
for i,h in enumerate(("alice","bob"),1):
    s=json.load(open(f"{d}/{h}.share")); s.update({"key_id":"f00d","index":i}); json.dump(s,open(f"{d}/{h}.share","w"))' "$TMP/state-ceremony/ceremony"
run_bad "a different ceremony cannot reuse the old ciphertext" STATE="$TMP/state-ceremony"
say "the ceremony manifest changed" "the ceremony change names the cause"; say "RESEAL=1" "the ceremony change names RESEAL=1"
# R04: with PURGE_PLAINTEXT=1 a generation that failed leaves no plaintext, but a
# failed publication keeps the tree the cluster still needs.
run_bad "a generation that fails before committing fails loudly" STATE="$TMP/state-fail" SECRET_VALUE= PURGE_PLAINTEXT=1
if [ ! -d "$TMP/state-fail/tree" ]; then ok "a failed generation purges the plaintext it created"; else bad "a failed generation left its plaintext"; fi
b_stored=$(stored_bundle)
run_bad "an oversized bundle fails loudly" STATE="$TMP/state-big" FAKE_SEAL_BYTES=700001 PURGE_PLAINTEXT=1
say 700000 "the failure names the ConfigMap limit"
if [ -d "$TMP/state-big/tree" ]; then ok "the purge waits for a successful publish"; else bad "the purge ran before publishing"; fi
if [ "$b_stored" = "$(stored_bundle)" ]; then ok "a rejected publication leaves the stored bundle intact"; else bad "a rejected publication touched the store"; fi
run_bad "a certificate for another host is not reused" KBS_HOST=other.svc.cluster.local; say "ROTATE_TLS=1" "the PKI failure names ROTATE_TLS=1"
if KBS_HOST=other.svc.cluster.local ROTATE_TLS=1 RESEAL=1 "$SCRIPT" >"$L" 2>&1 && openssl x509 -in "$STATE/tree/tls.crt" -noout -ext subjectAltName | grep -q "other.svc.cluster.local"; then ok "ROTATE_TLS=1 reissues the certificate for the requested host"; else bad "ROTATE_TLS=1 did not reissue"; fi

# R18: the cluster rejects the bundle publication; the bytes it already holds
# must survive untouched.
b_cur=$(stored_bundle)
run_bad "a publication the cluster rejects fails loudly" KBS_HOST=other.svc.cluster.local FAKE_REJECT_APPLY=trustee-sealed-bundle
if [ "$b_cur" = "$(stored_bundle)" ]; then ok "a rejected publication leaves the previous stored bundle"; else bad "a rejected publication touched the store"; fi

if KBS_HOST=other.svc.cluster.local PURGE_PLAINTEXT=1 "$SCRIPT" >"$L" 2>&1 && [ ! -d "$STATE/tree" ] && [ -f "$STATE/cargo/bundle.age" ] && [ -f "$STATE/work-init.toml" ]; then ok "PURGE_PLAINTEXT=1 purges after publishing, on reuse too"; else bad "the purge path"; fi
# R04: the purged generation is the one the cluster names. Republish it
# unchanged: no tree, no PKI, no re-seal, and no SECRET_VALUE or FMSPC needed.
seals=$(grep -c '^seal ' "$FAKE_TB_LOG"); b_purged=$(stored_bundle)
run_ok "a purged generation is republished unchanged" KBS_HOST=other.svc.cluster.local SECRET_VALUE= FMSPC=
say "publish-only" "the rerun says it is publishing the committed generation"
if [ ! -d "$STATE/tree" ] && [ "$seals" = "$(grep -c '^seal ' "$FAKE_TB_LOG")" ] && [ "$b_purged" = "$(stored_bundle)" ]; then ok "the post-purge rerun needed no tree, PKI or re-seal"; else bad "the post-purge rerun regenerated or republished"; fi
if [ "$fail" -eq 0 ]; then echo "all materialise.sh tests passed"; else echo FAILED; exit 1; fi
