#!/usr/bin/env bash
# Offline test for materialise.sh (fakes for oc and trustee-bootstrap, no
# cluster). Asserts what catches a silent failure: the Init-Data that reaches
# the ConfigMap decodes byte-identically to the TOML whose digest the
# resource policy binds (TDX-padded), the reference values land in the RVPS
# layout, the collateral is present, trimmed, and taken from the documented
# source, the published bundle is the sealed one, the secret never reaches
# stdout, and a changed input, an incomplete ceremony, a tampered bundle or
# an oversized bundle all fail loudly without damaging the last generation.
set -uo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT=$REPO/scripts/trustee-bootstrap-poc/materialise.sh
TMP=$(mktemp -d "${TMPDIR:-/tmp}/tb-test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT; fail=0
ok() { printf 'ok    %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fail=1; }
mkdir -p "$TMP/bin" "$TMP/tb-src/deploy/examples/trustee-config" "$TMP/state" "$TMP/store" "$TMP/home"
printf 'session_storage_type = "Memory"\n' >"$TMP/tb-src/deploy/examples/trustee-config/kbs.toml"
printf '%s\n' '{"rtmr_1": ["aa11"], "rtmr_2": ["bb22"], "mr_td": ["cc33"], "xfam": ["dd44"],
 "tdvfkernel": ["ee55"], "tdvfkernelparams": ["ff66"]}' >"$TMP/refvals.json"
cat >"$TMP/collateral.json" <<'EOF'
{"platforms": [], "collaterals": {"version": 4, "pck_certs": [], "qveidentity_early": {"x": 1},
 "tcbinfos": [{"fmspc": "B0C06F000000", "tdx_tcbinfo_early": {}}, {"fmspc": "00906F000000", "t": {}}],
 "pckcacrl": {"processorCrl": "ab", "platformCrl": "cd"}, "qeidentity_early": {"e": {}}, "tdqeidentity_early": {"e": {}},
 "rootcacrl": "ab", "rootcacrl_cdp": "http://x", "certificates": {"TCB-Info-Issuer-Chain": "%0A",
 "SGX-Enclave-Identity-Issuer-Chain": "%0A", "SGX-PCK-Certificate-Issuer-Chain": {"PROCESSOR": "%0A", "PLATFORM": "%0A"}}}}
EOF
cat >"$TMP/bin/trustee-bootstrap" <<'EOF'
#!/usr/bin/env bash
# Fake CLI: encodes the tree it is handed, so a wrong tree or a needless
# re-seal changes the bundle, and records every invocation.
set -euo pipefail
echo "$*" >>"$FAKE_TB_LOG"
args=$*
cmd=$1 out=; while [ $# -gt 0 ]; do case "$1" in --out-dir|--output) out=$2; shift;; esac; shift; done
[ -n "$out" ] || { echo "fake cli: no output argument" >&2; exit 2; }
case "$cmd" in
  ceremony)
    case "$args" in *"--threshold 2 --holders alice,bob"*) ;; *)
      echo "fake cli: unexpected ceremony args: $*" >&2; exit 2;; esac
    printf '%s\n' '{"version":1,"key_id":"00","threshold":2,"recipient":"age1t","shares":[{"index":1}]}' >"$out/ceremony.json"
    printf '{"index":1}\n' >"$out/alice.share"; printf '{"index":2}\n' >"$out/bob.share";;
  seal)
    tree=${args##* }
    [ -f "$tree/kbs.toml" ] || { echo "fake cli: no tree at $tree" >&2; exit 2; }
    { printf 'sealed:'; find "$tree" -type f -print0 | LC_ALL=C sort -z |
        xargs -0 sha256sum | sha256sum; } >"$out"
    [ -z "${FAKE_SEAL_BYTES:-}" ] || python3 -c 'import sys; sys.stdout.write("x" * int(sys.argv[1]))' "$FAKE_SEAL_BYTES" >>"$out";;
  *) echo "fake cli: unexpected command $cmd" >&2; exit 2;;
esac
EOF
cat >"$TMP/bin/oc" <<'EOF'
#!/usr/bin/env bash
# Fake oc that models the ConfigMaps it is asked to store, so the published
# bytes can be compared with the sealed ones.
set -euo pipefail
echo "oc $*" >>"$FAKE_OC_LOG"
case "$*" in
  whoami) echo system:admin; exit 0;;
  "get namespace "*) [ -f "$FAKE_OC_LOG.ns.$3" ]; exit;;
  "create namespace "*) : >"$FAKE_OC_LOG.ns.$3"; echo created; exit 0;;
  *"get secret tdx-collateral"*) base64 -w0 "$FAKE_COLLATERAL"; exit 0;;
  *"get configmap trustee-sealed-bundle -o json"*)
    python3 - "$FAKE_STORE/bundle.age" <<'PY'
import base64, json, sys
raw = open(sys.argv[1], "rb").read()
print(json.dumps({"apiVersion": "v1", "kind": "ConfigMap",
                  "metadata": {"name": "trustee-sealed-bundle", "namespace": "trustee-bootstrap"},
                  "binaryData": {"bundle.age": base64.b64encode(raw).decode()}}))
PY
    exit 0;;
  "apply -f -") input=$(cat)
    case "$input" in "{"*) printf '%s\n' "$input" >>"$FAKE_OC_CM";; esac
    echo applied; exit 0;;
esac
# create configmap NAME -n NS --from-file=KEY=PATH --dry-run=client -o yaml
[ "$1" = create ] && [ "$2" = configmap ] || { echo "fake oc: unexpected: $*" >&2; exit 2; }
name=$3; shift 3
ns= from=
while [ $# -gt 0 ]; do case "$1" in
  -n) ns=$2; shift 2;;
  --from-file=*) from=${1#--from-file=}; shift;;
  *) shift;;
esac; done
key=${from%%=*} path=${from#*=}
cp "$path" "$FAKE_STORE/$key"
echo "stored $ns/$name" >>"$FAKE_OC_LOG"
python3 - "$name" "$ns" "$key" "$path" <<'PY'
import base64, json, sys
name, ns, key, path = sys.argv[1:5]
print(json.dumps({"apiVersion": "v1", "kind": "ConfigMap",
                  "metadata": {"name": name, "namespace": ns},
                  "binaryData": {key: base64.b64encode(open(path, "rb").read()).decode()}}))
PY
EOF
chmod +x "$TMP/bin/trustee-bootstrap" "$TMP/bin/oc"
export PATH="$TMP/bin:$PATH" HOME=$TMP/home
export FAKE_OC_LOG=$TMP/oc.log FAKE_OC_CM=$TMP/oc.cm FAKE_STORE=$TMP/store FAKE_TB_LOG=$TMP/tb.log
export FAKE_COLLATERAL=$TMP/collateral.json
export STATE=$TMP/state TB=$TMP/bin/trustee-bootstrap TB_SRC=$TMP/tb-src REFVALUES_FILE=$TMP/refvals.json
export VALUES=$TMP/values.yaml SECRET_VALUE=shh-1
export COLLATERAL_FILE=$TMP/collateral.json FMSPC=B0C06F000000
: >"$FAKE_OC_LOG"; : >"$FAKE_OC_CM"; : >"$FAKE_TB_LOG"
cp "$REPO/charts/coco-supported/trustee-bootstrap/values.yaml" "$VALUES"

if out=$("$SCRIPT" 2>&1); then ok "materialise.sh exits 0"; else bad "materialise.sh exits 0"; printf '%s\n' "$out" | tail -5; fi
if python3 - "$TMP" <<'PY'
import base64, gzip, hashlib, json, sys, tomllib
tmp = sys.argv[1]
ck = lambda n, c: sys.exit(f"FAIL: {n}") if not c else None
raw = open(f"{tmp}/state/work-init.toml", "rb").read(); cvm = open(f"{tmp}/state/cvm-init.toml", "rb").read()
ck("both Init-Data TOMLs parse", tomllib.loads(raw.decode()) and tomllib.loads(cvm.decode()))
ck("the committed local inputs are not staged leftovers", not __import__("os").path.exists(f"{tmp}/state/.staging"))
text, docs, i = open(f"{tmp}/oc.cm").read(), [], 0
while i < len(text):
    while i < len(text) and text[i].isspace(): i += 1
    if i < len(text): obj, i = json.JSONDecoder().raw_decode(text, i); docs.append(obj)
cms = {d["metadata"]["name"]: d for d in docs if isinstance(d, dict) and d.get("kind") == "ConfigMap"}
ck("both Init-Data ConfigMaps created", {"initdata", "trustee-bootstrap-cvm-initdata"} <= set(cms))
mine = cms["initdata"]
ck("the ConfigMap's INITDATA decodes byte-identically to the TOML whose digest the policy binds",
   gzip.decompress(base64.b64decode(mine["data"]["INITDATA"])) == raw)
ck("the CVM's Init-Data points at the helper proxy", b"127.0.0.1:8081" in cvm)
ck("the workload pins kbs_cert and carries the agent policy and label",
   "kbs_cert" in mine["data"]["cdh.toml"] and mine["data"]["policy.rego"].startswith("package agent_policy")
   and mine["metadata"]["labels"]["coco.io/type"] == "initdata")
ck("the resource policy binds the TDX-padded Init-Data digest", hashlib.sha256(raw).hexdigest() + "0" * 32
   in open(f"{tmp}/state/tree/storage/kbs/resource-policy.rego").read())
for n, v in {"rtmr_1": ["aa11"], "rtmr_2": ["bb22"], "mr_td": ["cc33"], "xfam": ["dd44"],
 "tdvfkernel": ["ee55"], "tdvfkernelparams": ["ff66"]}.items():
    e = json.load(open(f"{tmp}/state/tree/storage/reference_value/{n}"))
    ck(f"RVPS entry {n}", e["name"] == n and e["value"] == v and "expiration" in e)
c = json.load(open(f"{tmp}/state/tree/dcap/platform_collaterals.json"))["collaterals"]
ck("the collateral is trimmed to this FMSPC and the verifier's keys",
   [e["fmspc"] for e in c["tcbinfos"]] == ["B0C06F000000"]
   and {"pckcacrl", "qeidentity_early", "tdqeidentity_early", "certificates", "rootcacrl", "rootcacrl_cdp"} <= set(c)
   and not {"qveidentity_early", "pck_certs", "version"} & set(c))
ck("kbs.toml points the verifier at the sealed collateral",
   'collateral_service = "file:///trustee/config/dcap/platform_collaterals.json"' in open(f"{tmp}/state/tree/kbs.toml").read())
sealed = open(f"{tmp}/state/cargo/bundle.age", "rb").read()
ck("the published bundle is the sealed one", open(f"{tmp}/store/bundle.age", "rb").read() == sealed)
ck("the bundle ConfigMap stores those bytes",
   base64.b64decode(cms["trustee-sealed-bundle"]["binaryData"]["bundle.age"]) == sealed)
ck("the gate certificate is the published one",
   open(f"{tmp}/store/tls.crt", "rb").read() == open(f"{tmp}/state/cargo/tls.crt", "rb").read())
meta = dict(l.split() for l in open(f"{tmp}/state/cargo/generation").read().splitlines())
ck("the generation metadata records the input fingerprint and the bundle digest",
   meta["bundle"] == hashlib.sha256(sealed).hexdigest() and len(meta["inputs"]) == 64
   and not set(meta["inputs"]) - set("0123456789abcdef") and len(meta) == 2)
PY
then ok "the sealed material is self-consistent"; else bad "the sealed material is self-consistent"; fi

case "$out" in *shh-1*) bad "the secret value was printed";; *) ok "the secret value never printed";; esac
if grep -q "collateral: from $TMP/collateral.json" <<<"$out"; then ok "the collateral source is logged"; else bad "the collateral source is not logged"; fi
if grep -qx "stored hello-bootstrap/trustee-bootstrap-kbs-cert" "$FAKE_OC_LOG" &&
   ! grep -qx "stored trustee-bootstrap/trustee-bootstrap-kbs-cert" "$FAKE_OC_LOG"; then
    ok "the gate certificate is published only into the workload namespace"; else bad "the gate certificate namespace"; fi
if grep -q "delete configmap" "$FAKE_OC_LOG"; then bad "publication deleted the previous ConfigMap"; else ok "publication does not delete first"; fi

b0=$(sha256sum "$STATE/cargo/bundle.age" | cut -d' ' -f1)
if "$SCRIPT" >/dev/null 2>&1 && [ "$b0" = "$(sha256sum "$STATE/cargo/bundle.age" | cut -d' ' -f1)" ] &&
    [ "$(grep -c '^seal ' "$FAKE_TB_LOG")" = 1 ]; then
    ok "re-running is idempotent and re-seals nothing"; else bad "re-run re-sealed or failed"; fi

if FMSPC='' "$SCRIPT" >"$TMP/fmspc.log" 2>&1; then bad "FMSPC was not required"; else ok "FMSPC is required"; fi
if grep -q "set FMSPC" "$TMP/fmspc.log"; then ok "the failure names FMSPC"; else bad "the failure does not name FMSPC"; fi

if COLLATERAL_FILE='' "$SCRIPT" >"$TMP/secret-col.log" 2>&1 &&
    grep -q "collateral: from Secret tdx-collateral/trustee-operator-system" "$TMP/secret-col.log"; then
    ok "the collateral falls back to the pattern's Secret"; else bad "the collateral Secret fallback"; fi
mkdir -p "$TMP/home/.coco-pattern/dcap-offline"
cp "$TMP/collateral.json" "$TMP/home/.coco-pattern/dcap-offline/platform_collaterals.json"
if COLLATERAL_FILE='' "$SCRIPT" >"$TMP/local-col.log" 2>&1 &&
    grep -q "collateral: from $TMP/home/.coco-pattern/dcap-offline/platform_collaterals.json" "$TMP/local-col.log"; then
    ok "the locally collected collateral is preferred"; else bad "the local collateral file"; fi
rm -rf "$TMP/home/.coco-pattern"
if COLLATERAL_FILE='' FAKE_COLLATERAL=$TMP/none "$SCRIPT" >"$TMP/no-col.log" 2>&1; then
    bad "materialised without collateral"; else ok "materialising without collateral fails loudly"; fi
if grep -q "collect-dcap-collateral" "$TMP/no-col.log" && grep -q "tdx-collateral" "$TMP/no-col.log"; then
    ok "the failure names both sources and the collection command"; else bad "the no-collateral failure is not actionable"; fi

w0=$(sha256sum "$STATE/work-init.toml" | cut -d' ' -f1)
if SECRET_VALUE=shh-2 "$SCRIPT" >"$TMP/drift.log" 2>&1; then bad "a drifted input sealed silently"; else ok "a changed input fails loudly"; fi
if grep -q "RESEAL=1" "$TMP/drift.log"; then ok "the failure names RESEAL=1"; else bad "the failure does not name RESEAL=1"; fi
if [ "$w0" = "$(sha256sum "$STATE/work-init.toml" | cut -d' ' -f1)" ]; then
    ok "a failed run leaves the committed local inputs alone"; else bad "a failed run overwrote the local inputs"; fi

cp "$STATE/cargo/bundle.age" "$TMP/bundle.keep"
printf 'x' >>"$STATE/cargo/bundle.age"
if "$SCRIPT" >"$TMP/tampered.log" 2>&1; then bad "a tampered bundle was reused"; else ok "a tampered bundle is not reused"; fi
if grep -q "RESEAL=1" "$TMP/tampered.log"; then ok "the tampered bundle failure names RESEAL=1"; else bad "the tampered bundle failure is silent"; fi
cp "$TMP/bundle.keep" "$STATE/cargo/bundle.age"

cp -a "$STATE" "$TMP/state-noshare"
rm "$TMP/state-noshare/ceremony/bob.share"
if STATE=$TMP/state-noshare "$SCRIPT" >"$TMP/ceremony.log" 2>&1; then bad "an incomplete ceremony was reused"; else ok "an incomplete ceremony fails loudly"; fi
if grep -q "move .* aside" "$TMP/ceremony.log" && [ -f "$TMP/state-noshare/ceremony/alice.share" ]; then
    ok "the failure says to move the ceremony aside and keeps the shares"; else bad "the ceremony failure is not actionable"; fi
cp -a "$STATE" "$TMP/state-threshold"
sed -i 's/"threshold":2/"threshold":3/' "$TMP/state-threshold/ceremony/ceremony.json"
if STATE=$TMP/state-threshold "$SCRIPT" >"$TMP/threshold.log" 2>&1; then bad "a 3-of-N ceremony was reused"; else ok "a threshold mismatch fails loudly"; fi
if grep -q "not 2-of-2" "$TMP/threshold.log"; then ok "the threshold failure names the fixed roster"; else bad "the threshold failure is silent"; fi

b_stored=$(sha256sum "$FAKE_STORE/bundle.age" | cut -d' ' -f1)
if STATE=$TMP/state-big FAKE_SEAL_BYTES=700001 PURGE_PLAINTEXT=1 "$SCRIPT" >"$TMP/big.log" 2>&1; then
    bad "an oversized bundle was published"; else ok "an oversized bundle fails loudly"; fi
if grep -q 700000 "$TMP/big.log"; then ok "the failure names the ConfigMap limit"; else bad "the size failure is not actionable"; fi
if [ -d "$TMP/state-big/tree" ]; then ok "the purge waits for a successful publish"; else bad "the purge ran before publishing"; fi
if [ "$b_stored" = "$(sha256sum "$FAKE_STORE/bundle.age" | cut -d' ' -f1)" ]; then
    ok "a rejected publication leaves the stored bundle intact"; else bad "a rejected publication touched the store"; fi

if KBS_HOST=other.svc.cluster.local "$SCRIPT" >"$TMP/host.log" 2>&1; then bad "a certificate for another host was reused"; else ok "a certificate for another host is not reused"; fi
if grep -q "ROTATE_TLS=1" "$TMP/host.log"; then ok "the PKI failure names ROTATE_TLS=1"; else bad "the PKI failure is not actionable"; fi
if KBS_HOST=other.svc.cluster.local ROTATE_TLS=1 RESEAL=1 "$SCRIPT" >"$TMP/rotate.log" 2>&1 &&
    openssl x509 -in "$STATE/tree/tls.crt" -noout -ext subjectAltName | grep -q "other.svc.cluster.local"; then
    ok "ROTATE_TLS=1 reissues the certificate for the requested host"; else bad "ROTATE_TLS=1 did not reissue"; fi

if KBS_HOST=other.svc.cluster.local PURGE_PLAINTEXT=1 "$SCRIPT" >"$TMP/purge.log" 2>&1 &&
    [ ! -d "$STATE/tree" ] && [ -f "$STATE/cargo/bundle.age" ] && [ -f "$STATE/work-init.toml" ]; then
    ok "PURGE_PLAINTEXT=1 purges after publishing, on reuse too"; else bad "the purge path"; fi

if [ "$fail" -eq 0 ]; then echo "all materialise.sh tests passed"; else echo FAILED; exit 1; fi
