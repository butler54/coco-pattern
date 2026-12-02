#!/usr/bin/env bash
# Offline test for materialise.sh (fakes for oc and trustee-bootstrap, no
# cluster). Asserts what catches a silent failure: the Init-Data that reaches
# the ConfigMap decodes byte-identically to the TOML whose digest the
# resource policy binds (TDX-padded), the reference values land in the RVPS
# layout, the collateral is present and trimmed, the secret never reaches
# stdout, and a changed input without RESEAL=1 fails loudly.
set -uo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT=$REPO/scripts/trustee-bootstrap-poc/materialise.sh
TMP=$(mktemp -d "${TMPDIR:-/tmp}/tb-test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT; fail=0
ok() { printf 'ok    %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fail=1; }
mkdir -p "$TMP/bin" "$TMP/tb-src/deploy/examples/trustee-config" "$TMP/state"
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
set -euo pipefail
cmd=$1; out=; while [ $# -gt 0 ]; do case "$1" in --out-dir|--output) out=$2;; esac; shift; done
case "$cmd" in
  ceremony)
    printf '%s\n' '{"version":1,"key_id":"00","threshold":2,"recipient":"age1t","shares":[{"index":1}]}' >"$out/ceremony.json"
    printf '{"index":1}\n' >"$out/alice.share"; printf '{"index":2}\n' >"$out/bob.share";;
  seal) printf 'sealed-tree' >"$out";;
esac
EOF
cat >"$TMP/bin/oc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "oc $*" >>"$FAKE_OC_LOG"
case "$*" in
  whoami) echo system:admin;;
  "get namespace "*) [ -f "$FAKE_OC_LOG.ns.$3" ];;
  "create namespace "*) : >"$FAKE_OC_LOG.ns.$3"; echo created;;
  *tdx-collateral*) base64 -w0 "$FAKE_COLLATERAL";;
  *--from-file=bundle.age=*) for a in "$@"; do [ "$a" = "${a#--from-file=bundle.age=}" ] ||
    printf '%s' "${a#--from-file=bundle.age=}" >"$FAKE_OC_LOG.bundle"; done;;
  apply*) cat >>"$FAKE_OC_CM"; echo applied;;
esac
exit 0
EOF
chmod +x "$TMP/bin/trustee-bootstrap" "$TMP/bin/oc"
export PATH="$TMP/bin:$PATH" FAKE_OC_LOG=$TMP/oc.log FAKE_OC_CM=$TMP/oc.cm FAKE_COLLATERAL=$TMP/collateral.json
export STATE=$TMP/state TB=$TMP/bin/trustee-bootstrap TB_SRC=$TMP/tb-src REFVALUES_FILE=$TMP/refvals.json
export VALUES=$TMP/values.yaml SECRET_VALUE=shh-1
: >"$FAKE_OC_LOG"; : >"$FAKE_OC_CM"
cp "$REPO/charts/coco-supported/trustee-bootstrap/values.yaml" "$VALUES"

if out=$("$SCRIPT" 2>&1); then ok "materialise.sh exits 0"; else bad "materialise.sh exits 0"; printf '%s\n' "$out" | tail -5; fi
if python3 - "$TMP" <<'PY'
import base64, gzip, hashlib, json, sys, tomllib
tmp = sys.argv[1]
ck = lambda n, c: sys.exit(f"FAIL: {n}") if not c else None
raw = open(f"{tmp}/state/work-init.toml", "rb").read(); cvm = open(f"{tmp}/state/cvm-init.toml", "rb").read()
ck("both Init-Data TOMLs parse", tomllib.loads(raw.decode()) and tomllib.loads(cvm.decode()))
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
ck("the bundle ConfigMap was created", "create configmap trustee-sealed-bundle" in open(f"{tmp}/oc.log").read())
PY
then ok "the sealed material is self-consistent"; else bad "the sealed material is self-consistent"; fi

case "$out" in *shh-1*) bad "the secret value was printed";; *) ok "the secret value never printed";; esac
b=$(sha256sum "$STATE/cargo/bundle.age" | cut -d' ' -f1)
if "$SCRIPT" >/dev/null 2>&1 && [ "$b" = "$(sha256sum "$STATE/cargo/bundle.age" | cut -d' ' -f1)" ]; then ok "re-running is idempotent"; else bad "re-run re-sealed or failed"; fi
if KBS_HOST=other.svc "$SCRIPT" >"$TMP/drift.log" 2>&1; then bad "a drifted input sealed silently"; else ok "a changed input fails loudly"; fi
if grep -q "RESEAL=1" "$TMP/drift.log"; then ok "the failure names RESEAL=1"; else bad "the failure does not name RESEAL=1"; fi
if [ "$fail" -eq 0 ]; then echo "all materialise.sh tests passed"; else echo FAILED; exit 1; fi
