#!/usr/bin/env bash
# Offline test for scripts/trustee-bootstrap-poc/materialise.sh.
#
# No cluster and no trustee-bootstrap binary: `oc` and `trustee-bootstrap` are
# fakes that record their arguments and write the files the script expects.
# What this proves is the part that is invisible at deploy time and expensive
# to get wrong on the cluster:
#
#   A. the Init-Data that reaches the ConfigMap is byte-identical to the TOML
#      whose digest the resource policy binds (if they differ, every
#      attestation is denied forever, with no error);
#   B. the resource policy binds the TDX form of that digest (sha256 padded to
#      MRCONFIGID's 48 bytes) and the AS policy is the one we mean to run;
#   C. reference values come from the pre-install collection and land in the
#      KBS RVPS layout;
#   D. the out-of-band ConfigMaps are the only ones created, in the right
#      namespaces, and the secret value never reaches stdout;
#   E. re-running is idempotent, and changing an input without RESEAL=1 fails
#      loudly instead of sealing a bundle that binds a stale digest;
#   F. the state is owner-only, a changed RESOURCE replaces the old one rather
#      than joining it, and PURGE_PLAINTEXT=1 destroys the plaintext tree.
set -uo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
SCRIPT=$REPO/scripts/trustee-bootstrap-poc/materialise.sh
TMP=$(mktemp -d "${TMPDIR:-/tmp}/tb-materialise-test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

fail=0
ok() { printf 'ok    %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fail=1; }
verdict() { # verdict <description> <status>
    if [ "$2" -eq 0 ]; then ok "$1"; else bad "$1"; fi
}

# --- fakes -----------------------------------------------------------------

mkdir -p "$TMP/bin" "$TMP/tb-src/deploy/examples/trustee-config" "$TMP/state"
cat >"$TMP/tb-src/deploy/examples/trustee-config/kbs.toml" <<'EOF'
session_storage_type = "Memory"
[http_server]
sockets = ["0.0.0.0:8080"]
insecure_http = false
private_key = "/trustee/config/tls.key"
certificate = "/trustee/config/tls.crt"
[admin]
authorization_mode = "AuthenticatedAuthorization"

[[admin.authentication.bearer_jwt.identity_providers]]
public_key_uri = "/trustee/config/admin.pub"

[[admin.authorization.regex_acl.acls]]
role = "admin"
allowed_endpoints = "^/kbs/v0/.+$"
[attestation_service]
type = "coco_as_builtin"
[storage_backend]
storage_type = "LocalFs"
[storage_backend.backends.local_fs]
dir_path = "/trustee/config/storage"
EOF

cat >"$TMP/bin/trustee-bootstrap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
arg() { # arg --name value... -> the value after --name
    local want=$1; shift
    while [ $# -gt 0 ]; do
        if [ "$1" = "$want" ]; then printf '%s' "$2"; return; fi
        shift
    done
}
case "${1:-}" in
  ceremony)
    out=$(arg --out-dir "$@")
    [ -n "$out" ] || { echo "no --out-dir" >&2; exit 2; }
    echo "key_id 00112233445566778899aabbccddeeff"
    echo "recipient age1test"
    printf '%s\n' '{"version":1,"key_id":"00112233445566778899aabbccddeeff","threshold":2,"recipient":"age1test","shares":[{"index":1,"holder":"alice","commitment":"sha256:00"}]}' >"$out/ceremony.json"
    printf '%s\n' '{"version":1,"index":1}' >"$out/alice.share"
    printf '%s\n' '{"version":1,"index":2}' >"$out/bob.share"
    ;;
  seal)
    out=$(arg --output "$@")
    [ -n "$out" ] || { echo "no --output" >&2; exit 2; }
    printf 'sealed-tree' >"$out"
    echo "deadbeef"
    ;;
  *) echo "unexpected trustee-bootstrap invocation: $*" >&2; exit 2;;
esac
EOF
chmod +x "$TMP/bin/trustee-bootstrap"

# oc: records every call, answers the reads the summary needs, and starts with
# no namespaces (so the script has to create them).
cat >"$TMP/bin/oc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
log=$FAKE_OC_LOG
echo "oc $*" >>"$log"
case "${1:-}" in
  whoami) echo "system:admin";;
  get)
    case "${2:-}" in
      node) echo "172.25.53.15";;
      service) echo "30890";;
      namespace) [ -f "$log.ns.${3:-}" ];;
      configmap)
        # binaryData.bundle.age, base64 of whatever --from-file published.
        base64 -w0 "$(cat "$log.bundle")";;
      *) exit 0;;
    esac;;
  delete) exit 0;;
  create)
    if [ "${2:-}" = "namespace" ]; then
        touch "$log.ns.$3"
        echo "namespace/$3 created"
        exit 0
    fi
    case "$*" in
      *trustee-sealed-bundle*)
        for a in "$@"; do case "$a" in --from-file=bundle.age=*) printf "%s" "${a##*=}" >"$log.bundle";; esac; done;;
    esac;;
  apply) cat >>"$log.cm"; echo "applied";;
esac
exit 0
EOF
chmod +x "$TMP/bin/oc"

cat >"$TMP/refvals.json" <<'EOF'
{"rtmr_1": ["aa11"], "rtmr_2": ["bb22"], "mr_td": ["cc33"], "xfam": ["dd44"]}
EOF

# --- run ------------------------------------------------------------------

export PATH="$TMP/bin:$PATH"
export FAKE_OC_LOG=$TMP/oc.log
: >"$FAKE_OC_LOG"
: >"$FAKE_OC_LOG.cm"
export STATE=$TMP/state
export TB=$TMP/bin/trustee-bootstrap
export TB_SRC=$TMP/tb-src
export REFVALUES_FILE=$TMP/refvals.json
export VALUES=$TMP/values.yaml
export SECRET_VALUE=shh-1
cp "$REPO/charts/coco-supported/trustee-bootstrap/values.yaml" "$VALUES"

repo_values_before=$(sha256sum "$REPO/charts/coco-supported/trustee-bootstrap/values.yaml")

out=$("$SCRIPT" 2>&1)
rc=$?
verdict "materialise.sh exits 0" "$rc"
if [ "$rc" -ne 0 ]; then printf '%s\n' "$out" | tail -20; fi

WORK_TOML=$STATE/work-init.toml
CVM_TOML=$STATE/cvm-init.toml

python3 -c 'import tomllib, sys; tomllib.load(open(sys.argv[1], "rb"))' "$WORK_TOML" 2>/dev/null
verdict "workload Init-Data parses as TOML" $?
python3 -c 'import tomllib, sys; tomllib.load(open(sys.argv[1], "rb"))' "$CVM_TOML" 2>/dev/null
verdict "CVM Init-Data parses as TOML" $?

# A. Init-Data byte identity ------------------------------------------------
python3 - "$WORK_TOML" "$FAKE_OC_LOG.cm" <<'PY'
import base64, gzip, json, sys
toml_path, cm_log = sys.argv[1], sys.argv[2]
raw = open(toml_path, "rb").read()
docs, decoder, text, i = [], json.JSONDecoder(), open(cm_log).read(), 0
while i < len(text):
    while i < len(text) and text[i] in " \t\r\n":
        i += 1
    if i >= len(text):
        break
    obj, i = decoder.raw_decode(text, i)
    docs.append(obj)
cms = {d["metadata"]["name"]: d for d in docs if isinstance(d, dict) and d.get("kind") == "ConfigMap"}
for name in ("trustee-bootstrap-cvm-initdata", "initdata"):
    if name not in cms:
        sys.exit(f"missing ConfigMap {name}")
mine = cms["initdata"]
if gzip.decompress(base64.b64decode(mine["data"]["INITDATA"])) != raw:
    sys.exit("INITDATA does not decode to the TOML whose digest was sealed")
cvm_raw = gzip.decompress(base64.b64decode(cms["trustee-bootstrap-cvm-initdata"]["data"]["INITDATA"]))
if b"127.0.0.1:8081" not in cvm_raw:
    sys.exit("the CVM's Init-Data does not point at the helper's proxy")
if "kbs_cert" not in mine["data"]["cdh.toml"]:
    sys.exit("the workload's cdh.toml does not pin kbs_cert")
if mine["metadata"]["labels"].get("coco.io/type") != "initdata":
    sys.exit("initdata ConfigMap lacks the coco.io/type=initdata label")
if not mine["data"]["policy.rego"].startswith("package agent_policy"):
    sys.exit("initdata ConfigMap carries no agent policy")
PY
verdict "INITDATA decodes byte-identically to the TOML that was hashed" $?

# B. policies ---------------------------------------------------------------
digest=$(sha256sum "$WORK_TOML" | cut -d' ' -f1)
padded="$digest$(python3 -c 'print("0"*32)')"
grep -q "$padded" "$STATE/tree/storage/kbs/resource-policy.rego"
verdict "resource policy binds the TDX-padded Init-Data digest" $?
cmp -s "$REPO/scripts/trustee-bootstrap-poc/as-policy.rego" \
    "$STATE/tree/storage/attestation_service_policy/default_cpu.rego"
verdict "AS policy sealed verbatim" $?
grep -q 'collateral_service' "$STATE/tree/kbs.toml"
verdict "TDX collateral source stated in kbs.toml" $?
grep -q 'tcb_status == "OutOfDate"' \
    "$STATE/tree/storage/attestation_service_policy/default_cpu.rego"
verdict "AS policy guards tcb_status explicitly" $?

# C. reference values -------------------------------------------------------
python3 - "$STATE/reference-values.json" "$STATE/tree/storage/reference_value" <<'PY'
import json, sys
rv, tree = sys.argv[1], sys.argv[2]
if json.load(open(rv)) != {"rtmr_1": ["aa11"], "rtmr_2": ["bb22"], "mr_td": ["cc33"], "xfam": ["dd44"]}:
    sys.exit("reference-values.json does not match the collected file")
for name, value in {"rtmr_1": ["aa11"], "rtmr_2": ["bb22"], "mr_td": ["cc33"], "xfam": ["dd44"]}.items():
    entry = json.load(open(f"{tree}/{name}"))
    if entry["name"] != name or entry["value"] != value or "expiration" not in entry:
        sys.exit(f"RVPS entry {name} is malformed")
PY
verdict "reference values in the KBS RVPS layout" $?

# D. what reached the cluster ----------------------------------------------
for cm in trustee-ceremony-manifest trustee-sealed-bundle trustee-bootstrap-kbs-cert; do
    grep -q "configmap $cm" "$FAKE_OC_LOG"
    verdict "created ConfigMap $cm" $?
done
certs=$(grep -c 'configmap trustee-bootstrap-kbs-cert' "$FAKE_OC_LOG")
if [ "$certs" -eq 2 ]; then ok "certificate published to both namespaces"; else bad "certificate published $certs times, want 2"; fi
grep -q "create namespace trustee-bootstrap" "$FAKE_OC_LOG"
verdict "namespace trustee-bootstrap ensured" $?
grep -q "create namespace hello-bootstrap" "$FAKE_OC_LOG"
verdict "namespace hello-bootstrap ensured" $?
case "$out" in
    *"shh-1"*) bad "the secret value was printed";;
    *) ok "the secret value never printed";;
esac
grep -q 'ceremonyManifestSha256: "[0-9a-f]\{64\}"' "$VALUES"
verdict "manifest digest pinned in the chart values" $?
if [ -s "$STATE/cargo/bundle.age" ]; then ok "bundle written"; else bad "no bundle"; fi

# D2. the state is owner-only ----------------------------------------------
state_mode=$(stat -c '%a' "$STATE")
work_mode=$(stat -c '%a' "$STATE/work-init.toml")
if [ "$state_mode" = 700 ]; then ok "the state directory is 0700"; else bad "the state directory is $state_mode, want 700"; fi
if [ "$work_mode" = 600 ]; then ok "work-init.toml is 0600"; else bad "work-init.toml is $work_mode, want 600"; fi

# E. idempotency and drift --------------------------------------------------
before=$(sha256sum "$STATE/cargo/bundle.age" | cut -d' ' -f1)
"$SCRIPT" >/dev/null 2>&1
verdict "re-running is idempotent" $?
after=$(sha256sum "$STATE/cargo/bundle.age" | cut -d' ' -f1)
if [ "$before" = "$after" ]; then ok "bundle unchanged on re-run"; else bad "re-run re-sealed the bundle"; fi

KBS_HOST=other.svc "$SCRIPT" >"$TMP/drift.log" 2>&1
drift=$?
if [ "$drift" -ne 0 ] && grep -q "RESEAL=1" "$TMP/drift.log"; then
    ok "changed Init-Data without RESEAL=1 fails loudly"
else
    bad "changed Init-Data was not detected"
fi
KBS_HOST=other.svc RESEAL=1 "$SCRIPT" >/dev/null 2>&1
verdict "RESEAL=1 re-seals" $?

# G. the repository is untouched --------------------------------------------
repo_values_after=$(sha256sum "$REPO/charts/coco-supported/trustee-bootstrap/values.yaml")
if [ "$repo_values_before" = "$repo_values_after" ]; then
    ok "the repository's chart values are untouched"
else
    bad "the script wrote into the repository's chart values (VALUES override ignored)"
fi

# F. the Red Hat image variant ----------------------------------------------
ADMIN_MODE=DenyAll KBS_HOST=rh.svc RESEAL=1 "$SCRIPT" >/dev/null 2>&1
verdict "the Red Hat variant seals" $?
grep -q 'authorization_mode = "DenyAll"' "$STATE/tree/kbs.toml"
verdict "DenyAll written as the admin mode" $?
if grep -q 'bearer_jwt' "$STATE/tree/kbs.toml"; then
    bad "the DenyAll tree still carries an admin authentication block"
else
    ok "DenyAll tree carries no admin authentication block"
fi

# H. a changed RESOURCE replaces the old one --------------------------------
RESOURCE=other/run/bootstrap RESEAL=1 "$SCRIPT" >/dev/null 2>&1
verdict "changing RESOURCE re-seals" $?
resources=$(find "$STATE/tree/storage/repository" -type f | wc -l)
if [ "$resources" -eq 1 ]; then
    ok "the tree carries exactly one resource"
else
    bad "the tree carries $resources resources, want 1"
fi
if [ -f "$STATE/tree/storage/repository/other\\x2Frun\\x2Fbootstrap" ]; then
    ok "the current resource is the one sealed"
else
    bad "the sealed resource is not the current one"
fi

# I. PURGE_PLAINTEXT destroys the plaintext tree ----------------------------
PURGE_PLAINTEXT=1 RESEAL=1 "$SCRIPT" >"$TMP/purge.log" 2>&1
verdict "PURGE_PLAINTEXT=1 seals and exits 0" $?
if [ -e "$STATE/tree" ]; then
    bad "the plaintext tree survived PURGE_PLAINTEXT=1"
else
    ok "PURGE_PLAINTEXT=1 removed the plaintext tree"
fi
if [ -s "$STATE/cargo/bundle.age" ]; then
    ok "the sealed bundle survives the purge"
else
    bad "no bundle after the purge"
fi
grep -q "purged: $STATE/tree" "$TMP/purge.log"
verdict "the purge names what it removed" $?

# I. the Trustee image is a value, not a code edit --------------------------
KBS_IMAGE=registry.example.test/trustee@sha256:abc123 RESEAL=1 "$SCRIPT" >/dev/null 2>&1
verdict "a run with KBS_IMAGE exits 0" $?
grep -q "^kbsImage: registry.example.test/trustee@sha256:abc123$" "$VALUES"
verdict "KBS_IMAGE pinned in the chart values" $?

# H. purge also applies when the bundle is reused ---------------------------
RESEAL=1 "$SCRIPT" >/dev/null 2>&1   # a fresh tree and bundle
if [ -d "$STATE/tree" ]; then ok "tree present before the reuse purge"; else bad "no tree to purge"; fi
PURGE_PLAINTEXT=1 "$SCRIPT" >"$TMP/purge-reuse.log" 2>&1
verdict "a reuse run with PURGE_PLAINTEXT=1 exits 0" $?
if [ ! -d "$STATE/tree" ]; then ok "reuse path purged the plaintext tree"; else bad "reuse path left the plaintext tree"; fi
grep -q "reusing" "$TMP/purge-reuse.log"
verdict "the reuse path really reused the bundle" $?

echo
if [ "$fail" -ne 0 ]; then
    echo "FAILED"
    exit 1
fi
echo "all materialise.sh tests passed"
