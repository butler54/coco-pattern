#!/usr/bin/env bash
# Pinned-policy render gate — offline helm-render checks for the pinned
# default-deny image policy (no cluster, no network: chart-level renders
# of the local workload charts plus the policy generator itself).
# Conventions follow the retired scripts/verify/render-gate.sh (df8e936).
#
# SCOPE — only what the pinned-policy work can regress:
#   - every image a CoCo workload chart renders (connected AND airgap)
#     is an allow key of the generated pinned policy — byte-equal: the
#     image-rs match is exact reference equality
#   - hello-denied renders, carries the health-check exclusion + valid
#     initdata, inherits the 5.0 imagePullPolicy workaround (#176), and
#     its deliberately non-pinned reference is NOT allow-listed
#   - the gen-secrets marker splice: fail-closed block, idempotent,
#     mirror keys exactly when MIRROR_REGISTRY is set
#
# Usage: CLUSTER_VERSION=4.22|5.0 ./scripts/verify/pinned-policy-gate.sh
# (needs helm + python3 with PyYAML; MIRROR_ROOT overrides the mock
# mirror root — keep it a placeholder, this is a public repo)

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATTERN_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${PATTERN_DIR}"

CLUSTER_VERSION="${CLUSTER_VERSION:-4.22}"  # selects the #176 workaround shape
MIRROR_ROOT="${MIRROR_ROOT:-quay.example.com:443/mirror}"
WORKLOAD_CHARTS=(hello-openshift hello-failed kbs-access-curl kbs-access-sealed)
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAILS=0
pass() { echo "PASS: $*"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }

gen_policy() { # $1 = "" (connected) | mirror root; prints policy JSON
    if [[ -n "$1" ]]; then
        MIRROR_REGISTRY="$1" python3 scripts/gen-pinned-policy.py
    else
        python3 scripts/gen-pinned-policy.py
    fi
}

# helm render with stderr captured and replayed only on failure (a
# broken chart must not surface as a bare "render errored").
render() { # $1 = chart, remaining args = extra --set flags
    local errfile rc=0 out chart="$1"
    shift
    errfile="$(mktemp)"
    out=$(helm template gate "charts/coco-supported/${chart}" \
        --set global.coco.runtimeClassName=kata-cc \
        --set-string "global.clusterVersion=${CLUSTER_VERSION}" "$@" 2>"$errfile") || rc=$?
    if [[ $rc -ne 0 ]]; then
        echo "helm template failed (${chart}):" >&2
        sed 's/^/    /' "$errfile" >&2 || true
    fi
    rm -f "$errfile"
    [[ $rc -eq 0 ]] || return "$rc"
    printf '%s\n' "$out"
}

images_of() { # $1 = rendered manifest; unique image references, one per line
    grep -E '^[[:space:]]+image: ' <<<"$1" | sed 's/.*image: //' | sort -u
}

echo "── pinned policy (version ${CLUSTER_VERSION}, mirror ${MIRROR_ROOT})"

# ── Allow-key parity: rendered workload images ⊆ generated keys ──────
gen_policy "" > "${WORK}/policy.json" \
    || fail "generator failed without MIRROR_REGISTRY"
gen_policy "${MIRROR_ROOT}" > "${WORK}/policy-air.json" \
    || fail "generator failed with MIRROR_REGISTRY=${MIRROR_ROOT}"
for keys_file in policy policy-air; do
    mode=connected
    [[ "$keys_file" == policy-air ]] && mode=airgap
    python3 - "${WORK}/${keys_file}.json" > "${WORK}/${mode}.keys" <<'PYEOF'
import json, sys
text = open(sys.argv[1]).read()
policy = json.loads(text)
keys = policy["transports"]["docker"]
assert policy["default"] == [{"type": "reject"}], "default must be reject"
assert keys, "empty allow-list"
assert "'" not in text, "single quote in policy"
print("\n".join(keys))
PYEOF
    [[ -s "${WORK}/${mode}.keys" ]] \
        && pass "generator ${mode}: reject default, non-empty digest-only keys" \
        || fail "generator ${mode} output failed its own contract checks"
done

for mode in connected airgap; do
    sets=()
    [[ "$mode" == airgap ]] \
        && sets=(--set global.airgap=true --set-string "global.mirrorRegistry=${MIRROR_ROOT}")
    for chart in "${WORKLOAD_CHARTS[@]}"; do
        out="$(render "$chart" ${sets[@]+"${sets[@]}"})" \
            || { fail "$chart ${mode} render errored"; continue; }
        while IFS= read -r img; do
            if grep -qxF -- "$img" "${WORK}/${mode}.keys"; then
                pass "$chart $mode: allow key $img"
            else
                fail "$chart $mode: rendered image NOT in policy: $img"
            fi
        done < <(images_of "$out")
    done
done

# ── hello-denied: renders, annotated, never allow-listed ─────────────
DENIED="$(render hello-denied)" || fail "hello-denied connected render errored"
DENIED_AIR="$(render hello-denied --set global.airgap=true \
    --set-string "global.mirrorRegistry=${MIRROR_ROOT}")" \
    || fail "hello-denied airgap render errored"

grep -q 'argocd.argoproj.io/ignore-healthcheck: "true"' <<<"$DENIED" \
    && pass "hello-denied: health-check exclusion annotation" \
    || fail "hello-denied: missing ignore-healthcheck annotation"
grep -q 'coco.io/initdata-configmap: initdata$' <<<"$DENIED" \
    && pass "hello-denied: valid initdata (initdata-default)" \
    || fail "hello-denied: initdata annotation wrong/missing"
always="$(grep -c 'imagePullPolicy: Always' <<<"$DENIED" || true)"
if [[ "$CLUSTER_VERSION" == "5.0" ]]; then
    [[ "$always" -eq 1 ]] \
        && pass "hello-denied: imagePullPolicy Always on 5.0 (#176)" \
        || fail "hello-denied: expected imagePullPolicy Always on 5.0, got ${always}"
else
    [[ "$always" -eq 0 ]] \
        && pass "hello-denied: default pull policy on ${CLUSTER_VERSION}" \
        || fail "hello-denied: imagePullPolicy Always must not render on ${CLUSTER_VERSION}"
fi

# neither the connected nor the mirror-rewritten demo reference may
# appear in EITHER generated key set — the demo denial must survive in
# airgap mode too (the imageset carries the by-tag entry by design).
bad=0
while IFS= read -r img; do
    if grep -qxF -- "$img" "${WORK}/connected.keys" \
        || grep -qxF -- "$img" "${WORK}/mirror.keys"; then
        bad=1
        echo "    allow-listed: $img"
    fi
done < <(images_of "$DENIED"; images_of "$DENIED_AIR")
[[ $bad -eq 0 ]] \
    && pass "hello-denied: demo image deliberately NOT allow-listed (both modes)" \
    || fail "hello-denied: non-pinned demo image ended up in the policy"

# ── gen-secrets marker splice: fail-closed, idempotent, mirror-iff ───
echo "── pinned block splice (secrets)"
cp values-secret.yaml.template "${WORK}/vs-connected.yaml"
MIRROR_REGISTRY= python3 scripts/gen-pinned-policy.py \
    --splice "${WORK}/vs-connected.yaml" >/dev/null \
    && pass "splice runs against a first-run template copy" \
    || fail "splice against the template copy errored"
cp values-secret.yaml.template "${WORK}/vs-airgap.yaml"
MIRROR_REGISTRY="${MIRROR_ROOT}" python3 scripts/gen-pinned-policy.py \
    --splice "${WORK}/vs-airgap.yaml" >/dev/null \
    || fail "splice with MIRROR_REGISTRY errored"

splice_probe() { # $1 = file, $2 = label, $3 = yes|no (mirror keys expected)
    python3 - "$1" "$2" "$3" <<'PYEOF'
import json, sys, yaml
path, label, want_mirror = sys.argv[1], sys.argv[2], sys.argv[3] == "yes"
data = yaml.safe_load(open(path))
fields = [f for s in data["secrets"] if s["name"] == "securityPolicyConfig"
          for f in s["fields"]]
pinned = [f for f in fields if f["name"] == "pinned"]
assert len(pinned) == 1, f"{label}: pinned field missing"
value = pinned[0]["value"]
policy = json.loads(value)
assert policy["default"] == [{"type": "reject"}], f"{label}: default not reject"
keys = policy["transports"]["docker"]
assert keys, f"{label}: empty allow-list"
has_mirror = any(k.startswith("quay.example.com:443/mirror/") for k in keys)
assert has_mirror == want_mirror, f"{label}: mirror-keys presence wrong"
assert "'" not in value, f"{label}: single quote in policy"
PYEOF
}
splice_probe "${WORK}/vs-connected.yaml" connected-copy no \
    && pass "spliced block: pinned field, reject default, NO mirror keys (connected)" \
    || fail "spliced connected block malformed"
splice_probe "${WORK}/vs-airgap.yaml" airgap-copy yes \
    && pass "spliced block: mirror keys present with MIRROR_REGISTRY set" \
    || fail "spliced airgap block malformed"
# idempotency: re-splicing an already-spliced file is byte-identical
cp "${WORK}/vs-connected.yaml" "${WORK}/vs-again.yaml"
MIRROR_REGISTRY= python3 scripts/gen-pinned-policy.py \
    --splice "${WORK}/vs-again.yaml" >/dev/null
cmp -s "${WORK}/vs-again.yaml" "${WORK}/vs-connected.yaml" \
    && pass "splice idempotent: re-run is byte-identical" \
    || fail "splice re-run changed the values-secret file"

# ── Topology coverage: hello-denied app entry in every workload file ─
echo "── workload topologies (hello-denied app entry)"
python3 - <<'PYEOF' && pass "hello-denied app entry in all five workload topologies" \
    || fail "hello-denied app entry missing/malformed in a workload topology"
import yaml
files = ["values-baremetal.yaml", "values-baremetal-hub.yaml",
         "values-baremetal-spoke.yaml", "values-azure.yaml",
         "values-azure-spoke.yaml"]
for name in files:
    apps = yaml.safe_load(open(name))["clusterGroup"]["applications"]
    app = apps["hello-denied"]
    assert app["name"] == "hello-denied", name
    assert app["namespace"] == "hello-openshift", name
    assert app["project"] == "workloads", name
    assert app["path"] == "charts/coco-supported/hello-denied", name
    assert app["annotations"]["argocd.argoproj.io/sync-wave"] == "30", name
PYEOF

# ── verdict ──────────────────────────────────────────────────────────
echo ""
if [[ $FAILS -eq 0 ]]; then
    echo "PINNED-POLICY GATE (v${CLUSTER_VERSION}): PASS (${PASS} checks, 0 failures)"
else
    echo "PINNED-POLICY GATE (v${CLUSTER_VERSION}): FAIL (${FAILS} failures)"
    exit 1
fi
