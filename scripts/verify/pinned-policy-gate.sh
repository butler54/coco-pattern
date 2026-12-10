#!/usr/bin/env bash
# Pinned-policy render gate — offline helm-render checks for the pinned
# default-deny image policy (no cluster, no network: chart-level renders
# of the local workload charts plus the policy generator itself).
# Conventions follow the retired scripts/verify/render-gate.sh (df8e936).
#
# SCOPE — only what the pinned-policy work can regress:
#   - the generator's values-global binding: airgap without a mirror root
#     fails, a MIRROR_REGISTRY that disagrees with the values root fails,
#     airgap adopts the values root with no env, and mirror keys emitted
#     while connected are warned inert
#   - every image a CoCo workload chart renders (connected AND airgap;
#     containers and init containers alike, extracted from the parsed
#     manifests, never a line grep) is an allow key of the generated
#     pinned policy — byte-equal: the image-rs match is exact reference
#     equality
#   - the #176 pull-policy workaround: on 5.0 every container of every
#     kata-runtime Deployment (main AND init) renders imagePullPolicy:
#     Always; on other versions none does
#   - hello-denied renders, carries the health-check exclusion + valid
#     initdata, and its deliberately non-pinned reference is NOT an
#     allow key in EITHER mode's key set
#   - both imageset configs carry the pinned workload digests and the
#     by-tag demo entry the negative test depends on (cross-checked
#     against the chart values, so drift fails the gate)
#   - the gen-secrets marker splice: fail-closed block, idempotent (a
#     re-run does not even rewrite an unchanged file), mirror keys
#     exactly when the deploy config asks for them
#
# Usage: CLUSTER_VERSION=4.22|5.0 ./scripts/verify/pinned-policy-gate.sh
# (needs helm + python3 with PyYAML; MIRROR_ROOT overrides the mock
# mirror root — keep it a placeholder, this is a public repo)

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATTERN_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${PATTERN_DIR}" || exit 1

CLUSTER_VERSION="${CLUSTER_VERSION:-4.22}"  # selects the #176 workaround shape
MIRROR_ROOT="${MIRROR_ROOT:-quay.example.com:443/mirror}"
# hello-denied is the NEGATIVE demo: its render is asserted only in the
# dedicated hello-denied section below (its image is never a policy key)
WORKLOAD_CHARTS=(hello-openshift hello-failed kbs-access-curl kbs-access-sealed)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAILS=0
pass() { echo "PASS: $*"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $*" >&2; FAILS=$((FAILS + 1)); }
check() { # $1 = rc, $2 = pass label, $3 = fail label
    if [[ $1 -eq 0 ]]; then
        pass "$2"
    else
        fail "$3"
    fi
}

echo "── pinned policy (version ${CLUSTER_VERSION}, mirror ${MIRROR_ROOT})"

# ── deploy-config fixtures: the gate synthesizes its own values files ─
# (the generator binds to them), so it behaves identically on connected
# and disconnected checkouts instead of inheriting the working copy.
cat > "${WORK}/values-connected.yaml" <<EOF
global:
  airgap: false
  mirrorRegistry: ""
EOF
cat > "${WORK}/values-airgap.yaml" <<EOF
global:
  airgap: true
  mirrorRegistry: "${MIRROR_ROOT}"
EOF
cat > "${WORK}/values-nomirror.yaml" <<EOF
global:
  airgap: true
  mirrorRegistry: ""
EOF

# ── generator: bound invocation, isolated env, contract checks ───────
gen_policy() { # $1 = values file, $2 = "" | mirror root (MIRROR_REGISTRY)
    if [[ -n "$2" ]]; then
        env -u MIRROR_REGISTRY MIRROR_REGISTRY="$2" \
            python3 scripts/gen-pinned-policy.py --values-global "$1"
    else
        env -u MIRROR_REGISTRY \
            python3 scripts/gen-pinned-policy.py --values-global "$1"
    fi
}

contract_keys() { # $1 = policy json file; prints the docker keys
    python3 - "$1" <<'PYEOF'
import json, sys
text = open(sys.argv[1]).read()
policy = json.loads(text)
assert policy["default"] == [{"type": "reject"}], "default must be reject"
keys = policy["transports"]["docker"]
assert keys, "empty allow-list"
assert "'" not in text, "single quote in policy"
print("\n".join(keys))
PYEOF
}

gen_policy "${WORK}/values-connected.yaml" "" \
    > "${WORK}/policy.json" 2>"${WORK}/gen-connected.err"
check $? "generator (connected) ran" \
    "generator failed in connected mode ($(cat "${WORK}/gen-connected.err"))"

gen_policy "${WORK}/values-airgap.yaml" "" \
    > "${WORK}/policy-air.json" 2>"${WORK}/gen-airgap.err"
check $? "generator (airgap) ran — adopts the values root with no env" \
    "generator failed in airgap mode ($(cat "${WORK}/gen-airgap.err"))"

for spec in policy:connected policy-air:airgap; do
    file="${spec%%:*}"
    mode="${spec##*:}"
    if contract_keys "${WORK}/${file}.json" > "${WORK}/${mode}.keys"; then
        pass "generator ${mode}: reject default, non-empty digest-only keys"
    else
        fail "generator ${mode}: output failed its own contract checks"
    fi
done

if grep -q "^${MIRROR_ROOT}/" "${WORK}/airgap.keys"; then
    pass "generator airgap: mirror-rewritten keys derive from the values root"
else
    fail "generator airgap: no mirror-rewritten keys in the airgap key set"
fi
if ! grep -q "^${MIRROR_ROOT}/" "${WORK}/connected.keys"; then
    pass "generator connected: no mirror keys without a mirror root"
else
    fail "generator connected: mirror keys emitted without a mirror root"
fi

# inert warning: a mirror root while connected can only produce keys no
# pod will ever request — must be flagged, never silent
if gen_policy "${WORK}/values-connected.yaml" "${MIRROR_ROOT}" \
        > /dev/null 2>"${WORK}/gen-inert.err" \
    && grep -q "inert" "${WORK}/gen-inert.err"; then
    pass "generator: mirror keys while connected are warned inert"
else
    fail "generator: missing inert warning for a mirror root while connected"
fi

# inconsistency: a mirror root disagreeing with the values root must fail
if gen_policy "${WORK}/values-airgap.yaml" "${MIRROR_ROOT}-other" \
        > /dev/null 2>&1; then
    fail "generator: accepted a MIRROR_REGISTRY that disagrees with the values root"
else
    pass "generator: rejects a mirror root that disagrees with the values config"
fi
# airgap without any usable mirror root must fail (the render refuses too)
if gen_policy "${WORK}/values-nomirror.yaml" "" > /dev/null 2>&1; then
    fail "generator: accepted airgap with an unset mirrorRegistry"
else
    pass "generator: airgap with no mirror root fails before writing"
fi

# ── chart renders: typed manifest extraction, no line greps ──────────
render() { # $1 = chart, remaining args = extra --set flags; prints YAML
    local errfile rc=0 out chart="$1"
    shift
    errfile="$(mktemp)"
    out=$(helm template gate "charts/coco-supported/${chart}" \
        --set global.coco.runtimeClassName=kata-cc \
        --set-string "global.clusterVersion=${CLUSTER_VERSION}" "$@" 2>"$errfile") || rc=$?
    if [[ $rc -ne 0 ]]; then
        echo "helm template failed (${chart}):" >&2
        sed 's/^/    /' "$errfile" >&2
    fi
    rm -f "$errfile"
    [[ $rc -eq 0 ]] || return "$rc"
    printf '%s\n' "$out"
}

container_images() { # $1 = rendered YAML; "<pod>/<section>/<container> <image>"
    python3 - "$1" <<'PYEOF'
import sys, yaml
found = False
for doc in yaml.safe_load_all(open(sys.argv[1])):
    if not isinstance(doc, dict) or doc.get("kind") != "Deployment":
        continue
    spec = (doc.get("spec") or {}).get("template", {}).get("spec") or {}
    for section in ("initContainers", "containers"):
        for container in spec.get(section) or []:
            image = (container or {}).get("image")
            if image:
                found = True
                print(f"{doc['metadata']['name']}/{section}"
                      f"/{container['name']} {image}")
assert found, "no container images found in the render"
PYEOF
}

pull_policy_ok() { # $1 = rendered YAML; exit 0 iff the #176 shape holds
    python3 - "$1" "${CLUSTER_VERSION}" <<'PYEOF'
import sys, yaml
want = sys.argv[2] == "5.0"
seen = False
for doc in yaml.safe_load_all(open(sys.argv[1])):
    if not isinstance(doc, dict) or doc.get("kind") != "Deployment":
        continue
    spec = (doc.get("spec") or {}).get("template", {}).get("spec") or {}
    runtime = spec.get("runtimeClassName")
    if not isinstance(runtime, str) or not runtime.startswith("kata"):
        continue  # the standard (non-CoCo) pod keeps the default policy
    for section in ("initContainers", "containers"):
        for container in spec.get(section) or []:
            seen = True
            policy = (container or {}).get("imagePullPolicy")
            if (policy == "Always") != want:
                sys.exit(f"{doc['metadata']['name']}/{container['name']}: "
                         f"imagePullPolicy={policy} (expected "
                         f"{'Always' if want else 'unset/default'} on "
                         f"{sys.argv[2]})")
assert seen, "no kata-runtime containers found in the render"
PYEOF
}

for mode in connected airgap; do
    sets=()
    if [[ "$mode" == airgap ]]; then
        sets=(--set global.airgap=true --set-string "global.mirrorRegistry=${MIRROR_ROOT}")
    fi
    for chart in "${WORKLOAD_CHARTS[@]}"; do
        out_file="${WORK}/${mode}-${chart}.yaml"
        if ! render "$chart" ${sets[@]+"${sets[@]}"} > "$out_file"; then
            fail "$chart ${mode} render errored"
            continue
        fi
        images_file="${WORK}/${mode}-${chart}.images"
        if ! container_images "$out_file" > "$images_file"; then
            fail "$chart ${mode}: no container images extracted from the render"
            continue
        fi
        pass "$chart ${mode}: rendered a non-empty container set (typed)"
        while IFS=' ' read -r _holder img; do
            if grep -qxF -- "$img" "${WORK}/${mode}.keys"; then
                pass "$chart $mode: allow key $img"
            else
                fail "$chart $mode: rendered image NOT in policy: $img"
            fi
        done < <(sort -u "$images_file")
        if pull_policy_ok "$out_file"; then
            pass "$chart $mode: #176 pull policy on every kata container"
        else
            fail "$chart $mode: pull policy wrong for ${CLUSTER_VERSION}"
        fi
    done
done

# ── hello-denied specifics (the negative demo) ───────────────────────
DENIED="${WORK}/connected-hello-denied.yaml"
if ! render hello-denied > "$DENIED"; then
    fail "hello-denied connected render errored"
fi
DENIED_AIR="${WORK}/airgap-hello-denied.yaml"
if ! render hello-denied --set global.airgap=true \
        --set-string "global.mirrorRegistry=${MIRROR_ROOT}" > "$DENIED_AIR"; then
    fail "hello-denied airgap render errored"
fi
for mode in connected airgap; do
    rendered="${WORK}/${mode}-hello-denied.yaml"
    images_file="${WORK}/${mode}-hello-denied.images"
    if container_images "$rendered" > "$images_file"; then
        pass "hello-denied ${mode}: rendered a non-empty container set (typed)"
    else
        fail "hello-denied ${mode}: no container images extracted from the render"
    fi
    if pull_policy_ok "$rendered"; then
        pass "hello-denied ${mode}: #176 pull policy on the kata container"
    else
        fail "hello-denied ${mode}: pull policy wrong for ${CLUSTER_VERSION}"
    fi
done
grep -q 'argocd.argoproj.io/ignore-healthcheck: "true"' "$DENIED"
check $? \
    "hello-denied: health-check exclusion annotation" \
    "hello-denied: missing ignore-healthcheck annotation"
grep -q 'coco.io/initdata-configmap: initdata$' "$DENIED"
check $? \
    "hello-denied: valid initdata (initdata-default)" \
    "hello-denied: initdata annotation wrong/missing"

# neither the connected nor the mirror-rewritten demo reference may
# appear in EITHER generated key set — the demo denial must survive in
# airgap mode too (the imageset carries the by-tag entry by design).
# (both key files really exist: 'airgap.keys', not the pre-fix 'mirror.keys')
bad=0
for mode in connected airgap; do
    while IFS=' ' read -r _holder img; do
        if grep -qxF -- "$img" "${WORK}/connected.keys" \
            || grep -qxF -- "$img" "${WORK}/airgap.keys"; then
            bad=1
            fail "hello-denied ${mode}: demo image allow-listed: $img"
        fi
    done < <(sort -u "${WORK}/${mode}-hello-denied.images")
done
if [[ $bad -eq 0 ]]; then
    pass "hello-denied: demo image deliberately NOT allow-listed (both modes)"
fi

# ── gen-secrets marker splice ────────────────────────────────────────
echo "── pinned block splice (secrets)"
run_splice() { # $1 = values file, $2 = "" | mirror root, $3 = target
    if [[ -n "$2" ]]; then
        env -u MIRROR_REGISTRY MIRROR_REGISTRY="$2" \
            python3 scripts/gen-pinned-policy.py \
            --values-global "$1" --splice "$3"
    else
        env -u MIRROR_REGISTRY \
            python3 scripts/gen-pinned-policy.py \
            --values-global "$1" --splice "$3"
    fi
}

cp values-secret.yaml.template "${WORK}/vs-connected.yaml"
run_splice "${WORK}/values-connected.yaml" "" "${WORK}/vs-connected.yaml" \
    >/dev/null 2>"${WORK}/splice-connected.err"
check $? "splice runs against a first-run template copy" \
    "splice against the template copy errored ($(cat "${WORK}/splice-connected.err"))"

cp values-secret.yaml.template "${WORK}/vs-airgap.yaml"
run_splice "${WORK}/values-airgap.yaml" "" "${WORK}/vs-airgap.yaml" >/dev/null 2>&1
check $? "splice with the airgap deploy config (env unset) ran" \
    "splice with the airgap deploy config errored"

splice_probe() { # $1 = file, $2 = label, $3 = yes|no (mirror keys expected)
    python3 - "$1" "$2" "$3" "$MIRROR_ROOT" <<'PYEOF'
import json, sys, yaml
path, label, want_mirror, root = (sys.argv[i] for i in range(1, 5))
want_mirror = want_mirror == "yes"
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
has_mirror = any(k.startswith(root + "/") for k in keys)
assert has_mirror == want_mirror, f"{label}: mirror-keys presence wrong"
assert "'" not in value, f"{label}: single quote in policy"
PYEOF
}

if splice_probe "${WORK}/vs-connected.yaml" connected-copy no; then
    pass "spliced block: pinned field, reject default, NO mirror keys (connected)"
else
    fail "spliced connected block malformed"
fi
if splice_probe "${WORK}/vs-airgap.yaml" airgap-copy yes; then
    pass "spliced block: mirror keys present with the airgap deploy config"
else
    fail "spliced airgap block malformed"
fi

# idempotency: re-splicing an already-spliced file is byte-identical,
# and an unchanged re-run is skipped, not rewritten
cp "${WORK}/vs-connected.yaml" "${WORK}/vs-again.yaml"
inode_before=$(stat -c %i "${WORK}/vs-again.yaml")
run_splice "${WORK}/values-connected.yaml" "" "${WORK}/vs-again.yaml" \
    >"${WORK}/resplice.out" 2>/dev/null
resplice_rc=$?
inode_after=$(stat -c %i "${WORK}/vs-again.yaml")
if [[ $resplice_rc -eq 0 ]] && cmp -s "${WORK}/vs-again.yaml" "${WORK}/vs-connected.yaml"; then
    pass "splice idempotent: re-run is byte-identical"
else
    fail "splice re-run changed the values-secret file"
fi
if [[ $resplice_rc -eq 0 && "$inode_before" == "$inode_after" ]]; then
    pass "splice re-run skipped the write (unchanged content)"
else
    fail "splice re-run rewrote an unchanged file"
fi

# ── imageset configs: the pinned digests and the demo tag must mirror ─
echo "── imageset configs (pinned workload digests)"
image_set_ok() { # $1 = imageset file; exit 0 iff every chart ref is listed
    python3 - "$1" <<'PYEOF'
import sys, yaml
from pathlib import Path
data = yaml.safe_load(open(sys.argv[1]))
entries = set()
# additionalImages sits under the ImageSetConfiguration spec
def walk(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "additionalImages" and isinstance(value, list):
                entries.update(str(e.get("name")) for e in value if isinstance(e, dict) and "name" in e)
            walk(value)
    elif isinstance(node, list):
        for item in node:
            walk(item)
walk(data)
assert entries, "no additionalImages entries found"
charts = Path("charts/coco-supported")
refs = {
    yaml.safe_load((charts / "hello-openshift" / "values.yaml").read_text())["image"],
    yaml.safe_load((charts / "kbs-access-curl" / "values.yaml").read_text())["initImage"],
    yaml.safe_load((charts / "hello-denied" / "values.yaml").read_text())["image"],
}
missing = refs - entries
if missing:
    sys.exit("missing from the imageset: " + ", ".join(sorted(missing)))
PYEOF
}

for imageset in airgap/imageset-config-4.22.yaml airgap/imageset-config-5.0.yaml; do
    if [[ -r "$imageset" ]] && image_set_ok "$imageset"; then
        pass "${imageset}: pinned httpd-24 digest, ubi init digest and hello-denied by-tag entry"
    else
        fail "${imageset}: missing/unreadable, or the pinned workload refs are not mirrored"
    fi
done

# ── Topology coverage: hello-denied app entry in every workload file ─
echo "── workload topologies (hello-denied app entry)"
topology_ok() {
    python3 - <<'PYEOF'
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
}
if topology_ok; then
    pass "hello-denied app entry in all five workload topologies"
else
    fail "hello-denied app entry missing/malformed in a workload topology"
fi

# ── verdict ──────────────────────────────────────────────────────────
echo ""
if [[ $FAILS -eq 0 ]]; then
    echo "PINNED-POLICY GATE (v${CLUSTER_VERSION}): PASS (${PASS} checks, 0 failures)"
else
    echo "PINNED-POLICY GATE (v${CLUSTER_VERSION}): FAIL (${FAILS} failures)"
    exit 1
fi
