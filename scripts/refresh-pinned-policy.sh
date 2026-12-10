#!/usr/bin/env bash
# refresh-pinned-policy — Day-2 verify-and-serve-refresh for the pinned
# image policy, the vault → ESO Secret → KBS chain's only unsignalled
# gap. See the readme section "Updating the pinned policy (Day 2 /
# upgrades)".
#
# WHY THIS TARGET EXISTS (verified against trustee-operator v1.2.1):
#   ESO refreshes the `security-policy` Secret, but the KBS copies its
#   secret resources into the serving repository ONCE, at pod start
#   (the operator's secret-converter). A policy update that changes no
#   watched ConfigMap rolls nothing: the KBS keeps serving the OLD
#   allow-list indefinitely, and no vault/ESO/ArgoCD/workload-health
#   signal distinguishes it (a revoked digest stays allowed until the
#   pod is recreated). Do NOT use `oc rollout restart` to force it:
#   the operator owns the Deployment template, strips the restart
#   annotation on its next reconcile and scales the new ReplicaSet back
#   to zero — the original pod keeps serving. The working restart is a
#   POD-LEVEL DELETE; the ReplicaSet recreates the pod and the converter
#   copies the current Secret.
#
# What this script does (every stage reports PASS/FAIL):
#   1. regenerates the expected policy locally, bound to the working
#      copy's values-global.yaml (airgap/mirror rules included — running
#      from the deploy branch is the natural context)
#   2. stage A: byte-compares the security-policy Secret key
#      `<flavour>` against the local generation — catches "make
#      gen-secrets/load-secrets was never run" and "ESO has not synced
#      yet" (never writes to vault itself)
#   3. stage B (read-only exec): byte-compares the policy the KBS pod
#      SERVES — the converted storage file — against the Secret
#   4. if stage B mismatches: deletes the KBS pod (operator recreates
#      it; see above for why not a rollout restart), waits for the
#      replacement to be Ready, and re-verifies stage B
#   5. reminds that each guest VM fetches the policy once, so the CoCo
#      workloads must be rolled to converge on the new allow-list
#
# Usage: make refresh-pinned-policy
#   (or scripts/refresh-pinned-policy.sh directly; OC=/path/to/oc,
#   TRUSTEE_NAMESPACE and KBS_SELECTOR override the defaults — mostly
#   for the mocked-oc unit test. KBS_SELECTOR defaults to app=kbs, the
#   label trustee-operator v1.2.1 puts on the KBS pods — note the pods
#   are NAMED trustee-deployment-*, which is not their label)
#
# Requires: oc (logged in), python3 with PyYAML. Files resolve relative
# to this script, so any CWD works (the runbook's repo-root assumption
# is satisfied from anywhere inside the checkout).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OC="${OC:-oc}"
TRUSTEE_NAMESPACE="${TRUSTEE_NAMESPACE:-trustee-operator-system}"
# trustee-operator v1.2.1 labels the KBS pods app=kbs (their NAMES are
# trustee-deployment-*; the label is not the name — verified live)
KBS_SELECTOR="${KBS_SELECTOR:-app=kbs}"
POLICY_SECRET="${POLICY_SECRET:-security-policy}"
# served path inside the KBS pod: the secret-converter flattens each
# `<secret>/<key>` resource into one file, encoding "/" as "\x2F"
SERVED_DIR='/opt/confidential-containers/storage/repository/default\x2F'
FLAVOUR_OVERRIDDEN="${REFRESH_FLAVOUR:-}"

if [[ -n "$FLAVOUR_OVERRIDDEN" ]]; then
    FLAVOUR="$FLAVOUR_OVERRIDDEN"
else
    FLAVOUR="$(python3 - "${SCRIPT_DIR}/../values-global.yaml" <<'PYEOF'
import sys, yaml
try:
    data = yaml.safe_load(open(sys.argv[1])) or {}
    flavour = (((data.get("global") or {}).get("coco") or {})
               .get("securityPolicyFlavour", "pinned"))
    print(flavour if isinstance(flavour, str) and flavour else "pinned")
except Exception:
    print("pinned")
PYEOF
    )"
fi
if [[ "$FLAVOUR" != "pinned" ]]; then
    echo "refresh-pinned-policy: note: global.coco.securityPolicyFlavour is" \
         "'${FLAVOUR}', not 'pinned' — refreshing that flavour's key"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

STAGE_PASSES=0
STAGE_FAILS=0
stage_pass() { echo "PASS($1): $2"; STAGE_PASSES=$((STAGE_PASSES + 1)); }
stage_fail() { echo "FAIL($1): $2" >&2; STAGE_FAILS=$((STAGE_FAILS + 1)); }

kbs_running_pod() { # prints the name of the Running KBS pod, or nothing
    "$OC" get pods -n "$TRUSTEE_NAMESPACE" -l "$KBS_SELECTOR" \
        -o 'jsonpath={.items[?(@.status.phase=="Running")].metadata.name}' \
        2>/dev/null || true
}

kbs_served_policy() { # $1 = pod; prints the served policy bytes
    "$OC" exec -n "$TRUSTEE_NAMESPACE" "$1" -- \
        cat "${SERVED_DIR}${POLICY_SECRET}\\x2F${FLAVOUR}" 2>/dev/null
}

wait_ready() { # waits until a KBS pod is Running and Ready
    local pod deadline
    deadline=$((SECONDS + 300))
    pod="$(kbs_running_pod)"
    while [[ -z "$pod" && $SECONDS -lt $deadline ]]; do
        sleep 5
        pod="$(kbs_running_pod)"
    done
    if [[ -z "$pod" ]]; then
        return 1
    fi
    "$OC" wait --for=condition=Ready "pod/${pod}" \
        -n "$TRUSTEE_NAMESPACE" --timeout=300s >/dev/null 2>&1
}

echo "── refreshing the '${FLAVOUR}' image policy in ${TRUSTEE_NAMESPACE}"

# 1. local generation: the same bytes gen-secrets would splice, bound to
#    the working copy's airgap/mirror configuration
if ! python3 "${SCRIPT_DIR}/gen-pinned-policy.py" >"${WORK}/expected.json"; then
    echo "FAIL(gen): local policy generation failed (see the errors above);" \
         "generation is bound to $SCRIPT_DIR/../values-global.yaml" >&2
    exit 1
fi

# 2. stage A: Secret key vs local generation
if "$OC" get secret "$POLICY_SECRET" -n "$TRUSTEE_NAMESPACE" \
    -o "jsonpath={.data.${FLAVOUR}}" 2>/dev/null | base64 -d \
    >"${WORK}/secret.json" && [[ -s "${WORK}/secret.json" ]]; then
    if cmp -s "${WORK}/secret.json" "${WORK}/expected.json"; then
        stage_pass A "the ${POLICY_SECRET} Secret key '${FLAVOUR}' matches the local generation"
    else
        stage_fail A "the ${POLICY_SECRET} Secret key '${FLAVOUR}' does NOT match the local generation"
        echo "  run 'make gen-secrets && make load-secrets', wait for the ESO" \
             "refresh (about 15s), then re-run 'make refresh-pinned-policy'" >&2
        exit 1
    fi
else
    stage_fail A "the ${POLICY_SECRET} Secret has no '${FLAVOUR}' key (or does not exist)"
    echo "  run 'make gen-secrets && make load-secrets', wait for the ESO" \
         "refresh (about 15s), then re-run 'make refresh-pinned-policy'" >&2
    exit 1
fi

# 3. stage B: served bytes vs the Secret
KBS_POD="$(kbs_running_pod)"
if [[ -z "$KBS_POD" ]]; then
    stage_fail B "no Running KBS pod found with label '${KBS_SELECTOR}'"
    echo "  check the labels the KBS pods actually carry (oc get pods" \
        "-n ${TRUSTEE_NAMESPACE} --show-labels) and re-run with the" \
        "matching selector: KBS_SELECTOR=<label> make refresh-pinned-policy" >&2
    exit 1
fi
if kbs_served_policy "$KBS_POD" >"${WORK}/served.json" \
    && cmp -s "${WORK}/served.json" "${WORK}/secret.json"; then
    stage_pass B "the KBS pod ${KBS_POD} serves the Secret's policy bytes"
    NEEDS_RESTART=0
else
    # not a failure yet: the point of this target is that this state has
    # no other signal — act on it and re-verify
    echo "STALE(B): the KBS pod ${KBS_POD} serves stale or missing" \
         "policy bytes — restarting"
    NEEDS_RESTART=1
fi

if [[ "$NEEDS_RESTART" -eq 1 ]]; then
    # 4. pod-level delete — the one restart idiom the operator does not
    #    revert (a rollout restart is stripped from its template and the
    #    new ReplicaSet scaled back down; see the header)
    echo "── restarting the KBS pod (pod-level delete; the operator recreates it)"
    "$OC" delete pod -n "$TRUSTEE_NAMESPACE" "$KBS_POD" >/dev/null
    "$OC" wait --for=delete "pod/${KBS_POD}" -n "$TRUSTEE_NAMESPACE" \
        --timeout=180s >/dev/null 2>&1 || true
    if ! wait_ready; then
        stage_fail B "the replacement KBS pod did not become Ready in time"
        echo "  the pod was deleted and kubelet/operator recreate it;" \
             "re-run 'make refresh-pinned-policy' once it is Running" >&2
        exit 1
    fi
    KBS_POD="$(kbs_running_pod)"
    echo "   replacement pod: ${KBS_POD}"
    if kbs_served_policy "$KBS_POD" >"${WORK}/served.json" \
        && cmp -s "${WORK}/served.json" "${WORK}/secret.json"; then
        stage_pass B "after the restart the KBS serves the Secret's policy bytes"
    else
        stage_fail B "the restarted KBS pod still does not serve the Secret's bytes"
        echo "  the Secret is correct but the converted storage file is not —" \
             "check the KBS pod logs (secret-converter) before proceeding" >&2
        exit 1
    fi
fi

# 5. convergence reminder: the policy is per-VM, fetched once
echo "── done (${STAGE_PASSES} PASS, ${STAGE_FAILS} FAIL). Each guest VM fetches"
echo "   the policy once, at its first image pull — roll the CoCo workloads to"
echo "   converge on the new allow-list, e.g.:"
echo "     oc delete pod -n hello-openshift --all"
exit 0
