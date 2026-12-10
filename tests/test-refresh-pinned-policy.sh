#!/usr/bin/env bash
# Mocked-oc unit test for scripts/refresh-pinned-policy.sh (Day-2
# verify-and-serve-refresh of the pinned image policy).
#
# SCOPE — the stage logic, six runs against a mock oc (argv parsed
# loosely; the real oc is never touched):
#   A. everything converged: Secret key == local generation, KBS serves
#      the Secret's bytes → PASS(stage A) + PASS(stage B), exit 0,
#      NO pod delete
#   B. stale serving: Secret == local, KBS serves the OLD snapshot →
#      pod delete recorded, replacement pod Ready, re-verified → PASS,
#      exit 0
#   C. missing Secret key (load-secrets never ran / ESO not synced) →
#      FAIL(stage A) with the remediation hint, exit 1, NO exec, NO
#      pod delete
#   D. stale serving that SURVIVES the restart (converter/importer
#      fault) → FAIL(stage B, after restart), exit 1
#   E. DEFAULT selector: no KBS_SELECTOR override — the v1.2.1 label
#      app=kbs must be what the oc invocation carries (the phase-5b
#      live regression: a stale default never matched a deployed KBS)
#   F. DEFAULT selector, no pod matches → FAIL(stage B) with the
#      tried selector and the KBS_SELECTOR override in the message,
#      exit 1, NO pod delete
#
# Usage: bash tests/test-refresh-pinned-policy.sh
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATTERN_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SCRIPT="${PATTERN_DIR}/scripts/refresh-pinned-policy.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $*"; FAIL=$((FAIL + 1)); }

mkdir -p "${WORK}/bin" "${WORK}/mock" "${WORK}/state"

# The expected policy bytes are the REAL generator's connected output
# (the refresh script regenerates exactly these).
env -u MIRROR_REGISTRY python3 "${PATTERN_DIR}/scripts/gen-pinned-policy.py" \
    >"${WORK}/expected.json" || { echo "FAIL: baseline generation failed"; exit 1; }
base64 -w0 "${WORK}/expected.json" >"${WORK}/secret.b64"
# a stale snapshot: the same JSON shape with one allow key missing
# (a revocation the vault already made but the running KBS never loaded)
python3 - "${WORK}/expected.json" "${WORK}/served-stale.json" <<'PYEOF' || exit 1
import json, sys
stale = json.load(open(sys.argv[1]))
keys = sorted(stale["transports"]["docker"])
assert len(keys) > 1, "fixture needs at least two allow keys"
del stale["transports"]["docker"][keys[0]]
open(sys.argv[2], "w").write(json.dumps(stale, indent=2) + "\n")
PYEOF
cp "${WORK}/expected.json" "${WORK}/served-fresh.json"

# ── the mock oc ──────────────────────────────────────────────────────
cat >"${WORK}/bin/oc" <<'MOCK_OC'
#!/usr/bin/env bash
# mocked oc: fixtures under $MOCK_DIR, a "rolled" state file flips the
# pod name and the served bytes (the pod delete "restarts" the KBS).
set -u
MOCK_DIR="${MOCK_DIR:?mock dir unset}"
state="${MOCK_DIR}/state"
cmd="${1:-}"; shift || true
case "$cmd" in
    get)
        case " $* " in
            *" secret "*)
                if [[ -f "${MOCK_DIR}/secret-missing" ]]; then
                    exit 0   # jsonpath for a missing key prints nothing
                fi
                cat "${MOCK_DIR}/secret.b64"
                exit 0;;
            *" pods "*)
                printf '%s\n' "$*" >"${MOCK_DIR}/get-pods-args"
                if [[ -f "${MOCK_DIR}/pods-none" ]]; then
                    exit 0   # selector matched nothing: jsonpath prints nothing
                fi
                if [[ -f "${state}/rolled" ]]; then
                    echo "kbs-pod-after-restart"
                else
                    echo "kbs-pod-original"
                fi
                exit 0;;
        esac
        echo "mock oc: unhandled get: $*" >&2
        exit 1;;
    exec)
        if [[ -f "${state}/rolled" && -f "${MOCK_DIR}/served-stays-stale" ]]; then
            cat "${MOCK_DIR}/served-stale.json"
        elif [[ -f "${state}/rolled" ]]; then
            cat "${MOCK_DIR}/expected.json"
        else
            cat "${MOCK_DIR}/served-${MOCK_SERVED:-stale}.json"
        fi
        exit 0;;
    delete)
        touch "${state}/rolled"
        exit 0;;
    wait)
        exit 0;;
esac
echo "mock oc: unhandled command: $cmd $*" >&2
exit 1
MOCK_OC
chmod +x "${WORK}/bin/oc"

# extra env (as KEY=VAL array entries) per scenario; MOCK_SERVED selects
# the pre-restart served fixture; scenarios that must not override the
# script's default selector simply omit KBS_SELECTOR from here
declare -a REFRESH_EXTRA=()
show() { # indent a scenario's captured output for failure reports
    local line
    while IFS= read -r line; do printf '    %s\n' "$line"; done <<<"$1"
}

run_refresh() { # runs the refresh script against the mock oc
    rm -f "${WORK}/state/rolled"
    env OC="${WORK}/bin/oc" MOCK_DIR="${WORK}" \
        TRUSTEE_NAMESPACE=mock-namespace \
        "${REFRESH_EXTRA[@]}" bash "${SCRIPT}"
}

# ── A. converged: PASS PASS, no restart ──────────────────────────────
rm -f "${WORK}/secret-missing" "${WORK}/served-stays-stale"
REFRESH_EXTRA=(KBS_SELECTOR=app=mock-kbs MOCK_SERVED=fresh)
out="$(run_refresh 2>&1)"; rc=$?
REFRESH_EXTRA=()
if [[ $rc -eq 0 ]] \
    && [[ $(grep -c '^PASS(' <<<"$out") -eq 2 ]] \
    && [[ $(grep -c '^FAIL(' <<<"$out") -eq 0 ]] \
    && [[ ! -f "${WORK}/state/rolled" ]]; then
    ok "A. converged run: both stages PASS, no pod restart"
else
    bad "A. converged run failed (rc=${rc})"
    show "$out"
fi

# ── B. stale serving: pod delete + re-verify PASS ────────────────────
rm -f "${WORK}/state/rolled"
REFRESH_EXTRA=(KBS_SELECTOR=app=mock-kbs)
out="$(run_refresh 2>&1)"; rc=$?
REFRESH_EXTRA=()
if [[ $rc -eq 0 ]] \
    && grep -q 'PASS(A)' <<<"$out" \
    && grep -q 'STALE(B)' <<<"$out" \
    && grep -q 'after the restart the KBS serves' <<<"$out" \
    && [[ $(grep -c '^FAIL(' <<<"$out") -eq 0 ]] \
    && [[ -f "${WORK}/state/rolled" ]]; then
    ok "B. stale serving: KBS pod deleted, re-verified PASS"
else
    bad "B. stale-serving recovery failed (rc=${rc})"
    show "$out"
fi

# ── C. missing Secret key: stage A fails with remediation, no restart ─
rm -f "${WORK}/state/rolled"
touch "${WORK}/secret-missing"
REFRESH_EXTRA=(KBS_SELECTOR=app=mock-kbs)
out="$(run_refresh 2>&1)"; rc=$?
REFRESH_EXTRA=()
if [[ $rc -ne 0 ]] \
    && grep -q 'FAIL(A)' <<<"$out" \
    && grep -q 'make load-secrets' <<<"$out" \
    && [[ ! -f "${WORK}/state/rolled" ]]; then
    ok "C. missing Secret key: stage A FAIL with remediation, exit 1"
else
    bad "C. missing-key run failed (rc=${rc})"
    show "$out"
fi
rm -f "${WORK}/secret-missing"

# ── D. stale serving surviving the restart: FAIL after re-verify ─────
rm -f "${WORK}/state/rolled"
touch "${WORK}/served-stays-stale"
REFRESH_EXTRA=(KBS_SELECTOR=app=mock-kbs)
out="$(run_refresh 2>&1)"; rc=$?
REFRESH_EXTRA=()
if [[ $rc -ne 0 ]] \
    && grep -q 'FAIL(B)' <<<"$out" \
    && grep -q 'still does not serve' <<<"$out" \
    && [[ -f "${WORK}/state/rolled" ]]; then
    ok "D. stale-after-restart: FAIL(stage B), exit 1, converter hint"
else
    bad "D. stale-survives-restart run failed (rc=${rc})"
    show "$out"
fi
rm -f "${WORK}/served-stays-stale"

# ── E. DEFAULT selector: the oc invocation must carry -l app=kbs ─────
# (phase-5b regression: the default once was app=trustee-deployment,
#  which matches no deployed trustee-operator v1.2.1 KBS pod; this is
#  the check that can never let a wrong default ship again)
rm -f "${WORK}/state/rolled" "${WORK}/get-pods-args" "${WORK}/pods-none"
REFRESH_EXTRA=(MOCK_SERVED=fresh)
out="$(run_refresh 2>&1)"; rc=$?
REFRESH_EXTRA=()
if [[ $rc -eq 0 ]] \
    && [[ $(grep -c '^PASS(' <<<"$out") -eq 2 ]] \
    && grep -q -- '-l app=kbs' "${WORK}/get-pods-args" 2>/dev/null \
    && ! grep -q 'mock-kbs' "${WORK}/get-pods-args" 2>/dev/null \
    && [[ ! -f "${WORK}/state/rolled" ]]; then
    ok "E. default selector: oc invoked with '-l app=kbs' (v1.2.1 label)"
else
    bad "E. default-selector run failed (rc=${rc})"
    show "$out"
    [[ -f "${WORK}/get-pods-args" ]] && show "$(cat "${WORK}/get-pods-args")"
fi

# ── F. DEFAULT selector, no pod matches: FAIL(B) naming the selector ─
rm -f "${WORK}/state/rolled" "${WORK}/get-pods-args"
touch "${WORK}/pods-none"
out="$(run_refresh 2>&1)"; rc=$?
if [[ $rc -ne 0 ]] \
    && grep -q "FAIL(B).*label 'app=kbs'" <<<"$out" \
    && grep -q 'KBS_SELECTOR=' <<<"$out" \
    && grep -q -- '--show-labels' <<<"$out" \
    && [[ ! -f "${WORK}/state/rolled" ]]; then
    ok "F. no pod matched: FAIL(B) names the tried selector + override hint"
else
    bad "F. no-pod-match run failed (rc=${rc})"
    show "$out"
fi
rm -f "${WORK}/pods-none"

echo ""
if [[ $FAIL -eq 0 ]]; then
    echo "refresh-pinned-policy TESTS: PASS (${PASS} checks, 0 failures)"
else
    echo "refresh-pinned-policy TESTS: FAIL (${FAIL} failures)"
    exit 1
fi
