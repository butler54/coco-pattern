# trustee-bootstrap POC

A second Trustee for the pattern, **inside a CoCo pod** — the Trustee CVM in
`trustee-bootstrap` (NodePort 30890 helper relay, KBS on 8080) — locked until
both operators (`alice`, `bob`) have appraised it, plus `hello-bootstrap`, whose
gate Job blocks its wave until the CVM answers. A proof of concept, not a
production unlock (review: `.planning/phases/30-trustee-bootstrap-poc/`); the
namespaces, ports, 8081 proxy and 2-of-2 roster are a **fixed contract**, not knobs.

## Before the first run

One-time, on the operator machine (no Go on the host), from this deployment
branch. Every block inherits `STATE`; `$STATE/bin` must exist before the bind.
```sh
export STATE=${STATE:-$HOME/trustee-bootstrap-poc}
mkdir -p "$STATE/bin"
git clone https://github.com/butler54/trustee-bootstrap "$STATE/trustee-bootstrap" &&
  git -C "$STATE/trustee-bootstrap" checkout 849b1127e7859ab2a55a88a3320156cda5d7db75
podman run --rm -v "$STATE/trustee-bootstrap:/src:Z" -v "$STATE/bin:/out:Z" -w /src docker.io/library/golang:1.26.4-alpine \
  sh -c 'CGO_ENABLED=0 go build -trimpath -o /out/trustee-bootstrap ./cmd/trustee-bootstrap'
```
Then the two collections; `materialise.sh` prefers a local collateral file
(`$COLLATERAL_FILE`, else the second one) over the pattern's `tdx-collateral`
Secret, so a fresh cluster works. `FMSPC` has no default and `materialise.sh`
requires it, so **export** it — this platform's PCK family: a `tcbinfos[].fmspc`
key in the collateral file, or the `FMSPC` field in any TDX quote.
```sh
export FMSPC=B0C06F000000                       # this platform's value, from above
make collect-firmware-refvals                    # ~/.coco-pattern/firmware-reference-values.json
make collect-dcap-collateral                     # ~/.coco-pattern/dcap-offline/platform_collaterals.json
```

## Deploy

Connected bare-metal TDX only: a mirrored cluster has no copy of these images and
a confined guest cannot pull them (the seeding problem,
`.planning/phases/30-trustee-bootstrap-poc/08-GUEST-IMAGE-SEEDING.md`), so `e2e.sh`
refuses a mirrored cluster and a non-`baremetal` topology before it starts.

The served value must be a **disposable canary, never a real secret**: the
workload serves it over an unauthenticated, cleartext HTTP Route. `read` alone
does not export it, and the child scripts need it, so type it and export it:
```sh
read -rs -p 'canary: ' SECRET_VALUE; echo
export SECRET_VALUE
```
One path from here: `e2e.sh` materialises, starts the install in the background
(it waits for the unlock), runs the ceremony and asserts the workload. The first
run stops at a gate: the digest the chart pins moved, so push it and re-run:
```sh
./scripts/trustee-bootstrap-poc/e2e.sh
git commit -am "chore(poc): pin ceremony manifest digest" && git push
./scripts/trustee-bootstrap-poc/e2e.sh   # materialise is a no-op now, then install, unlock, assert
```
`e2e.sh unlock` re-runs only the ceremony. It refuses if the CVM is already
serving: the ceremony cannot be replayed, so recreate the CVM first (see
Lifecycle). Never run it beside the full flow.

## Limits worth stating

The Init-Data digest binds the guest's *configuration* (AA/CDH settings and the
permissive Kata Agent policy — `CreateContainerRequest`/`PullImageRequest` are
allowed), not a container image, so a host can still substitute images for a
guest whose Init-Data was accepted; only the negative control (another Init-Data
is refused) was shown. A re-seal rewrites ConfigMaps, not the pod template:
```sh
RESEAL=1 ./scripts/trustee-bootstrap-poc/materialise.sh   # then push the digest
oc -n trustee-bootstrap rollout restart deployment/trustee-bootstrap-cvm
./scripts/trustee-bootstrap-poc/e2e.sh unlock
oc -n hello-bootstrap rollout restart deployment/hello-bootstrap
```
`unlock` only treats a pod created after the deployed bundle was written as
"this generation", and otherwise refuses rather than guessing, so it waits for the restarted CVM rather than
trusting the old one. Recollect reference values when firmware, kernel or Kata
changes; collateral and the 365-day certificates are snapshots needing a
refresh (a re-seal plus this rollout). "No egress" means **for collateral** only.
