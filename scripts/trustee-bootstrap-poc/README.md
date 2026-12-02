# trustee-bootstrap POC

A second Trustee for the pattern, **inside a CoCo pod** — the Trustee CVM in
`trustee-bootstrap` (NodePort 30890 helper relay, KBS on 8080) — locked until
both operators (`alice`, `bob`) have appraised it, plus `hello-bootstrap`, whose
gate Job blocks its wave until the CVM answers. A proof of concept, not a
production unlock (review: `.planning/phases/30-trustee-bootstrap-poc/`); the
namespaces, ports, 8081 proxy and 2-of-2 roster are a **fixed contract**, not knobs.

## Before the first run

One-time, on the operator machine (no Go on the host): build the CLI from the
commit the helper image is built from, into the path the scripts read — or clone
elsewhere and export `TB_SRC` (`materialise.sh` reads `$TB_SRC/deploy/…/kbs.toml`).
```sh
STATE=${STATE:-$HOME/trustee-bootstrap-poc}
git clone https://github.com/butler54/trustee-bootstrap "$STATE/trustee-bootstrap" &&
  git -C "$STATE/trustee-bootstrap" checkout 849b1127e7859ab2a55a88a3320156cda5d7db75
podman run --rm -v "$STATE/trustee-bootstrap:/src:Z" -v "$STATE/bin:/out:Z" -w /src docker.io/library/golang:1.26.4-alpine \
  sh -c 'CGO_ENABLED=0 go build -trimpath -o /out/trustee-bootstrap ./cmd/trustee-bootstrap'
```
Then the two collections; `materialise.sh` prefers a local collateral file
(`$COLLATERAL_FILE`, else the second one) over the pattern's `tdx-collateral`
Secret, so a fresh cluster works. `FMSPC` has no default: the platform's PCK
family, a `tcbinfos[].fmspc` in the collateral and inside any TDX quote.
```sh
make collect-firmware-refvals                    # ~/.coco-pattern/firmware-reference-values.json
FMSPC=B0C06F000000 make collect-dcap-collateral  # ~/.coco-pattern/dcap-offline/platform_collaterals.json
```

## Deploy

Connected bare-metal TDX only: a mirrored cluster has no copy of these images and
a confined guest cannot pull them (the seeding problem,
`.planning/phases/30-trustee-bootstrap-poc/08-GUEST-IMAGE-SEEDING.md`), so `e2e.sh`
refuses a mirrored cluster and a non-`baremetal` topology before it starts.

The served value must be a **disposable canary, never a real secret**: the
workload serves it over an unauthenticated, cleartext HTTP Route, so type it:
```sh
read -rs -p 'canary: ' SECRET_VALUE; echo
```
The first run stops at a gate by design: `materialise.sh` changes the ceremony
manifest digest the chart pins, so push it (ArgoCD deploys from Git) — and the
install then blocks on the unlock, so the manual unlock is a **second terminal**
(`e2e.sh unlock` is idempotent; an unlocked, serving deployment is success):
```sh
STATE=$HOME/trustee-bootstrap-poc ./scripts/trustee-bootstrap-poc/materialise.sh
git commit -am "chore(poc): pin ceremony manifest digest" && git push
./scripts/trustee-bootstrap-poc/e2e.sh      # install + wait; unlock in terminal 2
```

## Limits worth stating

The Init-Data digest binds the guest's *configuration* (AA/CDH settings and the
Kata Agent policy), not a container image. The agent policy is permissive —
`CreateContainerRequest`/`PullImageRequest` are allowed — so a host can still
substitute container images for a guest whose Init-Data was accepted: a known
limitation, and only the negative control (another Init-Data is refused) was
shown. A re-seal rewrites ConfigMaps, not the pod template, so it is not live
until the CVM is recreated, unlocked and the workload pod recreated, in order:
```sh
RESEAL=1 ./scripts/trustee-bootstrap-poc/materialise.sh   # then push the digest
oc -n trustee-bootstrap rollout restart deployment/trustee-bootstrap-cvm
./scripts/trustee-bootstrap-poc/e2e.sh unlock
oc -n hello-bootstrap rollout restart deployment/hello-bootstrap
```
Recollect the reference values when firmware, kernel or Kata changes; the
collateral and 365-day certificates are snapshots that need a refresh, which is a
re-seal plus the same rollout. "No egress" means **for collateral** only.
