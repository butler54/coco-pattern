# trustee-bootstrap POC

Two Applications and two scripts that add a second Trustee to the pattern:
one that runs **inside a CoCo pod** — the Trustee CVM — and stays locked
until K of N Security Operators have each appraised that pod for themselves.
Additive to the trustee-operator's Trustee, and a proof of concept, not a
production unlock (review: `.planning/phases/30-trustee-bootstrap-poc/` in coco-gsd).
## What runs

| Resource | Namespace | Why |
|---|---|---|
| Deployment `trustee-bootstrap-cvm` | `trustee-bootstrap` | `bootstrap-helper` init container, then Trustee (KBS with its built-in Attestation Service) |
| Service `trustee-bootstrap-helper` (NodePort) | `trustee-bootstrap` | where Security Operators reach the relay; a Route cannot (the pod is Pending while the helper runs) |
| Service/Route `trustee-bootstrap-kbs` | `trustee-bootstrap` | workloads; the sealed certificate names this host, the Route is passthrough |
| Deployment `hello-bootstrap` + `wait-for-trustee-unlock` Job | `hello-bootstrap` | a CoCo workload that fetches the secret from the CVM; the Job blocks its sync until the CVM answers |

Waves 40/50: the parent Application cannot report Healthy until the CVM is
unlocked — which is the point.
## Deploy

One-time: build the CLI into `$HOME/trustee-bootstrap-poc/bin` (no Go needed
on the host) and run `make collect-firmware-refvals` (writes
`~/.coco-pattern/firmware-reference-values.json`):
```sh
git clone https://github.com/confidential-devhub/trustee-bootstrap tb
podman run --rm -v "$PWD/tb:/src:Z" -w /src docker.io/library/golang:1.26.4-alpine \
  sh -c 'CGO_ENABLED=0 go build -trimpath -o /src/trustee-bootstrap ./cmd/trustee-bootstrap'
install -D tb/trustee-bootstrap ~/trustee-bootstrap-poc/bin/trustee-bootstrap
```
Then three commands, in this order (`e2e.sh` runs all three for you):
```sh
STATE=$HOME/trustee-bootstrap-poc SECRET_VALUE='<the secret to serve>' \
  ./scripts/trustee-bootstrap-poc/materialise.sh   # 1. key ceremony, seal, ConfigMaps
git commit -am "chore(poc): pin ceremony manifest digest" && git push
./pattern.sh make install                         # 2. finishes only after step 3
./scripts/trustee-bootstrap-poc/e2e.sh unlock     # 3. the Security Operators
```
`materialise.sh` takes the collateral from the pattern's `tdx-collateral`
Secret and trims it to this platform's FMSPC inside the bundle, so the CVM
needs no egress; the reference values describe the same node, Kata and
firmware that appraise the pattern's other CoCo workloads.
## What the scripts keep, and where

| File | Contains | May it be committed? |
|---|---|---|
| `$STATE/ceremony/ceremony.json` | recipient, threshold, share commitments | yes — public by design |
| `$STATE/ceremony/*.share` | one Shamir share per operator, mode 0600 | **no** |
| `$STATE/tree/` | Trustee's plaintext config, TLS key, resource, mode 0700 | **no** — destroy after sealing (`PURGE_PLAINTEXT=1`) |
| `$STATE/cargo/bundle.age` | the sealed bundle | yes — encrypted, untrusted (the helper checks it) |
| `charts/.../trustee-bootstrap/values.yaml` | the manifest digest | yes — publishing it is the point |

The ceremony key exists only in the shares; `ceremony split` never writes it.
## Operational facts that bite

- **A pod recreate needs a new unlock** — the unsealed tree lives in a tmpfs
  in the guest; run `e2e.sh unlock` again.
- **Re-sealing invalidates every Operator Policy** — `RESEAL=1` produces a
  new bundle digest, and each policy names the digest it approved.
- **The CVM's Init-Data is what binds the workload** — the resource policy
  releases the secret only to the guest whose Init-Data digest was sealed.
