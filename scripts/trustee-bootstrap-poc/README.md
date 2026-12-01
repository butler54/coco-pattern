# trustee-bootstrap POC

Two Applications and two scripts that add a second Trustee to the pattern: one
that runs **inside a CoCo pod** — the Trustee CVM — and that stays locked until
K of N Security Operators have each appraised that pod for themselves.

It is additive. The trustee-operator's Trustee keeps running untouched: this
Trustee owns its whole state (config, policies, resources, TLS key) as one
sealed bundle, which is why it cannot share a deployment with an operator that
generates and reconciles that state. Workloads talk to it through its own
Service, and its resource policy releases a secret only to a workload whose
Init-Data digest is the one that was sealed.

This is a proof of concept: not a production unlock. See
`.planning/phases/30-trustee-bootstrap-poc/` in the coco-gsd repository for the
review, the evidence and the list of gaps.

## What runs

| Resource | Namespace | Why |
|---|---|---|
| Pod `trustee-bootstrap-cvm` | `trustee-bootstrap` | `bootstrap-helper` init container, then Trustee (KBS with its built-in Attestation Service) |
| Service `trustee-bootstrap-helper` (NodePort) | `trustee-bootstrap` | where Security Operators reach the relay. A Route cannot serve it: the pod is Pending while the helper runs and routers only reach Ready endpoints |
| Service `trustee-bootstrap-kbs` | `trustee-bootstrap` | workloads. The sealed certificate names this host |
| Route `trustee-bootstrap-kbs` | `trustee-bootstrap` | TLS passthrough, operator convenience only |
| Deployment `hello-bootstrap` | `hello-bootstrap` | a CoCo workload that fetches the secret from the CVM |
| Job `wait-for-trustee-unlock` (hook) | `hello-bootstrap` | blocking lock, same shape as `wait-for-vault-unsealed` |

Sync waves: `trustee-bootstrap` after every existing application (40), and
`hello-bootstrap` after it (50). Neither can come up before the things they
depend on, and the parent application cannot report Healthy until the CVM is
unlocked — which is the point: the pattern is not "installed" until the unlock
has happened.

## Deploy

The charts render nothing that the cluster must not supply, so three steps run
out of band, in this order.

```sh
# 0. one-time: the CLI (no Go needed on the host)
podman run --rm -v "$PWD/tb:/src:Z" -w /src -e CGO_ENABLED=0 \
  docker.io/library/golang:1.26.4-alpine go build -o /src/trustee-bootstrap ./cmd/trustee-bootstrap

# 1. the Infrastructure Operator: key ceremony, sealing, Init-Data, ConfigMaps
STATE=$HOME/trustee-bootstrap-poc SECRET_VALUE='<the secret to serve>' \
  ./scripts/trustee-bootstrap-poc/materialise.sh

# 2. publish the Ceremony Manifest digest the script printed, then sync
git commit -am "chore(poc): pin ceremony manifest digest" && git push
./pattern.sh make install            # or: sync the trustee-bootstrap Application

# 3. each Security Operator, one after another
./scripts/trustee-bootstrap-poc/unlock.sh
curl http://"$(oc get route hello-bootstrap -n hello-bootstrap -o jsonpath='{.spec.host}')"/secret.txt
```

`materialise.sh` takes the TDX reference values from
`~/.coco-pattern/firmware-reference-values.json` when it exists (that is what
`make collect-firmware-refvals` writes before a cluster exists), and otherwise
from the pattern's own `rvps-reference-values` ConfigMap: same node, same Kata,
same firmware, so the values that appraise the existing CoCo workloads appraise
the CVM too. Taking them from the collected file is what lets a from-scratch
deployment seal its material before the pattern is installed.

## What the scripts keep, and where

| File | Contains | May it be committed? |
|---|---|---|
| `$STATE/ceremony/ceremony.json` | recipient, threshold, share commitments | yes — it is public by design |
| `$STATE/ceremony/*.share` | one Shamir share per operator, mode 0600 | **no** |
| `$STATE/tree/` | Trustee's plaintext config, TLS key, resource | **no** — sealed into the bundle, then destroy |
| `$STATE/cargo/bundle.age` | the sealed bundle | yes — it is encrypted and untrusted (the helper checks it) |
| `charts/.../trustee-bootstrap/values.yaml` | the manifest digest | yes — publishing it is the point |

The ceremony key exists only in the shares: `ceremony split` never writes it.

## Operational facts worth knowing before you change anything

- **A pod restart needs a new unlock.** The unsealed tree lives in a tmpfs in
  the guest. Any change to the pod (image, argument, mount, node drain) makes
  the Init-Data or the state different, so re-run the ceremony.
- **Re-sealing invalidates every Operator Policy.** `RESEAL=1` produces a new
  bundle digest, and each policy names the digest it approved.
- **`seal` refuses a publicly-certifiable name** for Trustee's certificate:
  guests pin it as `kbs_cert`, so a public name would let that CA's customers
  impersonate Trustee. That is why the Route is passthrough and why the
  workload uses the `.svc` name.
- **No genpolicy.** The Init-Data carries the same Kata Agent policy the
  pattern already ships (exec and stream requests denied). It does not pin
  container images: genpolicy 4.2.0 targets a different Kata than sandboxed
  containers 1.13 ships, and the pattern does not use genpolicy today. A
  hostile host could therefore swap an image; the sealed-config checks, the
  manifest digest and the Init-Data digest are unaffected.
