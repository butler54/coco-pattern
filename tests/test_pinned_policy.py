"""Unit tests for scripts/gen-pinned-policy.py (pinned default-deny policy).

Contract under test (phase-32 review findings):
- valid JSON, non-empty reject default, no empty requirement lists
  (an EMPTY matched list means ALLOW in image-rs — fail-open edge)
- digest-only allow keys (64-hex), no single quotes anywhere (the vault
  loader passes values through single-quoted shell strings)
- mirror-key transform parity with the workload charts' <chart>.image
  helpers, including the edge cases (already-mirrored, hostless,
  localhost/host:port) and mirror-org paths kept verbatim
- exclusion list honored (hello-denied chart, gpu-verifier reference)
- --splice is idempotent (byte-identical re-run), replaces ONLY the
  AIRGAP-PINNED-POLICY marked block, and inserts into a legacy
  marker-less file after the last securityPolicyConfig flavour
- the template's own placeholder body fails closed
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "gen-pinned-policy.py"
TEMPLATE = ROOT / "values-secret.yaml.template"
MIRROR = "quay.example.com:443/mirror"  # placeholder, never a real registry

DIGEST_HTTPD = "sha256:" + "a" * 64
DIGEST_UBI = "sha256:" + "0" * 64
HTTPD = f"registry.redhat.io/ubi9/httpd-24@{DIGEST_HTTPD}"
UBI = f"registry.access.redhat.com/ubi9/ubi@{DIGEST_UBI}"
MHTTPD = f"{MIRROR}/ubi9/httpd-24@{DIGEST_HTTPD}"

spec = importlib.util.spec_from_file_location("gen_pinned_policy", SCRIPT)
gpp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gpp)


def run_generator(*args, mirror=None):
    """Run the generator with a controlled MIRROR_REGISTRY."""
    env = os.environ.copy()
    env.pop("MIRROR_REGISTRY", None)
    if mirror is not None:
        env["MIRROR_REGISTRY"] = mirror
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


@pytest.fixture()
def charts(tmp_path):
    """A minimal fixture workload set (deterministic digests) plus the
    two exclusion-list shapes: a by-tag demo chart (excluded by name)
    and the hard-coded gpu-verifier reference (excluded by ref).
    """
    base = tmp_path / "charts"

    def add(name, text):
        (base / name).mkdir(parents=True)
        (base / name / "values.yaml").write_text(text)

    add("hello-openshift", f"image: {HTTPD}\n")
    add("kbs-access-curl", f"image: {HTTPD}\ninitImage: {UBI}\n")
    add("kbs-access-sealed", f"image: {HTTPD}\n")
    add("hello-denied", "image: registry.access.redhat.com/ubi9/ubi:latest\n")
    add(
        "gpu-workload",
        "image: quay.io/openshift_sandboxed_containers/gpu-verifier:ubi9\n",
    )
    return base


def assert_no_empty_lists(node):
    if isinstance(node, list):
        assert node, "empty requirement list (means ALLOW in image-rs)"
        for item in node:
            assert_no_empty_lists(item)
    elif isinstance(node, dict):
        for item in node.values():
            assert_no_empty_lists(item)


def security_policy_fields(path):
    data = yaml.safe_load(Path(path).read_text())
    return [
        field
        for secret in data["secrets"]
        if secret["name"] == "securityPolicyConfig"
        for field in secret["fields"]
    ]


def test_connected_policy_shape(charts):
    result = run_generator("--charts-dir", str(charts))
    assert result.returncode == 0, result.stderr
    assert "'" not in result.stdout
    policy = json.loads(result.stdout)
    assert policy["default"] == [{"type": "reject"}]  # non-empty fail-closed default
    assert_no_empty_lists(policy)
    docker = policy["transports"]["docker"]
    # exclusion list honored: hello-denied's by-tag ref and the
    # gpu-verifier ref are absent; everything else is allow-listed
    assert set(docker) == {HTTPD, UBI}
    for requirements in docker.values():
        assert requirements == [{"type": "insecureAcceptAnything"}]


def test_real_charts_never_allow_by_tag_or_gpu_verifier():
    """The repository's real workload charts: no by-tag reference and no
    gpu-verifier reference may ever reach the allow-list, and the list
    itself is non-empty."""
    result = run_generator()
    assert result.returncode == 0, result.stderr
    docker = json.loads(result.stdout)["transports"]["docker"]
    assert docker, "empty allow-list — every CoCo pod would be denied"
    assert not any(":latest" in key for key in docker)
    assert not any("gpu-verifier" in key for key in docker)


def test_by_tag_ref_fails_closed(charts):
    """A tagged reference in a NON-excluded chart is a generator error:
    it could never match a digest key, so the workload would be denied."""
    (charts / "kbs-access-sealed" / "values.yaml").write_text(
        "image: registry.redhat.io/ubi9/httpd-24:latest\n"
    )
    result = run_generator("--charts-dir", str(charts))
    assert result.returncode != 0
    assert "not digest-only" in result.stderr


def test_mirror_placeholder_refused(charts):
    result = run_generator(
        "--charts-dir", str(charts), mirror="MIRROR_REGISTRY_HOST:8443/mirror"
    )
    assert result.returncode != 0
    assert "placeholder" in result.stderr


@pytest.mark.parametrize(
    ("image", "expected"),
    [
        # host stripped, mirror-org prefix added; digest kept verbatim
        (HTTPD, MHTTPD),
        # already-mirrored input must not double-prefix
        (MHTTPD, MHTTPD),
        # hostless reference keeps its org segment under the mirror root
        (f"library/httpd@{DIGEST_HTTPD}", f"{MIRROR}/library/httpd@{DIGEST_HTTPD}"),
        # localhost / host:port are stripped like any registry host
        (f"localhost:5000/foo@{DIGEST_HTTPD}", f"{MIRROR}/foo@{DIGEST_HTTPD}"),
        (f"host:5000/intel/sgx@{DIGEST_HTTPD}", f"{MIRROR}/intel/sgx@{DIGEST_HTTPD}"),
        # slashless reference anchors under the mirror root unchanged
        (f"myapp@{DIGEST_HTTPD}", f"{MIRROR}/myapp@{DIGEST_HTTPD}"),
    ],
)
def test_mirror_key_transform(image, expected):
    """Byte-parity with the <chart>.image helper rewrite (the helm-side
    parity against real renders lives in scripts/verify/pinned-policy-gate.sh)."""
    assert gpp.mirror_key(image, MIRROR) == expected


def test_mirror_keys_only_with_mirror_env(charts):
    connected = json.loads(run_generator("--charts-dir", str(charts)).stdout)
    mirrored = json.loads(
        run_generator("--charts-dir", str(charts), mirror=MIRROR).stdout
    )
    ckeys = set(connected["transports"]["docker"])
    mkeys = set(mirrored["transports"]["docker"])
    assert not any(key.startswith(MIRROR + "/") for key in ckeys)
    assert mkeys - ckeys == {MHTTPD, f"{MIRROR}/ubi9/ubi@{DIGEST_UBI}"}
    # the upstream keys remain alongside the mirror variants
    assert ckeys < mkeys


def test_splice_idempotent_on_template_copy(tmp_path):
    target = tmp_path / "values-secret.yaml"
    shutil.copy(TEMPLATE, target)
    assert run_generator("--splice", str(target)).returncode == 0
    first = target.read_text()
    head, rest = first.split(f"    {gpp.MARKER_START}\n")
    _, tail = rest.split(f"    {gpp.MARKER_END}\n")
    # everything outside the markers is the template's own content
    template_text = TEMPLATE.read_text()
    assert head == template_text.split(f"    {gpp.MARKER_START}\n")[0]
    assert tail == template_text.split(f"    {gpp.MARKER_END}\n")[1]
    assert run_generator("--splice", str(target)).returncode == 0
    second = target.read_text()
    assert first == second  # byte-identical on re-run
    assert second.split(f"    {gpp.MARKER_START}\n")[0] == head
    assert second.split(f"    {gpp.MARKER_END}\n")[1] == tail
    fields = security_policy_fields(target)
    assert [f["name"] for f in fields][-1] == "pinned"
    pinned = json.loads(fields[-1]["value"])
    assert pinned["default"] == [{"type": "reject"}]
    assert "'" not in fields[-1]["value"]


def test_splice_inherits_generator_output(tmp_path):
    """The spliced body is exactly the generator's stdout policy."""
    target = tmp_path / "values-secret.yaml"
    shutil.copy(TEMPLATE, target)
    run_generator("--splice", str(target))
    policy = json.loads(run_generator().stdout)
    assert json.loads(security_policy_fields(target)[-1]["value"]) == policy


def test_splice_legacy_file_insertion(tmp_path):
    """A values-secret generated before the markers existed (no marked
    block) gets the pinned field inserted after the last
    securityPolicyConfig flavour, with the rest byte-untouched."""
    lines = []
    skip = False
    for line in TEMPLATE.read_text().splitlines():
        if "Default-deny image policy with a digest-pinned" in line:
            skip = True
        if skip and gpp.MARKER_END in line:
            skip = False
            continue
        if not skip:
            lines.append(line)
    target = tmp_path / "legacy.yaml"
    target.write_text("\n".join(lines) + "\n")
    legacy = target.read_text()
    assert gpp.MARKER_START not in legacy

    assert run_generator("--splice", str(target)).returncode == 0
    spliced = target.read_text()
    head, rest = spliced.split(f"    {gpp.MARKER_START}\n")
    _, tail = rest.split(f"    {gpp.MARKER_END}\n")
    at = legacy.index("  # JWK signing key for sealed secrets")
    assert head == legacy[:at]  # inserted right after the last flavour
    assert tail == legacy[at:]  # everything else is untouched
    fields = security_policy_fields(target)
    assert [f["name"] for f in fields][-1] == "pinned"
    # and from now on it is marker-replaced (idempotent)
    assert run_generator("--splice", str(target)).returncode == 0
    assert target.read_text() == spliced


def test_template_placeholder_is_fail_closed():
    """If gen-secrets is skipped, the template's own pinned body must
    deny everything — a skipped generation can never widen policy."""
    fields = security_policy_fields(TEMPLATE)
    pinned = [f for f in fields if f["name"] == "pinned"]
    assert len(pinned) == 1
    value = json.loads(pinned[0]["value"])
    assert value["default"] == [{"type": "reject"}]
    assert value["transports"] == {}
