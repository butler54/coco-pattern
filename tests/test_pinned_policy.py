"""Unit tests for scripts/gen-pinned-policy.py (pinned default-deny policy).

Contract under test (phase-32 review findings):
- valid JSON, non-empty reject default, no empty requirement lists
  (an EMPTY matched list means ALLOW in image-rs — fail-open edge)
- digest-only allow keys (64-hex), no single quotes anywhere (the vault
  loader passes values through single-quoted shell strings)
- canonical-reference validation with a FULL match: tag@digest,
  by-tag-only, uppercase and port-like final segments are refused
- mirror-key generation is bound to the working-copy values-global
  config the charts render (airgap without a mirror root fails before
  writing; env must agree with values; airgap adopts the values root
  with no env; a mirror root while connected is inert and warned)
- re-splicing a block that carries mirror keys from an earlier
  disconnected run, with no mirror context, fails instead of stripping
- mirror-key transform parity with the workload charts' <chart>.image
  helpers, including the edge cases (already-mirrored, hostless,
  localhost/host:port) and mirror-org paths kept verbatim
- exclusion list honored (hello-denied chart, gpu-verifier reference)
- --splice is idempotent (byte-identical re-run skipped, not rewritten),
  replaces ONLY the AIRGAP-PINNED-POLICY marked block, must sit inside
  the securityPolicyConfig entry, refuses duplicate markers, refuses a
  legacy insert next to a hand-maintained pinned field, and preserves
  line endings and everything outside the block
- the template's own placeholder body fails closed
"""

import importlib.util
import json
import os
import shutil
import stat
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
assert spec is not None and spec.loader is not None
gpp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gpp)


def run_generator(*args, mirror=None, values=None):
    """Run the generator with a controlled MIRROR_REGISTRY and an
    optional --values-global override (the real repo file is connected)."""
    env = os.environ.copy()
    env.pop("MIRROR_REGISTRY", None)
    if mirror is not None:
        env["MIRROR_REGISTRY"] = mirror
    argv = [sys.executable, str(SCRIPT)]
    if values is not None:
        argv += ["--values-global", str(values)]
    return subprocess.run(
        [*argv, *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def write_values_global(path, airgap, mirror):
    """A minimal working-copy values-global.yaml with the deploy config."""
    path.write_text(
        "global:\n"
        f"  airgap: {str(airgap).lower()}\n"
        f'  mirrorRegistry: "{mirror}"\n'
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


def template_without_markers():
    """The template with the marked pinned block removed (a values-secret
    generated before the markers existed), including the block's leading
    comment lines."""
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
    return lines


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


def test_tag_plus_digest_ref_fails_closed(charts):
    """`repo:tag@sha256:…` points at the pinned digest but is not a key
    image-rs could ever match (the tag survives in whole()) — the
    generator's own contract forbids it."""
    (charts / "kbs-access-sealed" / "values.yaml").write_text(
        f"image: registry.redhat.io/ubi9/httpd-24:latest@{DIGEST_HTTPD}\n"
    )
    result = run_generator("--charts-dir", str(charts))
    assert result.returncode != 0
    assert "not digest-only" in result.stderr


@pytest.mark.parametrize(
    ("ref", "expected"),
    [
        (HTTPD, True),
        (MHTTPD, True),
        # registry host with a port
        (f"quay.example.com:443/mirror/ubi9/httpd-24@{DIGEST_HTTPD}", True),
        (f"host:5000/intel/sgx@{DIGEST_HTTPD}", True),
        (f"localhost:5000/foo@{DIGEST_HTTPD}", True),
        # hostless single-segment reference
        (f"myapp@{DIGEST_HTTPD}", True),
        # tag-plus-digest / port-like final segment
        (f"ubi9/httpd-24:latest@{DIGEST_HTTPD}", False),
        (f"quay.example.com:443/mirror/httpd-24:1.0@{DIGEST_HTTPD}", False),
        # by-tag only / digestless
        ("ubi9/httpd-24:latest", False),
        (HTTPD.rsplit("@", 1)[0], False),
        # non-canonical: uppercase repo, short/hex-variant digest
        (f"registry.redhat.io/UBI9/httpd-24@{DIGEST_HTTPD}", False),
        (f"registry.redhat.io/ubi9/httpd-24@sha256:{'a' * 63}", False),
        (f"registry.redhat.io/ubi9/httpd-24@sha256:{'A' * 64}", False),
        # empty segments
        (f"registry.redhat.io//ubi9/httpd-24@{DIGEST_HTTPD}", False),
    ],
)
def test_is_digest_only_full_match(ref, expected):
    """The validator is a full match against a canonical, normalized
    reference — anything that cannot round-trip normalization unchanged
    must be refused as a key."""
    assert gpp.is_digest_only(ref) is expected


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


# ── values-global binding (airgap / mirror-root consistency) ──────────


def test_airgap_without_values_mirror_fails_before_writing(charts, tmp_path):
    """Airgap with an unset (or placeholder) global.mirrorRegistry: the
    workload charts refuse to render, so generation must refuse too —
    before anything is written."""
    target = tmp_path / "values-secret.yaml"
    shutil.copy(TEMPLATE, target)
    for mirror in ("", "__MIRROR_REGISTRY__"):
        values = tmp_path / "values-global.yaml"
        write_values_global(values, airgap=True, mirror=mirror)
        result = run_generator(
            "--charts-dir",
            str(charts),
            "--values-global",
            values,
            "--splice",
            target,
        )
        assert result.returncode != 0
        assert "global.mirrorRegistry" in result.stderr
    assert target.read_text() == TEMPLATE.read_text()  # nothing was written


def test_airgap_adopts_values_mirror_without_env(charts, tmp_path):
    """The regression the review demonstrated: airgap values with
    MIRROR_REGISTRY unset used to emit upstream-only keys that could
    never match a mirrored pull. The values mirrorRegistry — the same
    string the charts render — is now the source."""
    values = tmp_path / "values-global.yaml"
    write_values_global(values, airgap=True, mirror=MIRROR)
    result = run_generator("--charts-dir", str(charts), "--values-global", values)
    assert result.returncode == 0, result.stderr
    docker = json.loads(result.stdout)["transports"]["docker"]
    expected = gpp.build_policy([HTTPD, UBI], MIRROR)["transports"]["docker"]
    assert set(docker) == set(expected)
    assert MHTTPD in docker


def test_env_disagreeing_with_values_mirror_fails(charts, tmp_path):
    """MIRROR_REGISTRY pointing at a different root than the one the
    charts render can only produce inert keys — refuse it (trailing
    slashes are neutralized for the comparison)."""
    values = tmp_path / "values-global.yaml"
    write_values_global(values, airgap=True, mirror=MIRROR)
    result = run_generator(
        "--charts-dir",
        str(charts),
        "--values-global",
        values,
        mirror="quay.example.com:443/other-org",
    )
    assert result.returncode != 0
    assert "does not match" in result.stderr
    # bare host:port is a different root too, not a port-variant match
    result = run_generator(
        "--charts-dir",
        str(charts),
        "--values-global",
        values,
        mirror="host",
    )
    assert result.returncode != 0
    # a trailing slash on the env is the SAME root — allowed, and the
    # keys derive from the values string (no double slash)
    result = run_generator(
        "--charts-dir",
        str(charts),
        "--values-global",
        values,
        mirror=f"{MIRROR}/",
    )
    assert result.returncode == 0, result.stderr
    docker = json.loads(result.stdout)["transports"]["docker"]
    assert MHTTPD in docker
    assert not any(key.startswith(f"{MIRROR}//") for key in docker)


def test_connected_mirror_root_is_inert_and_warned(charts, tmp_path):
    """While connected, a mirror root produces keys no pod will ever
    request (the charts render upstream references): emit only with an
    explicit inert warning — never silently."""
    values = tmp_path / "values-global.yaml"
    write_values_global(values, airgap=False, mirror="")
    result = run_generator(
        "--charts-dir", str(charts), "--values-global", values, mirror=MIRROR
    )
    assert result.returncode == 0, result.stderr
    assert "inert" in result.stderr
    assert MHTTPD in json.loads(result.stdout)["transports"]["docker"]

    values_mirror = tmp_path / "values-with-mirror.yaml"
    write_values_global(values_mirror, airgap=False, mirror=MIRROR)
    result = run_generator(
        "--charts-dir", str(charts), "--values-global", values_mirror
    )
    assert result.returncode == 0, result.stderr
    assert "inert" in result.stderr
    assert MHTTPD in json.loads(result.stdout)["transports"]["docker"]


def test_unreadable_values_falls_back_to_env_with_warning(charts, tmp_path):
    values = tmp_path / "missing-values-global.yaml"
    result = run_generator(
        "--charts-dir", str(charts), "--values-global", values, mirror=MIRROR
    )
    assert result.returncode == 0, result.stderr
    assert "cannot read" in result.stderr
    assert MHTTPD in json.loads(result.stdout)["transports"]["docker"]


def test_mirror_keys_are_not_silently_stripped_on_rerun(charts, tmp_path):
    """The second regression the review demonstrated: a values-secret
    carrying mirror-rewritten keys, regenerated with the env lost,
    silently lost them. A rerun with no mirror context now fails and
    explains the recovery; the airgap context replaces them correctly."""
    values = tmp_path / "values-global.yaml"
    write_values_global(values, airgap=False, mirror="")
    target = tmp_path / "values-secret.yaml"
    shutil.copy(TEMPLATE, target)
    first = run_generator(
        "--charts-dir",
        str(charts),
        "--values-global",
        values,
        "--splice",
        target,
        mirror=MIRROR,
    )
    assert first.returncode == 0, first.stderr
    stripped = run_generator(
        "--charts-dir", str(charts), "--values-global", values, "--splice", target
    )
    assert stripped.returncode != 0
    assert "mirror-rewritten" in stripped.stderr
    fields = security_policy_fields(target)
    pinned = [f for f in fields if f["name"] == "pinned"]
    assert len(pinned) == 1  # failed run left the file untouched
    assert MHTTPD in json.loads(pinned[0]["value"])["transports"]["docker"]

    # the sanctioned recovery: generate with the deploy config in place
    write_values_global(values, airgap=True, mirror=MIRROR)
    recovered = run_generator(
        "--charts-dir", str(charts), "--values-global", values, "--splice", target
    )
    assert recovered.returncode == 0, recovered.stderr
    pinned = [f for f in security_policy_fields(target) if f["name"] == "pinned"]
    assert MHTTPD in json.loads(pinned[0]["value"])["transports"]["docker"]


# ── splice: idempotence, placement, structure, write safety ───────────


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
    again = run_generator("--splice", str(target))
    assert again.returncode == 0
    assert "unchanged" in again.stdout  # skipped, not rewritten
    second = target.read_text()
    assert first == second  # byte-identical on re-run
    assert second.split(f"    {gpp.MARKER_START}\n")[0] == head
    assert second.split(f"    {gpp.MARKER_END}\n")[1] == tail
    fields = security_policy_fields(target)
    assert [f["name"] for f in fields][-1] == "pinned"
    pinned = json.loads(fields[-1]["value"])
    assert pinned["default"] == [{"type": "reject"}]
    assert "'" not in fields[-1]["value"]


def test_splice_preserves_line_endings_and_skips_uncleaned_write(tmp_path):
    target = tmp_path / "values-secret.yaml"
    target.write_text(TEMPLATE.read_text().replace("\n", "\r\n"))
    result = run_generator("--splice", str(target))
    assert result.returncode == 0, result.stderr
    spliced = target.read_bytes()
    assert b"\r\n" in spliced and b"\n" not in spliced.replace(b"\r\n", b"")
    before = target.stat()
    again = run_generator("--splice", str(target))
    assert again.returncode == 0
    assert "unchanged" in again.stdout  # skipped, not rewritten
    after = target.stat()
    assert (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)
    assert target.read_bytes() == spliced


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
    lines = template_without_markers()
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


def test_splice_legacy_insert_refuses_hand_maintained_pinned(tmp_path):
    """A hand-maintained `pinned` field without markers must not gain a
    second, generated sibling — the file is operator-owned."""
    lines = template_without_markers()
    insert_at = next(
        i
        for i, line in enumerate(lines)
        if line == "  # JWK signing key for sealed secrets"
    )
    lines[insert_at:insert_at] = [
        "    - name: pinned",
        "      value: |",
        '        {"default": [{"type": "reject"}], "transports": {}}',
    ]
    target = tmp_path / "hand-maintained.yaml"
    target.write_text("\n".join(lines) + "\n")
    before = target.read_text()

    result = run_generator("--splice", str(target))
    assert result.returncode != 0
    assert "refusing to insert" in result.stderr
    assert target.read_text() == before  # failed run left the file untouched


def test_splice_rejects_duplicate_markers(tmp_path):
    target = tmp_path / "values-secret.yaml"
    shutil.copy(TEMPLATE, target)
    assert run_generator("--splice", str(target)).returncode == 0
    block = target.read_text().split("\n")
    start = block.index(f"    {gpp.MARKER_START}")
    end = block.index(f"    {gpp.MARKER_END}")
    duplicated = block[: end + 1] + block[start:]  # a second marked block
    target.write_text("\n".join(duplicated))

    result = run_generator("--splice", str(target))
    assert result.returncode != 0
    assert "duplicate" in result.stderr


def test_splice_rejects_markers_outside_security_policy(tmp_path):
    """Markers inside another secret's entry must not be written
    through — the marked range is replaced wholesale."""
    body = [
        "secrets:",
        "  - name: securityPolicyConfig",
        "    fields:",
        "    - name: reject",
        "      value: |",
        '        {"default": [{"type": "reject"}], "transports": {}}',
        "  - name: anotherSecret",
        "    fields:",
        "    - name: thing",
        "      value: |",
        "        whatever",
        f"    {gpp.MARKER_START}",
        "    # misplACED marked block lives inside anotherSecret",
        "    - name: pinned",
        "      value: |",
        '        {"default": [{"type": "reject"}], "transports": {}}',
        f"    {gpp.MARKER_END}",
    ]
    target = tmp_path / "misplaced.yaml"
    target.write_text("\n".join(body) + "\n")

    result = run_generator("--splice", str(target))
    assert result.returncode != 0
    assert "not inside the securityPolicyConfig secret entry" in result.stderr


def test_splice_keeps_file_mode_restricted(tmp_path):
    target = tmp_path / "values-secret.yaml"
    shutil.copy(TEMPLATE, target)
    target.chmod(0o600)
    assert run_generator("--splice", str(target)).returncode == 0
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_single_quote_in_policy_refused():
    """The vault loader passes field values through single-quoted shell
    strings — an apostrophe anywhere in the policy must abort."""
    policy = {"default": [{"type": "reject"}], "transports": {"docker": {}}}
    with pytest.raises(SystemExit):
        gpp.check_policy(policy, "policy text containing ' an apostrophe")


def test_template_placeholder_is_fail_closed():
    """If gen-secrets is skipped, the template's own pinned body must
    deny everything — a skipped generation can never widen policy."""
    fields = security_policy_fields(TEMPLATE)
    pinned = [f for f in fields if f["name"] == "pinned"]
    assert len(pinned) == 1
    value = json.loads(pinned[0]["value"])
    assert value["default"] == [{"type": "reject"}]
    assert value["transports"] == {}
