#!/usr/bin/env python3
"""Generate the `pinned` default-deny image security policy.

The guest-side policy engine shipped with the CoCo payload (image-rs)
matches transport keys against the rendered pod image by exact
reference equality (`reference.whole()`) before falling through to the
`default` requirements, and treats an EMPTY matched requirement list as
"allow". The policy emitted here is therefore built fail-closed:

- `default` is always the non-empty reject list;
- every allow key is digest-only (`@sha256:<64 hex>`) and byte-equal to
  the reference a workload pod renders — by-tag or tag@digest keys are
  refused (image-rs retains the tag in whole(), so they never match);
- mirror-rewritten keys ($MIRROR_REGISTRY/<repo>@sha256:<digest>) are
  added when MIRROR_REGISTRY is exported, using the same host-strip
  transform as the workload charts' `<chart>.image` helpers
  (airgap/DEPLOY-RUNBOOK.md, "Workload image rewrite").

Source of truth: the `image`/`initImage` values of every chart under
charts/coco-supported/. EXCLUDED_CHARTS/EXCLUDED_REFS name the
workloads that must never be allow-listed, so a future image addition
cannot silently pin them.

Usage:
  gen-pinned-policy.py [--charts-dir DIR] [--splice FILE]

Prints the policy JSON to stdout. --splice instead (re)writes the
AIRGAP-PINNED-POLICY marked field in a values-secret file — replacing
an existing marked block (byte-identical on re-run) or inserting one
after the last securityPolicyConfig flavour in a legacy file — and
leaves the rest of the file untouched. scripts/gen-secrets.sh runs the
splice on every invocation; the vault loader then carries the `pinned`
key to the security-policy Secret before the first KBS start.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

import yaml

CHARTS_DIR = Path(__file__).resolve().parent.parent / "charts" / "coco-supported"

# hello-denied exists to be DENIED (valid initdata, deliberately
# non-pinned image); gpu-workload is disabled in every topology and its
# hard-coded by-tag reference is unconverted. Neither may ever be
# silently added to the allow-list.
EXCLUDED_CHARTS = {"hello-denied"}
EXCLUDED_REFS = {"quay.io/openshift_sandboxed_containers/gpu-verifier:ubi9"}

MARKER_START = "# AIRGAP-PINNED-POLICY-START"
MARKER_END = "# AIRGAP-PINNED-POLICY-END"

DIGEST_ONLY = re.compile(r"^[^@]+@sha256:[0-9a-f]{64}$")

REJECT = [{"type": "reject"}]


def fail(message: str) -> None:
    print(f"gen-pinned-policy: {message}", file=sys.stderr)
    sys.exit(1)


def mirror_key(image: str, mirror: str) -> str:
    """Mirror-rewrite a reference exactly like the `<chart>.image`
    helpers: strip the registry host and prefix the mirror root; a
    reference already under the mirror root and a hostless name keep
    their shape.
    """
    if image.startswith(f"{mirror}/"):
        return image
    host = re.match(r"^[^/]+", image)
    if host and ("." in host.group(0) or ":" in host.group(0)
                 or host.group(0) == "localhost"):
        rest = re.sub(r"^[^/]+/(.*)$", r"\1", image, count=1)
        return f"{mirror}/{rest}"
    return f"{mirror}/{image}"


def collect_images(charts_dir: Path) -> list[tuple[str, str]]:
    """(chart, reference) for every image/initImage value, minus the
    exclusion list (which is reported, never silently applied).
    """
    if not charts_dir.is_dir():
        fail(f"charts directory not found: {charts_dir}")
    images: list[tuple[str, str]] = []
    for values_file in sorted(charts_dir.glob("*/values.yaml")):
        chart = values_file.parent.name
        values = yaml.safe_load(values_file.read_text()) or {}
        for field in ("image", "initImage"):
            ref = values.get(field)
            if not isinstance(ref, str) or not ref:
                continue
            if chart in EXCLUDED_CHARTS or ref in EXCLUDED_REFS:
                print(f"gen-pinned-policy: excluding {chart} {field} ({ref})")
                continue
            images.append((chart, ref))
    return images


def build_policy(refs: list[str], mirror: str | None) -> dict:
    keys = set(refs)
    if mirror:
        keys |= {mirror_key(ref, mirror) for ref in refs}
    return {
        "default": REJECT,
        "transports": {
            "docker": {
                key: [{"type": "insecureAcceptAnything"}] for key in sorted(keys)
            }
        },
    }


def format_policy(policy: dict) -> str:
    """Compact, stable serialization (same shape as the hand-written
    flavours in values-secret.yaml.template); check_policy() verifies
    the text round-trips as JSON before it is used anywhere.
    """
    scopes = policy["transports"]["docker"]
    lines = [
        "{",
        f'  "default": [{{"type": "{policy["default"][0]["type"]}"}}],',
        '  "transports": {',
        '    "docker": {',
    ]
    entries = [
        f'      "{scope}": [{{"type": "insecureAcceptAnything"}}],'
        for scope in scopes
    ]
    if entries:
        entries[-1] = entries[-1].rstrip(",")
    lines += entries
    lines += ["    }", "  }", "}"]
    return "\n".join(lines)


def check_policy(policy: dict, text: str) -> None:
    """Fail-closed output contract (phase-32 review findings):
    non-empty reject default; no empty requirement lists anywhere
    (an empty list means ALLOW in image-rs); digest-only docker keys;
    no single quotes (the vault loader passes values through
    single-quoted shell strings); and the text must parse back to the
    same policy.
    """
    if policy["default"] != REJECT:
        fail('default must be exactly [{"type": "reject"}]')
    for scopes in policy["transports"].values():
        for scope, requirements in scopes.items():
            if not requirements:
                fail(f"empty requirement list for {scope} (means ALLOW)")
            if not DIGEST_ONLY.match(scope):
                fail(f"allow key is not digest-only: {scope}")
    if "'" in text:
        fail("policy JSON contains a single quote (breaks the vault loader)")
    if json.loads(text) != policy:
        fail("policy text does not round-trip as the same JSON")


def field_block(json_text: str) -> list[str]:
    """The canonical marked `pinned` field, as written into a
    values-secret file (the JSON body indented inside a `value: |`
    block scalar, exactly like the hand-written flavours).
    """
    return [
        f"    {MARKER_START}",
        "    # Generated by scripts/gen-secrets.sh — the pattern's default",
        "    # securityPolicyFlavour. Allow keys are digest-locked to",
        "    # charts/coco-supported/*/values.yaml; re-run gen-secrets after",
        "    # changing any workload image (export MIRROR_REGISTRY for a",
        "    # disconnected install to also emit mirror-rewritten keys).",
        "    # Do not edit by hand.",
        "    - name: pinned",
        "      value: |",
        *[f"        {line}" for line in json_text.splitlines()],
        f"    {MARKER_END}",
    ]


def splice(path: Path, json_text: str) -> None:
    """Idempotently (re)write the marked `pinned` field in a
    values-secret file, leaving the rest of the file byte-untouched.
    A file from an older template (no markers yet) gets the block
    inserted after the last securityPolicyConfig flavour.
    """
    content = path.read_text()
    lines = content.splitlines()
    start = end = None
    for i, line in enumerate(lines):
        if line.strip() == MARKER_START:
            start = i
        elif line.strip() == MARKER_END:
            end = i
    if start is not None and end is not None:
        if end < start:
            fail(f"{path}: AIRGAP-PINNED-POLICY markers are out of order")
        out = lines[:start] + field_block(json_text) + lines[end + 1:]
    elif start is not None or end is not None:
        fail(f"{path}: only one AIRGAP-PINNED-POLICY marker found")
    else:
        at = _insertion_index(lines)
        out = lines[:at] + field_block(json_text) + lines[at:]
    path.write_text("\n".join(out) + ("\n" if content.endswith("\n") else ""))


def _insertion_index(lines: list[str]) -> int:
    """Line index just past the securityPolicyConfig secret entry —
    after the value block of its LAST field. Generated files carry the
    flavours in template order (ending at redhat-secure-gpg); any other
    field order falls back to the entry's last `- name:` field.
    """
    entry = anchor = None
    for i, line in enumerate(lines):
        if line == "  - name: securityPolicyConfig":
            entry = i
            break
    if entry is None:
        fail("no securityPolicyConfig entry and no AIRGAP-PINNED-POLICY "
             "markers — regenerate the values-secret file from the template")
    for i in range(entry + 1, len(lines)):
        if lines[i].startswith("    - name: "):
            anchor = i
        elif lines[i].startswith("  - name: ") or (
            not lines[i].startswith("  ") and lines[i] != ""
        ):
            break
    if anchor is None:
        fail("securityPolicyConfig entry has no fields to anchor against")
    i = anchor + 1
    while i < len(lines) and (lines[i] == "" or lines[i].startswith("      ")):
        i += 1
    return i


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate the pinned default-deny image security policy."
    )
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=CHARTS_DIR,
        help="workload charts directory (default: charts/coco-supported)",
    )
    parser.add_argument(
        "--splice",
        type=Path,
        metavar="FILE",
        help="write the marked `pinned` field into FILE instead of printing",
    )
    args = parser.parse_args()

    mirror = os.environ.get("MIRROR_REGISTRY", "").strip()
    if mirror and ("MIRROR_REGISTRY_HOST" in mirror
                   or "__MIRROR_REGISTRY__" in mirror):
        fail("MIRROR_REGISTRY is a placeholder — refusing to emit mirror keys")

    images = collect_images(args.charts_dir)
    if not images:
        fail("no workload images found — nothing would be allowed")
    refs = []
    for chart, ref in images:
        if not DIGEST_ONLY.match(ref):
            fail(f"{chart}: {ref} is not digest-only — pin it (digest, no "
                 "tag) in its values.yaml, or exclude it explicitly")
        refs.append(ref)

    policy = build_policy(refs, mirror or None)
    text = format_policy(policy)
    check_policy(policy, text)
    keys = len(set(refs))

    if args.splice:
        if not args.splice.is_file():
            fail(f"{args.splice} not found (gen-secrets copies the template "
                 "before splicing)")
        splice(args.splice, text)
        mirror_note = f" (+{keys} mirror keys)" if mirror else ""
        print(f"pinned policy: {keys} allow keys{mirror_note} "
              f"spliced into {args.splice}")
    else:
        print(text)


if __name__ == "__main__":
    main()
