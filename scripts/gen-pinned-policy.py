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
- mirror-rewritten keys (<mirror-root>/<repo>@sha256:<digest>) are
  derived from the same working-copy `values-global.yaml` the workload
  charts render against (`global.airgap` + `global.mirrorRegistry`, the
  source the `<chart>.image` helpers use):
  - `global.airgap: true` with an unset/placeholder `mirrorRegistry`
    hard-fails before anything is written (the render refuses too, and
    keys derived any other way could never match a mirrored pull);
  - a set `MIRROR_REGISTRY` environment variable must agree with
    `global.mirrorRegistry` (after trailing-slash normalization);
  - in airgap mode the keys always derive from the values file (the
    byte-exact string the helpers render), so an unset environment
    variable can no longer silently produce upstream-only keys;
  - while connected (`global.airgap: false`) a mirror root is inert —
    keys are only emitted (with a warning) when one is configured;
  - re-splicing a file whose marked block carries mirror-rewritten keys
    from an earlier disconnected run, with NO mirror root in the
    current context, hard-fails instead of silently stripping them.

Source of truth: the `image`/`initImage` values of every chart under
charts/coco-supported/. EXCLUDED_CHARTS/EXCLUDED_REFS name the
workloads that must never be allow-listed, so a future image addition
cannot silently pin them.

Usage (files are resolved relative to this script, so the repository
root CWD the runbook prescribes for scripts/gen-secrets.sh is satisfied
from any directory):
  gen-pinned-policy.py [--charts-dir DIR] [--values-global FILE] [--splice FILE]

Prints the policy JSON to stdout. --splice instead (re)writes the
AIRGAP-PINNED-POLICY marked field in a values-secret file — replacing
an existing marked block (byte-identical on re-run; the write is
skipped entirely when nothing changes) or inserting one after the last
securityPolicyConfig flavour in a legacy file — and leaves the rest of
the file untouched. scripts/gen-secrets.sh runs the splice on every
invocation; the vault loader then carries the `pinned` key to the
security-policy Secret before the first KBS start.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import NoReturn

import yaml

CHARTS_DIR = Path(__file__).resolve().parent.parent / "charts" / "coco-supported"
VALUES_GLOBAL = Path(__file__).resolve().parent.parent / "values-global.yaml"

# hello-denied exists to be DENIED (valid initdata, deliberately
# non-pinned image); gpu-workload is disabled in every topology and its
# hard-coded by-tag reference is unconverted. Neither may ever be
# silently added to the allow-list.
EXCLUDED_CHARTS = {"hello-denied"}
EXCLUDED_REFS = {"quay.io/openshift_sandboxed_containers/gpu-verifier:ubi9"}

MARKER_START = "# AIRGAP-PINNED-POLICY-START"
MARKER_END = "# AIRGAP-PINNED-POLICY-END"

REJECT = [{"type": "reject"}]

# Canonical OCI reference grammar (distribution spec), lowercased: image-rs
# matches `whole()` byte-exactly, so anything that would not round-trip
# normalization unchanged (a tag, uppercase, a port-like suffix on the final
# repo segment) can never match a reference a pod renders.
_REPO_SEG = re.compile(r"[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*")
_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_HOST = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")


def fail(message: str) -> NoReturn:
    print(f"gen-pinned-policy: {message}", file=sys.stderr)
    sys.exit(1)


def is_digest_only(ref: str) -> bool:
    """FULL-match check for a canonical registry-qualified digest
    reference: `[host[:port]/]repo[/…]@sha256:<64 lowercase hex>`.
    `repo:tag@sha256:…` is rejected — image-rs retains the tag in
    whole(), so the key could never match — as is a port-like suffix on
    the final repo segment (a port belongs to the first segment only).
    """
    match = re.fullmatch(r"([^@]+)@sha256:[0-9a-f]{64}", ref)
    if match is None:
        return False
    if ref != ref.lower():
        return False
    segments = match.group(1).split("/")
    if not segments or any(not segment for segment in segments):
        return False
    if len(segments) == 1:
        return _REPO_SEG.fullmatch(segments[0]) is not None
    labels, colon, port = segments[0].partition(":")
    if _HOST.fullmatch(labels) is None:
        return False
    if colon and (not port.isdigit() or not port or len(port) > 5):
        return False
    return all(_REPO_SEG.fullmatch(segment) is not None for segment in segments[1:])


def mirror_key(image: str, mirror: str) -> str:
    """Mirror-rewrite a reference exactly like the `<chart>.image`
    helpers: strip the registry host and prefix the mirror root; a
    reference already under the mirror root and a hostless name keep
    their shape.
    """
    if image.startswith(f"{mirror}/"):
        return image
    host = re.match(r"^[^/]+", image)
    if host and (
        "." in host.group(0) or ":" in host.group(0) or host.group(0) == "localhost"
    ):
        rest = re.sub(r"^[^/]+/(.*)$", r"\1", image, count=1)
        return f"{mirror}/{rest}"
    return f"{mirror}/{image}"


def repo_path(image: str) -> str:
    """The reference without its registry host — the part `mirror_key`
    keeps after the rewrite; used to recognize mirror-rewritten keys of
    a still-pinned reference in an existing marked block."""
    host = re.match(r"^[^/]+", image)
    if host and (
        "." in host.group(0) or ":" in host.group(0) or host.group(0) == "localhost"
    ):
        return re.sub(r"^[^/]+/(.*)$", r"\1", image, count=1)
    return image


def mirror_is_placeholder(root: str) -> bool:
    """Same placeholder shapes the `_helpers.tpl` render guard rejects."""
    return "MIRROR_REGISTRY_HOST" in root or "__MIRROR_REGISTRY__" in root


def load_deploy_config(path: Path) -> tuple[bool, str] | None:
    """(airgap, mirrorRegistry) from the working-copy values file — the
    same file the workload charts render against. Returns None when the
    file is missing or unparseable (the caller falls back to
    MIRROR_REGISTRY-only semantics with a warning, keeping a connected
    bootstrap uncoupled from the checkout).
    """
    try:
        data = yaml.safe_load(path.read_text()) or {}
    except (OSError, yaml.YAMLError) as exc:
        print(
            f"gen-pinned-policy: warning: cannot read {path} ({exc});"
            " falling back to MIRROR_REGISTRY-only mode",
            file=sys.stderr,
        )
        return None
    global_values = data.get("global") or {}
    if not isinstance(global_values, dict):
        return None
    airgap = global_values.get("airgap")
    mirror = global_values.get("mirrorRegistry")
    return bool(airgap), mirror if isinstance(mirror, str) else ""


def resolve_mirror(values_global: Path, env: str) -> tuple[str, bool]:
    """Effective mirror root, and whether it is inert (connected render).

    Fails closed on every inconsistent combination (airgap without a
    usable values root; env that disagrees with the values root) and
    warns — but still emits — when a root is configured while the
    working copy is connected (the helpers render upstream references,
    so mirror keys can never match there).
    """
    env = env.strip()
    if env and mirror_is_placeholder(env):
        fail("MIRROR_REGISTRY is a placeholder — refusing to emit mirror keys")
    config = load_deploy_config(values_global)
    if config is None:
        return env, False
    airgap, values_mirror = config
    values_mirror = values_mirror.strip()
    if env and values_mirror and env.rstrip("/") != values_mirror.rstrip("/"):
        hint = (
            "global.airgap is true; the workload charts render the values root"
            if airgap
            else "global.airgap is false, so both roots would be inert"
        )
        fail(
            f"MIRROR_REGISTRY ({env}) does not match global.mirrorRegistry"
            f" ({values_mirror}) in {values_global} ({hint})"
        )
    if airgap:
        if not values_mirror or mirror_is_placeholder(values_mirror):
            fail(
                f"global.airgap is true but global.mirrorRegistry is unset or a"
                f" placeholder in {values_global} — the workload charts refuse to"
                " render, and policy keys derived any other way could never match"
            )
        return values_mirror, False
    if env or values_mirror:
        root = values_mirror or env
        print(
            "gen-pinned-policy: warning: global.airgap is false — mirror keys"
            " are inert (the workload charts render upstream references while"
            " connected); emitting them because a mirror root is configured",
            file=sys.stderr,
        )
        return root, True
    return "", False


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
                print(f"excluding {chart} {field}: {ref}", file=sys.stderr)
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
        f'      "{scope}": [{{"type": "insecureAcceptAnything"}}],' for scope in scopes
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
            if not is_digest_only(scope):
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
        "    # changing any workload image. On a disconnected install the",
        "    # mirror-rewritten keys derive from global.mirrorRegistry in",
        "    # values-global.yaml (the value the workload charts render).",
        "    # Do not edit by hand.",
        "    - name: pinned",
        "      value: |",
        *[f"        {line}" for line in json_text.splitlines()],
        f"    {MARKER_END}",
    ]


def existing_pinned_keys(path: Path) -> set[str]:
    """Allow-key set of the `pinned` field already spliced in `path`
    (empty when there is none or the file does not parse — the marked
    splice replaces its range wholesale, so a malformed block is not an
    error here).
    """
    try:
        data = yaml.safe_load(path.read_text()) or {}
        for secret in data.get("secrets") or []:
            if not isinstance(secret, dict):
                continue
            if secret.get("name") != "securityPolicyConfig":
                continue
            for field in secret.get("fields") or []:
                if isinstance(field, dict) and field.get("name") == "pinned":
                    value = json.loads(field["value"])
                    return set(value["transports"]["docker"])
    except (OSError, AttributeError, KeyError, TypeError, ValueError, yaml.YAMLError):
        pass
    return set()


def _owning_secret(lines: list[str], index: int) -> int | None:
    """Line index of the `  - name: securityPolicyConfig` entry header
    that owns `lines[index]`, or None when the line sits outside that
    entry (another secret header or a top-level key first)."""
    for i in range(index - 1, -1, -1):
        line = lines[i]
        if line == "  - name: securityPolicyConfig":
            return i
        if line.startswith("  - name: ") or (line and not line.startswith(" ")):
            return None
    return None


def _require_marker_placement(
    path: Path, lines: list[str], start: int, end: int
) -> None:
    """Markers must sit inside the securityPolicyConfig secret entry and
    bracket only that entry's fields (the marked range is replaced
    wholesale, so a misplaced pair must never be written through)."""
    if _owning_secret(lines, start) is None:
        fail(
            f"{path}: AIRGAP-PINNED-POLICY markers are not inside the"
            " securityPolicyConfig secret entry"
        )
    for line in lines[start + 1 : end]:
        if line.startswith("  - name: ") or (line and not line.startswith(" ")):
            fail(
                f"{path}: AIRGAP-PINNED-POLICY block extends past the"
                " securityPolicyConfig entry"
            )


def _require_no_unmanaged_pinned(path: Path, lines: list[str], entry: int) -> None:
    """The legacy insertion path must not coexist with an existing,
    marker-less `pinned` field (that field is hand-maintained —
    inserting the generated one would leave two contradictory keys)."""
    for i in range(entry + 1, len(lines)):
        line = lines[i]
        if line == "    - name: pinned":
            fail(
                f"{path}: securityPolicyConfig already carries a `pinned` field"
                " without AIRGAP-PINNED-POLICY markers — refusing to insert a"
                " second, generated one; adopt the markers (or remove the"
                " hand-maintained field) first"
            )
        if line.startswith("  - name: ") or (line and not line.startswith(" ")):
            break


def _validate_splice_result(path: Path, text: str, policy: dict) -> None:
    """The spliced text must parse and carry exactly one securityPolicy
    `pinned` field — the generated policy itself; diagnostics never
    include field values (the file holds the pattern's secrets)."""
    try:
        data = yaml.safe_load(text) or {}
        entries = [
            secret
            for secret in data.get("secrets") or []
            if isinstance(secret, dict) and secret.get("name") == "securityPolicyConfig"
        ]
        pinned = [
            field
            for secret in entries
            for field in secret.get("fields") or []
            if isinstance(field, dict) and field.get("name") == "pinned"
        ]
        if len(entries) != 1 or len(pinned) != 1:
            fail(
                f"{path}: spliced file would not carry exactly one"
                " securityPolicyConfig `pinned` field"
            )
        if json.loads(pinned[0]["value"]) != policy:
            fail(f"{path}: spliced `pinned` field is not the generated policy")
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" near line {mark.line + 1}" if mark else ""
        fail(f"{path}: spliced file does not parse{where} — refusing to write")
    except (AttributeError, KeyError, TypeError, ValueError):
        fail(f"{path}: spliced `pinned` field malformed — refusing to write")


def _atomic_write(path: Path, text: str) -> None:
    """Atomic same-directory replacement: the splice target holds the
    pattern's secrets, so never truncate it in place (an interrupted
    write would destroy unrelated entries), and never replace a symlink
    with the temp file (write the resolved target, as a plain write
    would). Unchanged content is handled by the caller, which skips the
    write entirely."""
    if path.is_symlink():
        path = path.resolve()
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def splice(path: Path, json_text: str, policy: dict) -> bool:
    """Idempotently (re)write the marked `pinned` field in a
    values-secret file, leaving the rest of the file byte-untouched
    (line endings included). A file from an older template (no markers
    yet) gets the block inserted after the last securityPolicyConfig
    flavour — and only if no hand-maintained `pinned` field exists.
    Returns True when the file was (re)written, False when it already
    had the exact bytes.
    """
    content = path.read_bytes().decode()  # keep CRLF exactly as stored
    had_crlf = "\r\n" in content
    lines = content.replace("\r\n", "\n").split("\n")
    trailing_newline = lines[-1] == ""
    if trailing_newline:
        lines = lines[:-1]

    starts = [i for i, line in enumerate(lines) if line.strip() == MARKER_START]
    ends = [i for i, line in enumerate(lines) if line.strip() == MARKER_END]
    if len(starts) > 1 or len(ends) > 1:
        fail(f"{path}: duplicate AIRGAP-PINNED-POLICY markers found")
    start = starts[0] if starts else None
    end = ends[0] if ends else None

    if start is not None and end is not None:
        if end < start:
            fail(f"{path}: AIRGAP-PINNED-POLICY markers are out of order")
        _require_marker_placement(path, lines, start, end)
        out = lines[:start] + field_block(json_text) + lines[end + 1 :]
    elif start is not None or end is not None:
        fail(f"{path}: only one AIRGAP-PINNED-POLICY marker found")
    else:
        entry = _entry_index(lines)
        _require_no_unmanaged_pinned(path, lines, entry)
        at = _insertion_index(lines, entry)
        out = lines[:at] + field_block(json_text) + lines[at:]

    text = "\n".join(out) + ("\n" if trailing_newline else "")
    if had_crlf:
        text = text.replace("\n", "\r\n")
    _validate_splice_result(path, text, policy)
    if text == content:
        return False
    _atomic_write(path, text)
    return True


def _entry_index(lines: list[str]) -> int:
    """Line index of the `  - name: securityPolicyConfig` entry header."""
    for i, line in enumerate(lines):
        if line == "  - name: securityPolicyConfig":
            return i
    fail("no securityPolicyConfig entry and no pinned markers found")


def _insertion_index(lines: list[str], entry: int) -> int:
    """Line index just past the securityPolicyConfig secret entry —
    after the value block of its LAST field. Generated files carry the
    flavours in template order (ending at redhat-secure-gpg); any other
    field order falls back to the entry's last `- name:` field.
    """
    anchor = None
    for i in range(entry + 1, len(lines)):
        if lines[i].startswith("    - name: "):
            anchor = i
        elif lines[i].startswith("  - name: ") or (
            lines[i] and not lines[i].startswith("  ")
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
        "--values-global",
        type=Path,
        default=VALUES_GLOBAL,
        help=(
            "working-copy values-global.yaml whose global.airgap and"
            " global.mirrorRegistry drive mirror-key generation"
            " (default: the repository's own values-global.yaml)"
        ),
    )
    parser.add_argument(
        "--splice",
        type=Path,
        metavar="FILE",
        help="write the marked `pinned` field into FILE instead of printing",
    )
    args = parser.parse_args()

    mirror, _inert = resolve_mirror(
        args.values_global, os.environ.get("MIRROR_REGISTRY", "")
    )

    images = collect_images(args.charts_dir)
    if not images:
        fail("no workload images found — nothing would be allowed")
    refs: list[str] = []
    for chart, ref in images:
        if not is_digest_only(ref):
            fail(
                f"{chart}: {ref} is not digest-only — pin it by digest"
                " (a tag or tag@digest can never match a digest key)"
            )
        refs.append(ref)

    policy = build_policy(refs, mirror or None)
    text = format_policy(policy)
    check_policy(policy, text)
    keys = len(set(refs))

    if args.splice:
        if not args.splice.is_file():
            fail(f"{args.splice} not found — gen-secrets copies the template first")
        if not mirror:
            existing = existing_pinned_keys(args.splice)
            for key in sorted(existing - set(refs)):
                if any(
                    key.endswith(f"/{repo_path(ref)}") or key.endswith(f"/{ref}")
                    for ref in refs
                ):
                    fail(
                        f"{args.splice}: the existing pinned block carries"
                        f" mirror-rewritten keys from an earlier disconnected run"
                        f" (e.g. {key}) and this run has no mirror root —"
                        " splicing would silently strip them. Generate on the"
                        " disconnected deploy branch or with MIRROR_REGISTRY"
                        " set; edit the marked block by hand only if this"
                        " install is genuinely connected"
                    )
        wrote = splice(args.splice, text, policy)
        mirror_note = f" (+{keys} mirror keys)" if mirror else ""
        state = "spliced" if wrote else "unchanged"
        print(
            f"pinned policy: {keys} allow keys{mirror_note} in {args.splice} ({state})"
        )
    else:
        print(text)


if __name__ == "__main__":
    main()
