"""Download a newer ATLAS release into the user cache, if it is safe to use.

The package ships a pinned ATLAS release so the server works offline and
answers reproducibly. That leaves users waiting on a new package whenever MITRE
publishes, which is the one thing the vendored approach costs. This module
removes that wait without giving up the guarantee: a user can fetch a newer
release themselves, and the server only switches to it once it is known to
work.

The check matters because ATLAS removes ids, not only adds them. Across
2026.05 to 2026.10 it retired eight technique ids, including the three
AML.T0024 sub-techniques. The surface taxonomy and the CoSAI bridge both name
ids directly, so an unchecked upgrade could silently shorten a threat model
rather than failing. Nothing is installed unless every id those two depend on
resolves in the candidate release.

Network access happens only when this is called. Serving never touches the
network.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

import yaml

from .loader import CACHE_DIR, VENDORED_DIR, AtlasData, get_atlas

RELEASES_API = "https://api.github.com/repos/mitre-atlas/atlas-data/releases"
ASSET_URL = "https://github.com/mitre-atlas/atlas-data/releases/download/{tag}/ATLAS-{ver}.yaml"
REQUIRED_COLLECTIONS = ("tactics", "techniques", "mitigations", "case-studies", "relationships")

_TIMEOUT = 60


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "mitre-atlas-mcp-server"})
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return resp.read()


def latest_release_tag() -> str:
    """Newest release tag published by mitre-atlas/atlas-data."""
    data = json.loads(_fetch(RELEASES_API))
    if not data:
        raise RuntimeError("the atlas-data releases API returned nothing")
    return data[0]["tag_name"]


def validate(candidate: AtlasData) -> dict[str, Any]:
    """Check a candidate release against everything that names an id directly.

    Returns a report rather than raising, so a caller can explain precisely
    which ids would break instead of just refusing.
    """
    # Imported here: profile and cosai_loader both sit above this module, and
    # importing them at module scope would make data.loader depend upwards.
    from ..profile import SURFACES
    from .cosai_loader import get_cosai

    problems: list[str] = []

    missing_fmt = [c for c in REQUIRED_COLLECTIONS if not candidate.raw.get(c)]
    if missing_fmt:
        problems.append(f"missing collections: {missing_fmt}")
    if not str(candidate.format_version).startswith("6."):
        problems.append(
            f"format-version {candidate.format_version!r} is not 6.x; the loader targets 6.x"
        )

    seeds = {t for s in SURFACES for t in s.techniques}
    missing_seeds = sorted(seeds - set(candidate.techniques))
    if missing_seeds:
        problems.append(
            f"{len(missing_seeds)} surface taxonomy technique ids no longer exist: {missing_seeds}"
        )

    cosai = get_cosai()
    cited = cosai.all_cited_atlas_ids()
    missing_mit = sorted(set(cited["mitigations"]) - set(candidate.mitigations))
    if missing_mit:
        problems.append(
            f"{len(missing_mit)} ATLAS mitigation ids cited by CoSAI no longer exist: {missing_mit}"
        )

    return {
        "ok": not problems,
        "problems": problems,
        "release": candidate.release_version,
        "format_version": candidate.format_version,
        "counts": {
            "tactics": len(candidate.tactics),
            "techniques": len(candidate.techniques),
            "mitigations": len(candidate.mitigations),
            "case_studies": len(candidate.case_studies),
        },
        "taxonomy_seeds_checked": len(seeds),
        "cosai_mitigation_ids_checked": len(cited["mitigations"]),
    }


def install(tag: str, body: bytes, report: dict[str, Any]) -> Path:
    """Write a validated release into the cache, atomically."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CACHE_DIR) as tmp:
        staging = Path(tmp)
        (staging / "ATLAS.yaml").write_bytes(body)
        (staging / "RELEASE").write_text(f"{tag}\n", encoding="utf-8")
        (staging / "VALIDATION.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        for name in ("ATLAS.yaml", "RELEASE", "VALIDATION.json"):
            shutil.move(str(staging / name), str(CACHE_DIR / name))
    get_atlas.cache_clear()
    return CACHE_DIR


def clear_cache() -> bool:
    """Delete the cache so the vendored release takes over again."""
    existed = (CACHE_DIR / "ATLAS.yaml").exists()
    if CACHE_DIR.exists():
        shutil.rmtree(CACHE_DIR, ignore_errors=True)
    get_atlas.cache_clear()
    return existed


def refresh(tag: str | None = None, *, dry_run: bool = False) -> dict[str, Any]:
    """Fetch a release, validate it, and install it when it checks out."""
    try:
        resolved = tag or latest_release_tag()
    except (OSError, RuntimeError, ValueError) as exc:
        # OSError covers URLError, HTTPError and bare socket and timeout
        # errors; ValueError covers a malformed JSON response.
        return {"installed": False, "error": f"could not reach the atlas-data releases API: {exc}"}

    resolved = resolved if resolved.startswith("v") else f"v{resolved}"
    version = resolved.lstrip("v")

    vendored = (VENDORED_DIR / "RELEASE").read_text(encoding="utf-8").strip()
    if resolved == vendored and not (CACHE_DIR / "ATLAS.yaml").exists():
        return {
            "installed": False,
            "release": resolved,
            "already_current": True,
            "message": f"{resolved} is the release shipped with this package; nothing to download.",
        }

    try:
        body = _fetch(ASSET_URL.format(tag=resolved, ver=version))
    except OSError as exc:
        return {"installed": False, "release": resolved, "error": f"download failed: {exc}"}

    try:
        candidate = AtlasData(yaml.safe_load(body))
    except Exception as exc:  # noqa: BLE001 - any parse failure is a rejection
        return {"installed": False, "release": resolved, "error": f"unusable asset: {exc}"}

    report = validate(candidate)
    if not report["ok"]:
        return {
            "installed": False,
            "release": resolved,
            "validation": report,
            "message": (
                "Release rejected; the server is still serving the previous data. "
                "The ids this server depends on are not all present in that release."
            ),
        }

    if dry_run:
        return {"installed": False, "release": resolved, "validation": report, "dry_run": True}

    install(resolved, body, report)
    return {"installed": True, "release": resolved, "validation": report, "path": str(CACHE_DIR)}
