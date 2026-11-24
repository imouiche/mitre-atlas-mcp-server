"""Moving the server onto a newer ATLAS release.

The package ships a pinned release, so the server works offline and answers
reproducibly. The cost is that a user would otherwise wait for a new package
whenever MITRE publishes. This tool removes that wait: a user can fetch a newer
release themselves, and reverting is deleting a directory.

This is the only tool that touches the network, and only when called.
"""

from __future__ import annotations

from typing import Any

from ..app import mcp
from ..data import refresh as _refresh
from ..data.loader import CACHE_DIR, data_source, get_atlas


@mcp.tool()
def update_atlas_data(release: str | None = None, check_only: bool = False) -> dict[str, Any]:
    """Download a newer ATLAS release and serve it instead of the shipped one.

    Pass a release tag such as "v2026.11", or omit it for the newest published
    release. Pass check_only to see what would happen without changing
    anything.

    The release is installed only if every technique id the surface taxonomy
    names, and every ATLAS mitigation id the CoSAI bridge cites, exists in it.
    ATLAS does retire ids: eight technique ids were removed between 2026.05 and
    2026.10. Without that check an upgrade could quietly shorten a threat model
    rather than failing, so a release that would break those lookups is
    rejected and the current data stays in place.

    Downloaded data lands in ~/.mitre-atlas-mcp-server/data and takes
    precedence from then on. Delete that directory to go back to the release
    shipped with the package.
    """
    before = data_source()
    result = _refresh.refresh(release, dry_run=check_only)
    result["previously_serving"] = before
    result["cache_path"] = str(CACHE_DIR)
    result["revert_with"] = f"rm -rf {CACHE_DIR}"

    if result.get("installed"):
        atlas = get_atlas()
        result["now_serving"] = {
            "release": atlas.release_version,
            "tactics": len(atlas.tactics),
            "techniques": len(atlas.techniques),
            "mitigations": len(atlas.mitigations),
            "case_studies": len(atlas.case_studies),
        }
    return result
