"""Updating the served ATLAS release, and refusing to break the taxonomy.

The network is not touched here. Candidate releases are built in memory or
copied from the vendored file, so these run offline like the rest of the suite.
"""

from __future__ import annotations

import copy
import json
import shutil

import pytest
import yaml

from mitre_atlas_mcp.data import loader, refresh
from mitre_atlas_mcp.data.loader import AtlasData, get_atlas
from mitre_atlas_mcp.profile import SURFACES


@pytest.fixture
def cache(tmp_path, monkeypatch):
    """Point the cache at a temp dir and leave the loader cache clean."""
    d = tmp_path / "data"
    monkeypatch.setattr(loader, "CACHE_DIR", d)
    monkeypatch.setattr(refresh, "CACHE_DIR", d)
    get_atlas.cache_clear()
    yield d
    get_atlas.cache_clear()


@pytest.fixture(scope="module")
def vendored_raw():
    return yaml.safe_load((loader.VENDORED_DIR / "ATLAS.yaml").read_text())


# -- precedence -----------------------------------------------------------


def test_vendored_is_used_when_no_cache_exists(cache):
    assert loader.active_data_dir() == loader.VENDORED_DIR
    assert loader.data_source()["source"] == "vendored"


def test_cache_wins_over_vendored(cache):
    cache.mkdir(parents=True)
    shutil.copy(loader.VENDORED_DIR / "ATLAS.yaml", cache / "ATLAS.yaml")
    (cache / "RELEASE").write_text("v9999.01\n")
    assert loader.active_data_dir() == cache
    src = loader.data_source()
    assert src["source"] == "cache"
    assert src["release"] == "v9999.01"
    assert src["vendored_release"] == "v2026.10"


def test_deleting_the_cache_reverts_to_vendored(cache):
    cache.mkdir(parents=True)
    shutil.copy(loader.VENDORED_DIR / "ATLAS.yaml", cache / "ATLAS.yaml")
    assert loader.data_source()["source"] == "cache"
    assert refresh.clear_cache() is True
    assert loader.data_source()["source"] == "vendored"
    # Clearing an absent cache is not an error.
    assert refresh.clear_cache() is False


# -- validation -----------------------------------------------------------


def test_validation_accepts_the_vendored_release(vendored_raw):
    report = refresh.validate(AtlasData(vendored_raw))
    assert report["ok"], report["problems"]
    assert report["taxonomy_seeds_checked"] == len({t for s in SURFACES for t in s.techniques})
    assert report["cosai_mitigation_ids_checked"] == 13


def test_validation_rejects_a_release_missing_a_taxonomy_id(vendored_raw):
    """ATLAS retires ids: 8 went away between 2026.05 and 2026.10.

    Dropping one the taxonomy names must be refused, because the alternative is
    a threat model that silently returns fewer techniques.
    """
    raw = copy.deepcopy(vendored_raw)
    victim = SURFACES[0].techniques[0]
    del raw["techniques"][victim]
    report = refresh.validate(AtlasData(raw))
    assert not report["ok"]
    assert any(victim in p for p in report["problems"])


def test_validation_rejects_a_release_missing_a_cosai_mitigation(vendored_raw):
    from mitre_atlas_mcp.data.cosai_loader import get_cosai

    raw = copy.deepcopy(vendored_raw)
    victim = get_cosai().all_cited_atlas_ids()["mitigations"][0]
    del raw["mitigations"][victim]
    report = refresh.validate(AtlasData(raw))
    assert not report["ok"]
    assert any(victim in p for p in report["problems"])


def test_validation_rejects_an_unsupported_format_version(vendored_raw):
    raw = copy.deepcopy(vendored_raw)
    raw["format-version"] = "7.0.0"
    report = refresh.validate(AtlasData(raw))
    assert not report["ok"]
    assert any("format-version" in p for p in report["problems"])


# -- install --------------------------------------------------------------


def test_install_switches_the_served_release(cache, vendored_raw):
    body = (loader.VENDORED_DIR / "ATLAS.yaml").read_bytes()
    report = refresh.validate(AtlasData(vendored_raw))
    refresh.install("v9999.02", body, report)

    assert loader.data_source()["release"] == "v9999.02"
    assert get_atlas().release_version == "2026.10"  # content, not the tag
    saved = json.loads((cache / "VALIDATION.json").read_text())
    assert saved["ok"] is True


def test_install_leaves_no_staging_directory_behind(cache, vendored_raw):
    body = (loader.VENDORED_DIR / "ATLAS.yaml").read_bytes()
    refresh.install("v9999.03", body, refresh.validate(AtlasData(vendored_raw)))
    leftovers = [p.name for p in cache.iterdir() if p.is_dir()]
    assert leftovers == []


# -- the tool -------------------------------------------------------------


def test_tool_reports_already_current_without_downloading(cache, monkeypatch):
    from mitre_atlas_mcp.tools.data import update_atlas_data

    monkeypatch.setattr(refresh, "latest_release_tag", lambda: "v2026.10")
    monkeypatch.setattr(
        refresh, "_fetch", lambda url: pytest.fail(f"should not have downloaded {url}")
    )
    out = update_atlas_data()
    assert out["installed"] is False
    assert out["already_current"] is True
    assert "revert_with" in out


def test_tool_surfaces_a_network_failure_as_a_message(cache, monkeypatch):
    from mitre_atlas_mcp.tools.data import update_atlas_data

    def boom():
        raise OSError("no route to host")

    monkeypatch.setattr(refresh, "latest_release_tag", boom)
    out = update_atlas_data()
    assert out["installed"] is False
    assert "could not reach" in out["error"]


def test_get_atlas_info_reports_which_copy_is_live(cache):
    """The README promises this, so it is asserted."""
    from mitre_atlas_mcp.tools.reference import get_atlas_info

    info = get_atlas_info()
    assert info["data_source"]["source"] == "vendored"
    assert info["data_source"]["vendored_release"] == "v2026.10"

    cache.mkdir(parents=True)
    shutil.copy(loader.VENDORED_DIR / "ATLAS.yaml", cache / "ATLAS.yaml")
    (cache / "RELEASE").write_text("v9999.04\n")
    get_atlas.cache_clear()
    info = get_atlas_info()
    assert info["data_source"]["source"] == "cache"
    assert info["data_source"]["release"] == "v9999.04"
    assert info["data_source"]["vendored_release"] == "v2026.10"
