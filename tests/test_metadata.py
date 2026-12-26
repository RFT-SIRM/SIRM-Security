from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_release_metadata_versions_are_identical() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    citation = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
    zenodo = json.loads((ROOT / ".zenodo.json").read_text(encoding="utf-8"))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    package_version = pyproject["project"]["version"]
    citation_version = re.search(r'^version:\s*"([^"]+)"$', citation, re.MULTILINE)
    assert citation_version is not None
    assert package_version == citation_version.group(1)
    assert package_version == zenodo["version"]
    assert f"Release candidate:** {package_version}" in readme
    assert f"## {package_version} " in changelog


def test_readme_local_links_and_badges_resolve() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    targets = re.findall(r'(?:href|src)="([^"]+)"', readme)
    targets.extend(re.findall(r"\]\(([^)]+)\)", readme))

    for target in targets:
        if target.startswith(("https://", "http://", "mailto:", "#")):
            continue
        local_path = target.split("#", 1)[0]
        if local_path:
            assert (ROOT / local_path).is_file(), f"broken README target: {target}"


def test_stream_documentation_keeps_archival_and_media_scopes_separate() -> None:
    container_spec = (ROOT / "docs/STREAM_CONTAINER_SPEC.md").read_text(encoding="utf-8")
    media_spec = (ROOT / "docs/REALTIME_MEDIA.md").read_text(encoding="utf-8")
    architecture = (ROOT / "docs/STREAMING_ARCHITECTURE.md").read_text(encoding="utf-8")

    assert "not a live packet protocol" in container_spec
    assert "does not currently deliver real-time media" in media_spec
    assert "Do not packetize SIRM Stream Container records onto UDP" in architecture
