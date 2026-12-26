from __future__ import annotations

import json
import os
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _read(relative_path: str) -> str:
    path = os.path.join(ROOT, relative_path)
    with open(path, encoding="utf-8") as source:
        return source.read()


def test_release_metadata_versions_are_identical() -> None:
    pyproject = _read("pyproject.toml")
    citation = _read("CITATION.cff")
    zenodo = json.loads(_read(".zenodo.json"))
    readme = _read("README.md")
    changelog = _read("CHANGELOG.md")

    project_section = re.search(
        r"(?ms)^\[project\]\s*(.*?)(?=^\[|\Z)",
        pyproject,
    )
    assert project_section is not None
    package_version = re.search(
        r'^version\s*=\s*"([^"]+)"$',
        project_section.group(1),
        re.MULTILINE,
    )
    assert package_version is not None
    version = package_version.group(1)

    citation_version = re.search(r'^version:\s*"([^"]+)"$', citation, re.MULTILINE)
    assert citation_version is not None
    assert version == citation_version.group(1)
    assert version == zenodo["version"]
    assert f"Release candidate:** {version}" in readme
    assert f"## {version} " in changelog


def test_readme_local_links_and_badges_resolve() -> None:
    readme = _read("README.md")
    targets = re.findall(r'(?:href|src)="([^"]+)"', readme)
    targets.extend(re.findall(r"\]\(([^)]+)\)", readme))

    for target in targets:
        if target.startswith(("https://", "http://", "mailto:", "#")):
            continue
        local_path = target.split("#", 1)[0]
        if local_path:
            assert os.path.isfile(os.path.join(ROOT, local_path)), (
                f"broken README target: {target}"
            )


def test_stream_documentation_keeps_archival_and_media_scopes_separate() -> None:
    container_spec = _read("docs/STREAM_CONTAINER_SPEC.md")
    media_spec = _read("docs/REALTIME_MEDIA.md")
    architecture = _read("docs/STREAMING_ARCHITECTURE.md")

    assert "not a live packet protocol" in container_spec
    assert "does not currently deliver real-time media" in media_spec
    assert "Do not packetize SIRM Stream Container records onto UDP" in architecture


def test_readme_documents_source_install_for_current_candidate() -> None:
    readme = _read("README.md")

    assert "git clone https://github.com/RFT-SIRM/SIRM-Security.git" in readme
    assert "python -m pip install ." in readme
    assert "sirm-security==0.1.0rc2" not in readme
