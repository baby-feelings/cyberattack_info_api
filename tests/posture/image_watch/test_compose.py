"""compose ファイルからのイメージの読み取りのテスト。"""
import pytest

from app.posture.image_watch.compose import ComposeFile
from app.posture.image_watch.image_file import ImageFileError
from app.posture.image_watch.reference import ImageReference


@pytest.mark.parametrize("path", [
    "docker-compose.yml", "deploy/docker-compose.prod.yaml", "compose.yaml", "compose.dev.yml",
    "docker-compose-ci.yml",
])
def test_compose_files_are_candidates(path):
    assert ComposeFile.is_candidate(path)


@pytest.mark.parametrize("path", ["composer.yml", "ci.yml", "docker-compose.md", "compose/app.yml"])
def test_other_files_are_not_candidates(path):
    assert not ComposeFile.is_candidate(path)


@pytest.mark.parametrize(("text", "name", "tag"), [
    ("grafana/grafana:13.4.1", "grafana/grafana", "13.4.1"),
    ("docker.io/library/caddy:2.11.9", "caddy", "2.11.9"),
    ("docker.io/prom/prometheus:v3.17.0", "prom/prometheus", "v3.17.0"),
    ("caddy", "caddy", "latest"),
    ("localhost:5000/app", "localhost:5000/app", "latest"),
    ("localhost:5000/app:1.2.3", "localhost:5000/app", "1.2.3"),
    ("caddy:2.11.9@sha256:abcdef", "caddy", "2.11.9"),
    ("caddy@sha256:abcdef", "caddy", "latest"),
    ("caddy:${CADDY_TAG:-2.11.9}", "caddy", "2.11.9"),
    ("caddy:${CADDY_TAG:?required}", "caddy", "${CADDY_TAG}"),
])
def test_parses_image_references(text, name, tag):
    ref = ImageReference.parse(text)
    assert (ref.name, ref.tag) == (name, tag)


def _images(content: str) -> list[str]:
    return [str(ref) for ref in ComposeFile("compose.yml", content).images()]


def test_lists_images_and_skips_built_ones():
    assert _images("""
services:
  app:
    build: .
    image: my/app:1.0.0
  web:
    image: caddy:2.11.9
  web2:
    image: caddy:2.11.9
  odd: null
""") == ["caddy:2.11.9"]


def test_compose_specific_tags_do_not_break_parsing():
    assert _images("""
services:
  web:
    image: caddy:2.11.9
    ports: !reset []
""") == ["caddy:2.11.9"]


@pytest.mark.parametrize("content", ["", "a: 1", "services: []", "- x"])
def test_files_without_services_have_no_images(content):
    assert _images(content) == []


def test_broken_yaml_raises():
    with pytest.raises(ImageFileError):
        _images("services: [")
