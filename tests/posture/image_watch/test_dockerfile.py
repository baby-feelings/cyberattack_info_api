"""Dockerfile からのベースイメージの読み取りのテスト。"""
import pytest

from app.posture.image_watch.dockerfile import Dockerfile


@pytest.mark.parametrize("path", [
    "Dockerfile", "backend/Dockerfile", "backend/Dockerfile.train", "deploy/api.Dockerfile",
])
def test_dockerfiles_are_candidates(path):
    assert Dockerfile.is_candidate(path)


@pytest.mark.parametrize("path", ["app/dockerfile.py", "Dockerfile/readme.md", "compose.yml"])
def test_other_files_are_not_candidates(path):
    assert not Dockerfile.is_candidate(path)


def _images(content: str) -> list[str]:
    return [str(ref) for ref in Dockerfile("Dockerfile", content).images()]


@pytest.mark.parametrize(("line", "expected"), [
    ("FROM python:3.13.18-slim", "python:3.13.18-slim"),
    ("from python:3.13.18-slim as base", "python:3.13.18-slim"),
    ("FROM --platform=linux/arm64 python:3.13.18-slim", "python:3.13.18-slim"),
    ("FROM python:3.13.18-slim@sha256:168d3a5d", "python:3.13.18-slim"),
    ("FROM \\\n  python:3.13.18-slim", "python:3.13.18-slim"),
    ("FROM python", "python:latest"),
])
def test_reads_the_base_image(line, expected):
    assert _images(f"# comment\n{line}\nRUN true\n") == [expected]


def test_skips_stage_references_scratch_and_duplicates():
    assert _images("""
FROM node:22-alpine AS Builder
RUN npm ci
FROM builder AS test
FROM node:22-alpine
COPY --from=builder /app /app
FROM scratch
""") == ["node:22-alpine"]


def test_a_stage_name_defined_later_is_an_external_image():
    # ステージは、定義より後の行からしか参照できない
    assert _images("FROM caddy\nFROM python:3.13.18 AS caddy\n") == [
        "caddy:latest", "python:3.13.18",
    ]


@pytest.mark.parametrize("line", ["FROM python:${VERSION}", "FROM python:$VERSION"])
def test_versions_from_arg_are_not_guessed(line):
    (ref,) = Dockerfile("Dockerfile", f"ARG VERSION=3.13.18\n{line}\n").images()
    assert ref.name == "python"
    assert ref.version is None


def test_from_inside_a_continued_command_is_not_an_image():
    assert _images('FROM python:3.13.18\nRUN psql -c "SELECT 1 \\\n  FROM users"\n') == [
        "python:3.13.18",
    ]
