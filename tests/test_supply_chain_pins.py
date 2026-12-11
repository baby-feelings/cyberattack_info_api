"""供給網の固定（Issue #668）: 依存のハッシュ検証と、ベースイメージのダイジェスト固定を強制する。

- ロック（requirements*.txt）の全パッケージに `--hash=sha256:` が付いていること。pip は、1 件でも
  ハッシュが付いていればハッシュ検証モードになり、レジストリ側で差し替えられた配布物を拒否する
- Dockerfile の `FROM` は `@sha256:` のダイジェストで固定すること（タグは差し替えられうる）
- Dockerfile が、ロックを `--require-hashes` で入れること（ハッシュ欠落を黙って通さない）
"""
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_LOCKS = ["requirements.txt", "requirements-dev.txt"]
_DOCKERFILES = ["Dockerfile", "deploy/zap/Dockerfile.api"]
_REQUIREMENT_LINE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]*==\S+")
_FROM_LINE = re.compile(r"^FROM\s+(\S+)", re.IGNORECASE)
_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


def _requirements_with_hash_counts(lock: str) -> dict[str, int]:
    """ロックの各パッケージ（名前==版 の行）と、その直後の --hash の個数。"""
    counts: dict[str, int] = {}
    current = ""
    for line in (_ROOT / lock).read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if _REQUIREMENT_LINE.match(stripped):
            current = stripped.split()[0]
            counts[current] = 0
        elif stripped.startswith("--hash=sha256:") and current:
            counts[current] += 1
    return counts


def test_every_locked_package_has_hashes():
    for lock in _LOCKS:
        counts = _requirements_with_hash_counts(lock)
        assert counts, f"{lock}: パッケージが 1 件も読めない"
        without_hash = sorted(name for name, n in counts.items() if n == 0)
        assert without_hash == [], f"{lock}: ハッシュの無いパッケージ: {without_hash[:5]}"


def test_dockerfile_base_images_are_pinned_by_digest():
    for dockerfile in _DOCKERFILES:
        stages: set[str] = set()
        for line in (_ROOT / dockerfile).read_text(encoding="utf-8").splitlines():
            m = _FROM_LINE.match(line.strip())
            if not m:
                continue
            image = m.group(1)
            # マルチステージの内部参照（FROM <ステージ名>）や scratch は対象外
            if image.lower() != "scratch" and image not in stages:
                assert _DIGEST.search(image), f"{dockerfile}: ダイジェスト固定が無い: {image}"
            alias = re.search(r"\bAS\s+(\S+)", line, re.IGNORECASE)
            if alias:
                stages.add(alias.group(1))


def test_dockerfiles_install_the_lock_with_require_hashes():
    for dockerfile in _DOCKERFILES:
        text = (_ROOT / dockerfile).read_text(encoding="utf-8")
        installs = [
            line for line in text.splitlines()
            if "pip install" in line and "requirements.txt" in line
        ]
        assert installs, f"{dockerfile}: requirements.txt のインストール行が無い"
        for line in installs:
            assert "--require-hashes" in line, (
                f"{dockerfile}: --require-hashes が無い: {line.strip()}"
            )
