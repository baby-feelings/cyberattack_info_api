"""言語・実行環境の識別子（DB・API に使う文字列と、表示名）。"""
from app.runtimes.enums import Runtime


def test_runtime_values_are_the_strings_used_by_db_and_api():
    assert [r.value for r in Runtime] == ["python", "nodejs", "flutter", "dart"]


def test_runtime_has_display_label():
    assert [r.label for r in Runtime] == ["Python", "Node.js", "Flutter", "Dart"]
