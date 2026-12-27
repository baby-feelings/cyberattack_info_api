"""Android のビルド環境（targetSdk・Gradle・AGP・Kotlin・Java）の検出のテスト。"""
import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")

import pytest  # noqa: E402

from app.runtimes.detector import detect_runtimes, is_candidate  # noqa: E402
from app.runtimes.enums import Runtime  # noqa: E402


def _found(path, content):
    return [(d.runtime, d.cycle, d.pinned) for d in detect_runtimes(path, content)]


class TestGradleFiles:
    @pytest.mark.parametrize("line", [
        "        targetSdk = 36", "        targetSdk 36", "        targetSdkVersion 36",
        "        targetSdkVersion = 36",
    ])
    def test_reads_a_numeric_target_sdk(self, line):
        assert _found("android/app/build.gradle.kts", line) == [
            (Runtime.ANDROID_TARGET_SDK, "36", True)]

    @pytest.mark.parametrize("line", [
        "targetSdk = flutter.targetSdkVersion", "compileSdk = 36", "// targetSdk = 30",
    ])
    def test_ignores_non_numeric_and_other_settings(self, line):
        assert _found("android/app/build.gradle", line) == []

    def test_reads_the_plugin_versions(self):
        content = (
            '    id("com.android.application") version "8.7.3" apply false\n'
            "    id 'org.jetbrains.kotlin.android' version '2.1.0' apply false\n"
            '    id("kotlin-android")\n'
        )
        assert _found("android/settings.gradle.kts", content) == [
            (Runtime.AGP, "8.7", True), (Runtime.KOTLIN, "2.1", True)]

    def test_reads_the_gradle_wrapper(self):
        line = "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.12-all.zip"
        assert _found("android/gradle/wrapper/gradle-wrapper.properties", line) == [
            (Runtime.GRADLE, "8", True)]

    @pytest.mark.parametrize("path", [
        "android/app/build.gradle", "android/settings.gradle.kts",
        "a/gradle/wrapper/gradle-wrapper.properties",
    ])
    def test_build_files_are_candidates(self, path):
        assert is_candidate(path)


class TestJavaInWorkflows:
    def test_reads_java_version(self):
        assert _found(".github/workflows/ci.yml", '          java-version: "21" # emulator') == [
            (Runtime.JAVA, "21", True)]

    def test_ignores_a_matrix_expression(self):
        assert _found(".github/workflows/ci.yml", "  java-version: ${{ matrix.java }}") == []
