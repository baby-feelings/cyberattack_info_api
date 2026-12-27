"""Android のビルド環境（targetSdk・Gradle・Android Gradle Plugin・Kotlin）の検出。"""
import re

from app.runtimes.detector.base import DetectedRuntime, lines_of, to_cycle
from app.runtimes.enums import Runtime

# build.gradle の `targetSdk = 36` / `targetSdkVersion 36`（`flutter.targetSdkVersion` は読まない）
_TARGET_SDK_RE = re.compile(r"^\s*targetSdk(?:Version)?(?:\s*=\s*|\s+)(\d{1,3})\s*(?://.*)?$")
# `id("com.android.application") version "8.7.3"`
_GRADLE_PLUGIN_RE = re.compile(
    r"^\s*id\s*\(?\s*[\"'](com\.android\.application|org\.jetbrains\.kotlin\.android)[\"']"
    r"\s*\)?\s*version\s*[\"']([^\"']{1,40})[\"']"
)
_GRADLE_PLUGINS = {
    "com.android.application": Runtime.AGP,
    "org.jetbrains.kotlin.android": Runtime.KOTLIN,
}
# gradle-wrapper.properties の `distributionUrl=.../gradle-8.12-all.zip`
_GRADLE_WRAPPER_RE = re.compile(
    r"^\s*distributionUrl\s*=.{0,200}gradle-(\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)-(?:all|bin)\.zip"
)


def detect_gradle_build(path: str, content: str) -> list[DetectedRuntime]:
    """`build.gradle(.kts)`・`settings.gradle(.kts)` の targetSdk と、AGP・Kotlin の版。"""
    found = []
    for line in lines_of(content):
        target = _TARGET_SDK_RE.match(line)
        if target:
            found.append(DetectedRuntime(Runtime.ANDROID_TARGET_SDK, target.group(1), path, True))
        plugin = _GRADLE_PLUGIN_RE.match(line)
        if plugin:
            runtime = _GRADLE_PLUGINS[plugin.group(1)]
            cycle = to_cycle(runtime, plugin.group(2))
            if cycle:
                found.append(DetectedRuntime(runtime, cycle, path, True))
    return found


def detect_gradle_wrapper(path: str, content: str) -> list[DetectedRuntime]:
    for line in lines_of(content):
        match = _GRADLE_WRAPPER_RE.match(line)
        cycle = to_cycle(Runtime.GRADLE, match.group(1)) if match else None
        if cycle:
            return [DetectedRuntime(Runtime.GRADLE, cycle, path, True)]
    return []
