# Android のビルド環境と本番 PostgreSQL の版の監視（設計）

2026-12-27。監視の抜けを埋める 5 件のうちの 1 件目。

## 目的
- 運用中の Android アプリが、Google Play の要件やサポート切れで更新を公開できなくなる前に気づく。
- 本番の PostgreSQL（Neon）のサポート期限に気づく。

## 目標と、しないこと
- 目標: targetSdk・Gradle・Android Gradle Plugin（AGP）・Kotlin・Java（ビルドに使う JDK）・本番 PostgreSQL を
  「言語・実行環境」の画面と通知に加える。
- しないこと: 版の自動更新、依存ライブラリの監視（別の仕組み）、ほかのアプリの本番 DB への接続。

## 方式の比較
| 案 | 内容 | 長所と短所 |
|---|---|---|
| **A（採用）** | 今の RUNTIME に種類を足す | 検出・判定・画面・通知を使える |
| B | 「Android」の画面とジョブを新設 | 分かりやすいが、同じ仕組みが二重になる |

## 検出（`app/runtimes/detector.py`）
| 種類 | 読むファイル | 書き方 |
|---|---|---|
| targetSdk | `build.gradle(.kts)` | `targetSdk = 36`（`targetSdkVersion 36`）。数字でないもの（`flutter.targetSdkVersion`）は読まない |
| Gradle | `gradle-wrapper.properties` | `distributionUrl` の `gradle-8.12-all.zip` |
| AGP | `settings.gradle(.kts)`・`build.gradle(.kts)` | `id("com.android.application") version "8.7.3"` |
| Kotlin | 同上 | `id("org.jetbrains.kotlin.android") version "2.1.0"` |
| Java | `.github/workflows/*` | `java-version: '21'` |
| PostgreSQL | 本番 DB への問い合わせ | `server_version`。このリポジトリの行として記録（PostgreSQL 接続のときだけ） |

## 最新版と期限（`eol_client.py`）
- Gradle・Kotlin・Java（`eclipse-temurin`）・PostgreSQL: endoflife.date。
- AGP: Google Maven の `maven-metadata.xml`。期限の情報はないので、新しい系列の有無だけ（安定版のみ）。
- targetSdk: 取得元はなく、設定値 `ANDROID_MIN_TARGET_SDK`（既定 36）。Google Play は 2026-08-31 から、
  新規の公開と更新に API 36 以上を要求する（developer.android.com/google/play/requirements/target-sdk）。

## 判定と表示
- 期限のあるものは、今の判定（終了・180 日以内・推奨より古い・最新）を使う。Java の推奨は LTS だけ。
- targetSdk は、最低値未満なら対応が必要（画面の文言は「要件未満」）、以上なら最新。
  次の要件が出たら、設定値を人が上げる（要件のページは自動で読まない。建て付けの変化に弱いため）。
- 画面は、言語の絞り込みに種類が増えるだけ。通知は今の RUNTIME と同じ（Slack）。

## アプリ側の変更（4 件: baby_immunity・parent_diary・baby_compass・babysmile_iyrics）
- `targetSdk = flutter.targetSdkVersion` を数字にする。
- **値は、今のビルドで実際に使われている値を調べてから決め、下げない。** 36 未満なら 36 にして、PR で明記する。
- 以後、Flutter を上げても targetSdk は自動で変わらない。上げる時期は、この監視が知らせる。

## 失敗の扱い
- 取得元の 1 つが失敗しても、ほかは更新し、前回の内容を残す（今と同じ）。
- DB の版の問い合わせに失敗したら、ログに残して、ほかの検出は続ける。

## テスト
検出（書き方ごと・数字でない指定）、取得（応答の見本）、判定（targetSdk の境界・Java の LTS）、画面の絞り込み。

## 制約と注意
- CI に `java-version` がないアプリ（手元でビルドする 2 件）の Java は、検出できない。画面には出ない。
- Kotlin などは、追加の直後に「更新あり」「サポート終了」が出る可能性がある。

## 実装に任せること
クラスの分け方、表示名、テストの作り。
