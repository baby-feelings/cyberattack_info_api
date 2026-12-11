# 検知リポジトリの基底クラス化と小さな整理(設計)

## 目的(why)
`DependencyFindingRepository.upsert` と `CodeFindingRepository.upsert` は、骨格がほぼ同じ約 58 行の重複。
`delete_old_resolved` も、モデルと保持日数の設定以外は同じ。新しい種類の検知を足すとき、骨格を写さずに済むようにする。

## ゴール / 非ゴール
- ゴール: 重複の解消。外から見える挙動(API・DB の更新結果)は変えない。
- 非ゴール: `resolve_stale` の共通化(DEPSCAN は「オーナーの接頭辞」、CODESCAN は「1 リポジトリ + 失敗したツール」で規則が違う)。
- アンチゴール: 再発時・未解決時の更新項目が 1 つでも変わること。

## 方式(Approaches)
- A. Template Method の基底クラス(採用)。`CrawlJob`・`Notifier` と同じ形で、`core/findings/` に置く。
- B. 設定を渡す部品(Composition)。見送り: 更新項目を返す関数を 2 つ渡す形になり、今回の規模では A より読みやすくならない。

## 設計
- `app/core/findings/finding_repository.py` に `FindingRepository[M]` を置く。
  - 基底が持つ: `upsert`(重複除去 → 既存検索 → 新規挿入 / 再発 / 未解決の更新)、`delete_old_resolved`。
  - サブクラスが書く: 対象モデル、保持日数の設定、既存を探す条件、未解決のとき何を更新するか。
  - 再発時のフック `_on_reopen(existing)`(既定は何もしない)。DEPSCAN だけが `reopened_at` を記録する。
- `resolve_stale`・`sync`・`SyncResult`・`key_of` は各ドメインに残す。
- 併せて、`depscan/router.py`(306 行)を 4 つのルーター(一覧・統計・資産コンテキスト・SBOM)に分け、
  URL・パラメータ・応答は変えない。`auth/github_router.py` の `max_age=600` に名前を付ける。

## 進め方・検証
1. 現在の挙動を固定するテスト(新規・再発・未解決の更新・同一キーの重複・保持期間の削除。両ドメイン)を、足りない分だけ足す。
2. テストが通ったまま基底クラスへ移す。基底を一時的に壊して、テストが落ちることを確かめる。
3. ルーターは、分割の前後で、全 URL の応答(OpenAPI のパスとメソッド)を比べる。
4. PR は 3 つ(リポジトリ・ルーター・定数)。各 PR で ruff・mypy・pytest を新しく実行する。

## ビルダーに任せること(私の判断)
- 基底クラスの型パラメータの付け方、フック名の細部。
