# 開発の進め方（ブランチ・PR・コミット規約）

CLAUDE.md（常時読み込まれる）の行数を抑えるため、定型の手順をここに分離した。

## 開発手順

```bash
# 1. feature ブランチを作成
git checkout -b feature/your-feature-name

# 2. コードを変更・コミット
git add <files>
git commit -m "feat: 機能の説明"

# 3. プッシュして PR を作成
git push -u origin feature/your-feature-name

# 4. CI（下の「品質チェック」）が通ったら main へマージ
```

## コミットメッセージ規約
（作者のメールは GitHub の noreply アドレスにする。公開履歴に個人のメールを残さないため）

| プレフィックス | 用途 |
|--------------|------|
| `feat:` | 新機能 |
| `fix:` | バグ修正 |
| `docs:` | ドキュメント |
| `refactor:` | リファクタリング |
| `test:` | テスト追加・修正 |
| `chore:` | ビルド・設定変更 |

## 品質チェック（PR 時に CI が実行）

| チェック | 内容 |
|---------|------|
| ruff（`S`=bandit 相当を含む）・mypy | 静的解析・セキュリティ系の静的解析（`pyproject.toml`） |
| pytest（カバレッジ 90% 未満で失敗） | バックエンドのテスト。CI は PostgreSQL 16（サービスコンテナ。本番は 18）、ローカルは既定で SQLite |
| ESLint（警告 0 が前提）・tsc・Vitest・Playwright | ダッシュボード。ビルド後の CSS へのフォントの埋め込みも検査する（本番の CSP で遮断されるため） |
| gitleaks（`gitleaks.yml`） | コミット範囲のシークレット検出 |
| Semgrep（`semgrep.yml`） | 静的解析（`p/security-audit`・`p/secrets`。CODESCAN と同じルール。検出があれば失敗） |
| Migration（`migration-check.yml`） | PostgreSQL で `upgrade head`・`alembic check`（モデルとのずれ）・`downgrade -1`・再 `upgrade`（`alembic/`・`models.py` の変更時） |
| OSV-Scanner（`osv-scanner-pr.yml`） | 新規導入された依存の脆弱性 |

ダッシュボードは、push の前に `npm run lint`・`npm run test`・`npm run build`・`npm run e2e:typecheck`・`npm run e2e` を流す。
`e2e/` の型は `build` の型チェックの対象外で、`npm run e2e` も型の誤りでは失敗しない。`e2e:typecheck` を省くと、CI で初めて失敗する。

**実行条件（ソースの更新があるときだけ）**: `ci.yml` は先頭の `changes` ジョブで変更ファイルを判定し、
バックエンド（`app/`・`tests/`・`alembic/`・`deploy/zap/`・依存・`pyproject.toml`・`Dockerfile` 等）の変更が
なければ `test` を、`dashboard/` の変更がなければ `dashboard-test`・`dashboard-e2e` を省略する
（`ci.yml` 自体の変更時は両方実行）。Semgrep はドキュメント（`*.md`・`docs/`・`.claude/skills/`）のみの
変更で実行しない。**gitleaks・OSV-Scanner は絞らない**（ドキュメントや設定にもシークレット・依存が入りうる）。
省略はワークフロー単位でなくジョブ単位（必須チェックにしても、省略されたジョブは成功扱いのため、PR は止まらない）。
ダッシュボードの Vercel デプロイ（`deploy.yml`）は従来から `dashboard/**` の変更時のみ、Vercel のプレビュー
ビルドは `dashboard/vercel.json` の `ignoreCommand` で、ダッシュボードに差分がなければ（または Dependabot のブランチなら）スキップする。

**`main` の保護（GitHub のルールセット `protect-main`）**: 削除・強制プッシュの禁止、PR 経由のマージ（必須レビューは 0 人。
自分の PR を自分でマージするため）、必須チェック `Test & Lint (Python 3.13)`・`Dashboard Test & Build`・
`Secret scan (gitleaks)`。Semgrep は変更によって動かないことがあるため、必須にしない（動かない必須チェックは PR を止める）。
「最新に更新してからマージ」は求めない（続けてマージするときに、毎回の再実行が要るため）。設定の監査（`repo_audit`）は、
従来のブランチ保護に加えて、ルールセットの `pull_request`・`required_status_checks` も保護として数える。CodeQL は
GitHub のデフォルト設定（ワークフローファイルなし）で、結果は GitHub のアラートとして取り込む。

定期実行: pip-audit・OSV-Scanner（毎週）、OWASP ZAP（毎週月曜 03:00 JST。`docs/zap-scan.md`）、
DEPSCAN/CODESCAN（毎日）。

依存の向きは `tests/test_dependency_rules.py` が検査する（`auth` は `mcp_server` を、`core` は個別の
ドメインを、CODESCAN・DEPSOPS は DEPSCAN を import してはならない）。新しいモジュールを足す・移すときは、
このテストが通ることを確認する（例外は理由つきでテスト内に明記）。

### 定数と設定の使い分け（ハードコードの方針）

- **変わらない外部サービスの仕様**（OSV・GitHub・CISA の API の URL、HTTP ステータス、検知キーの要素数など）は、
  使うモジュールの先頭に**名前つきの定数**として置く。ステータスは `http.HTTPStatus` を使い、`200`・`404` を直書きしない。
- **DB・API に出る状態の文字列**は、`StrEnum` にする（`PrAction`・`ScanStatus`・`CrawlStatus`・`Severity`）。値は変えず、
  打ち間違いを型検査で見つける。
- **環境ごと・運用で変わる値**（ダッシュボードの URL、トークン、期限、除外リポジトリ）は、`core/config.py` の
  `Settings` に出し、`.env.*` で与える。起動時に検証する。`Settings` は、ドメイン別の部品
  （`core/config_groups/`）を継承して作る。新しい設定は、該当する部品に足す（重複はテストが弾く）。
- 同じ分解（例: `finding_key` を 3 要素に分ける）が複数箇所に出たら、関数にまとめる（`split_dependency_key`）。
- 長い関数は、ルールごとの小さな関数に分け、本体は「行を回して各ルールを呼ぶ」だけにする
  （`codescan/iac_rules/`・`zizmor.py` の例）。リファクタリングの前後で、OpenAPI（`app.openapi()`）が
  一致することを確かめると、外から見える API が変わっていないことを証明できる。

### ローカルで PostgreSQL に対してテストする（CI と同じ条件）

SQLite は文字数の上限・タイムゾーンを検査しないため、DB まわりを変えたときは PostgreSQL でも流す。

```bash
docker run -d --rm --name pgtest -e POSTGRES_PASSWORD=ci-only-password -e POSTGRES_DB=pytest_db -p 55432:5432 postgres:16
DATABASE_URL=postgresql://postgres:ci-only-password@localhost:55432/pytest_db pytest
docker stop pgtest
```
