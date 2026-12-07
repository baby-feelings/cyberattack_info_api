# テスト環境・テストデータへの実データ混入の棚卸し

検証環境・テストデータ・CI に、実データや本番の認証情報が混ざっていないかを確認する（Issue #614）。
2026 年の大規模漏えいで、本番ではなく検証環境が入口になった事例が多いため。

## 確認項目（新規アプリの追加時も、同じ項目を確認する）

| # | 項目 | 確認の方法（リポジトリの読み取りだけで足りる） |
|---|---|---|
| 1 | 検証用と本番用の Firebase プロジェクトが分かれている | `.firebaserc` の `default`・`dev`・`prod` の別名 |
| 2 | 開発・テスト用の環境設定が、本番のプロジェクトを指していない | `.env.*`・`--dart-define`・`firebase.json` の `PROJECT_ID` |
| 3 | 環境ファイルに、秘密の値を含めていない | `git ls-files` で `.env*`・サービスアカウント・`*.pem`・`*.key` を探し、値を伏せて読む |
| 4 | テスト・フィクスチャ・モックに、実在の個人情報がない | テストのファイルから、メールアドレス・電話番号・実名を grep し、`example.com` 等の架空のものか判定 |
| 5 | CI が、本番の鍵・認証情報を使っていない | `.github/workflows/` の `secrets.*`・`credentials`・本番のプロジェクト ID |
| 6 | CI・E2E が、エミュレーターか開発用プロジェクトに向いている | E2E の設定・`--dart-define=USE_FIREBASE_EMULATOR` |
| 7 | 検証環境のルールが、本番より緩くない | `firestore.rules`・`storage.rules` が 1 つで、両環境に同じものを出している |
| 8 | 既定の Firebase プロジェクトが、開発用になっている（誤って本番へ出さない） | `.firebaserc` の `default` |

**リポジトリから確認できないこと**（Firebase コンソールの操作が要る。必要になったとき、人が確認する）:
- 開発用 Firestore に、本番のデータのコピーが置かれていないか
- 開発環境の認証（許可するメール・ログイン方法）が、本番より緩くないか

## 結果（2026-12-08・運用中の 10 リポジトリ）

| リポジトリ | 1 分離 | 2 本番を指さない | 3 秘密 | 4 実データ | 5 CI の鍵 | 6 | 7 ルール | 8 既定 |
|---|---|---|---|---|---|---|---|---|
| baby_compass | ○ | ○ | ○ | ○ | ○ | ○ | ○ | 本番 |
| baby_vehicles | ○ | ○ | ○ | ○ | ○ | ○ | ○ | 開発 |
| baby_immunity | ○ | ○ | ○ | ○ | ○ | ○ | ○ | 本番 |
| babysmile_iyrics | ○ | ○ | ○ | ○ | ○ | ○ | ○ | 開発 |
| parent_diary | ○ | ○ | ○ | ○ | ○ | ○ | ○ | 開発 |
| todo-app | ○ | ○ | ○ | ○ | ○ | ○ | ○ | 本番 |
| babysmile_portfolio | 対象外（Firebase 無し） | ○ | ○ | ○ | ○ | － | － | － |
| crypto_forecast | 対象外（Firebase 無し） | ○ | ○ | ○ | ○ | － | － | － |
| pi-watcher | 対象外（Firebase 無し） | ○ | ○ | ○ | ○ | － | － | － |
| cyberattack_info_api | 対象外（Firebase 無し） | ○ | ○ | ○ | ○ | － | － | － |

○ = 問題なし。 － = 該当しない。

### 確認した内容と、判断
- **環境ファイル**: 追跡されているのは baby_compass（`functions/.env.*`。プロジェクト ID の別名のみ）と
  baby_vehicles（`.env*`）だけ。baby_vehicles の `.env.dev`・`.env.development` は開発用
  （`baby-vehicles-dev`）、`.env.production` だけが本番（`baby-vehicles-prod`）を指す。
  Firebase の Web の API キーは公開前提の値で、秘密ではない（アクセス制御はルールと認証で行う）。
- **テストデータ**: メールアドレスは、`a@x.com`・`taro@gmail.com`・`sender@gmail.com` など、
  架空の値だけ。実在の個人情報は見つからなかった（crypto_forecast の `sender@gmail.com` は
  通知の送信元を差し替えるテストの値）。
- **CI**: アプリ側のワークフローは、本番の鍵を使わない。`GH_TOKEN` は実行ごとの `github.token`。
  crypto_forecast は、ワークフローが秘密情報を使わない設計（コメントで明記）。
- **本番を指すもの（意図どおり）**: baby_immunity の `data-monitor.yml` は、本番の公開 API を
  読み取りで監視する（データ取得の異常検知が目的）。ZAP は、開発用（`baby-immunity-dev`）に向く。
- **ルール**: `firestore.rules`・`storage.rules` は 1 つで、開発・本番に同じものを出す。
  開発だけが緩い状態にならない。

### 見つけた注意点（問題ではない・Issue にしない）
- baby_compass・baby_immunity・todo-app は、`.firebaserc` の既定が**本番**。`--project` を付けずに
  `firebase deploy` すると、本番へ出る。デプロイは、開発用を先に出し、本番は明示する運用で、
  記録済み（各アプリの手順）。既定を開発用に変えるかは、各アプリの運用で決める。

## 継続して確認する方法
- 新しいアプリを追加するとき、上の確認項目 1〜8 を確認し、結果の表に 1 行足す（`app-lifecycle` の登録と同時）。
- CODESCAN（gitleaks）が、秘密の値の混入を継続して検知する。環境ファイルの追加・テストデータの変更が
  大きいときは、この表を見直す。
