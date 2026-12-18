# KEV 掲載なのに OSV が依存に紐付けない勧告の「要確認の候補」（Issue #695）

`app/depscan/scan/unmatched_kev.py`・`unmatched_kev_notifier.py`。DEPSCAN（`SKILL.md`）の補足。

## なぜ要るか
DEPSCAN は OSV の `querybatch` に「パッケージ名・エコシステム・版」を渡して照合する。ところが、OSV の
CVE 由来の勧告には、`affected.package` が無く、Git の範囲（`type: GIT`）と `versions` の一覧だけのものがある。
この形は、パッケージ・版での照会に 0 件を返す。実例: vite の CVE-2026-140097（KEV 掲載。CRITICAL）は、
パッケージ付きの GHSA 版が公開されるまでの約 2 週間、DEPSCAN に出なかった（人が KEV から見つけた）。

## 動き（`UnmatchedKevFinder.find`）
KEV の直近 `UNMATCHED_KEV_WINDOW_DAYS` 日（既定 90）の掲載のうち、次をすべて満たすものを「候補」にする。

1. KEV の製品名が、依存のパッケージ名と一致（大文字小文字・`-`/`_`/`.` の違いは無視）
2. 今回の検知（`cve_ids`）にまだ無い CVE
3. OSV の勧告（`GET /v1/vulns/{CVE}`）にパッケージ情報が無い、または OSV にまだ無い（404）
4. 勧告に `versions` の一覧があれば、使っている版がその中にある（無ければ「版は不明」のまま候補に残す）

パッケージ付きの勧告は、通常の照合が見ている。そこで検知が無いのは「影響なし」の意味なので、候補にしない。

## クラスの役割（`unmatched_kev.py`）
- `PackageNameIndex`: 依存の一覧を、正規化したパッケージ名で引く。
- `UnpackagedAdvisory`: パッケージ情報の無い勧告。`may_affect(version)`・`lists_versions` で答える。
- `OsvAdvisorySource`: OSV の勧告を取得（取得方法は差し替え可）。パッケージ付き・取得失敗は None。
- `UnmatchedKevFinder`: 上を組み合わせて候補を探す。範囲（日数）は設定、時計も差し替え可。
- 通知件数の上限は、通知の共通定数 `DEFAULT_MAX_NOTIFIED_ITEMS`（`core/notifications/base.py`）。

## 設計判断
- **検知（`DependencyFinding`）には混ぜない。** 製品名の一致は粗い（誤検知がありうる）。Issue 起票・SLA・
  ダッシュボードの件数に混ぜると、ノイズになる。管理者の Slack に「要確認」として送るだけ。
- 通知は管理者の Webhook のみ（`resolve_admin_recipient`）。最大 `DEFAULT_MAX_NOTIFIED_ITEMS` 件、残りは「…ほか N件」。
  候補は毎日のスキャンで再計算するため、解消する（勧告にパッケージ付きが載る・版を上げる）まで毎日届く。
- 取得に失敗した CVE は、候補にしない（判断できない）。確認・通知の失敗は、スキャンを失敗させない。
- OSV への追加の呼び出しは、製品名が依存と一致した KEV の CVE だけ（通常 0〜数件）。

## 限界
- 製品名とパッケージ名が違う場合（例: KEV は `Vite`、パッケージは `vite`、は一致。`Next.js` と `next` は不一致）は拾えない。
- `versions` の一覧がない勧告は、版を確かめられない（「版は不明」と通知に出る）。
