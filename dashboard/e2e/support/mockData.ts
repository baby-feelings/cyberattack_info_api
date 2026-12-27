// E2E用のモックデータ生成。フィルター・ページ送りに実際に反応するよう、
// 件数・属性は添字から決定論的に生成する（テストの再現性を保つ）。

export const PER_PAGE_KEV = 30

const pad = (n: number, width = 4) => String(n).padStart(width, '0')
const isoDay = (offsetDays: number) =>
  new Date(Date.UTC(2026, 8, 20) - offsetDays * 86_400_000).toISOString()

// ── KEV ───────────────────────────────────────────────────────────

const KEV_VENDORS = ['Microsoft', 'Apple', 'Cisco', 'Google']
const KEV_PRODUCTS = ['Windows', 'iOS', 'IOS XE', 'Chromium']

export const KEV_TOTAL = 65

export const kevItems = Array.from({ length: KEV_TOTAL }, (_, i) => ({
  cve_id: `CVE-2026-${pad(i + 1)}`,
  vendor_project: KEV_VENDORS[i % 4],
  product: KEV_PRODUCTS[i % 4],
  vulnerability_name: `${KEV_VENDORS[i % 4]} ${KEV_PRODUCTS[i % 4]} 脆弱性 #${i + 1}`,
  description: `説明文 ${i + 1}: ${KEV_VENDORS[i % 4]} 製品にリモートコード実行の脆弱性が存在する。`,
  required_action: i % 5 === 4 ? null : `ベンダーの指示に従い修正パッチを適用する (#${i + 1})`,
  date_added: isoDay(i).slice(0, 10),
  // 1件目は高EPSS、2件目はEPSS未取得（null）にして両方の表示分岐を通す
  epss_score: i === 1 ? null : i === 0 ? 0.9732 : 0.0123,
  epss_percentile: i === 1 ? null : 0.98,
  epss_updated_at: i === 1 ? null : '2026-09-19T00:00:00Z',
}))

export function kevStats() {
  const counts = new Map<string, number>()
  for (const v of kevItems) counts.set(v.vendor_project, (counts.get(v.vendor_project) ?? 0) + 1)
  return {
    total_vulnerabilities: kevItems.length,
    top_vendors: [...counts].map(([vendor_project, count]) => ({ vendor_project, count }))
      .sort((a, b) => b.count - a.count),
    monthly_trend: [
      { year_month: '2026-07', count: 12 },
      { year_month: '2026-08', count: 20 },
      { year_month: '2026-09', count: 33 },
    ],
  }
}

// ── OSV ───────────────────────────────────────────────────────────

export const OSV_ECOSYSTEMS = ['PyPI', 'npm', 'Go', 'Maven']
const OSV_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
export const OSV_TOTAL = 65

export const osvItems = Array.from({ length: OSV_TOTAL }, (_, i) => ({
  osv_id: `GHSA-e2e${pad(i + 1)}`,
  ecosystem: OSV_ECOSYSTEMS[i % 4],
  package_name: `pkg-${OSV_ECOSYSTEMS[i % 4].toLowerCase()}-${i + 1}`,
  aliases: [`CVE-2026-9${pad(i + 1)}`, `GHSA-alias-${i + 1}`],
  summary: `OSV概要 ${i + 1}: ${OSV_ECOSYSTEMS[i % 4]} パッケージの脆弱性`,
  // GitHub Advisory 由来のマークダウン（見出し・強調・コード・表を含む。Issue #365）
  details: [
    `### 概要 ${i + 1}`,
    '',
    `OSV詳細 ${i + 1}: 入力検証の不備により任意コード実行が可能。`,
    '',
    '- 影響: **高**',
    '- 対処: `pkg` を更新する',
    '',
    '| 版 | 状態 |',
    '|---|---|',
    '| 1.0.0 | 影響あり |',
  ].join('\n'),
  // 5件に1件は深刻度・CVSSが未設定（N/A表示の分岐）
  severity: i % 5 === 4 ? null : OSV_SEVERITIES[i % 4],
  cvss_score: i % 5 === 4 ? null : 9.8 - (i % 4) * 2,
  affected_versions: ['1.0.0', '1.1.0'],
  fixed_versions: i % 3 === 0 ? [] : [`2.0.${i}`],
  references: [`https://example.test/advisory/${i + 1}`],
  published: isoDay(i + 10),
  modified: isoDay(i),
}))

export function osvStats() {
  const eco = new Map<string, number>()
  const sev = new Map<string, number>()
  for (const v of osvItems) {
    eco.set(v.ecosystem, (eco.get(v.ecosystem) ?? 0) + 1)
    const s = v.severity ?? 'N/A'
    sev.set(s, (sev.get(s) ?? 0) + 1)
  }
  return {
    total: osvItems.length,
    ecosystems: [...eco].map(([ecosystem, count]) => ({ ecosystem, count })),
    severities: [...sev].map(([severity, count]) => ({ severity, count })),
    monthly_trend: [
      { year_month: '2026-08', count: 25 },
      { year_month: '2026-09', count: 40 },
    ],
  }
}

// ── DEPSCAN ───────────────────────────────────────────────────────

interface FindingSeed {
  repo: string
  pkg: string
  version: string
  osv: string
  severity: string | null
  cvss: number | null
  resolved?: boolean
  reasons?: string[]
  fixed?: string[]
  visibility?: 'public' | 'private' | null
  reachability?: 'reachable' | 'unreachable' | 'unknown' | null
}

const FINDING_SEEDS: FindingSeed[] = [
  // 同一パッケージ×バージョンに2件（グループ集約・展開の確認用）
  { repo: 'baby-feelings/app-one', pkg: 'lodash', version: '4.17.15', osv: 'GHSA-lodash-1', severity: 'CRITICAL', cvss: 9.8,
    reasons: ['kev_listed', 'reachable'], fixed: ['4.17.21'], visibility: 'public', reachability: 'reachable' },
  { repo: 'baby-feelings/app-one', pkg: 'lodash', version: '4.17.15', osv: 'GHSA-lodash-2', severity: 'HIGH', cvss: 7.4,
    reasons: ['public_repo'], fixed: ['4.17.19'], visibility: 'public', reachability: 'reachable' },
  { repo: 'baby-feelings/app-two', pkg: 'requests', version: '2.19.0', osv: 'GHSA-requests-1', severity: 'MEDIUM', cvss: 5.3,
    fixed: [], visibility: 'private', reachability: 'unreachable' },
  { repo: 'other-owner/tool', pkg: 'express', version: '4.16.0', osv: 'GHSA-express-1', severity: 'LOW', cvss: 3.1,
    fixed: ['4.17.3'], visibility: null, reachability: null },
  // 解決済み（デフォルトでは非表示、「解決済みを含む」で表示）
  { repo: 'baby-feelings/app-one', pkg: 'minimist', version: '1.2.0', osv: 'GHSA-minimist-1', severity: 'HIGH', cvss: 7.5,
    resolved: true, fixed: ['1.2.6'], visibility: 'public', reachability: 'unknown' },
]

export const depscanFindings = FINDING_SEEDS.map((s) => ({
  repo_full_name: s.repo,
  ecosystem: s.pkg === 'requests' ? 'PyPI' : 'npm',
  package_name: s.pkg,
  installed_version: s.version,
  osv_id: s.osv,
  severity: s.severity,
  cvss_score: s.cvss,
  summary: `${s.pkg} の脆弱性 (${s.osv})`,
  fixed_versions: s.fixed ?? [],
  manifest_path: 'package-lock.json',
  reachability: s.reachability ?? null,
  repo_visibility: s.visibility ?? null,
  is_malicious: false,
  priority_reasons: s.reasons ?? [],
  detected_at: '2026-09-15T00:00:00Z',
  resolved_at: s.resolved ? '2026-09-18T00:00:00Z' : null,
}))

// 依存パッケージの横断検索（GET /api/depscan/dependencies）用。open は未解決の検知件数
const DEPENDENCY_SEEDS = [
  { repo: 'baby-feelings/app-one', eco: 'npm', pkg: 'lodash', version: '4.17.15', path: 'package-lock.json', open: 2 },
  { repo: 'baby-feelings/app-two', eco: 'npm', pkg: 'lodash', version: '4.17.21', path: 'web/package-lock.json', open: 0 },
  { repo: 'baby-feelings/app-two', eco: 'PyPI', pkg: 'requests', version: '2.19.0', path: 'requirements.txt', open: 1 },
  { repo: 'other-owner/tool', eco: 'npm', pkg: 'express', version: '4.16.0', path: 'package-lock.json', open: 1 },
]

export const repoDependencies = DEPENDENCY_SEEDS.map((s) => ({
  repo_full_name: s.repo,
  ecosystem: s.eco,
  package_name: s.pkg,
  version: s.version,
  manifest_path: s.path,
  scanned_at: '2026-09-20T00:00:00Z',
  purl: `pkg:${s.eco === 'PyPI' ? 'pypi' : 'npm'}/${s.pkg}@${s.version}`,
  open_vulnerabilities: s.open,
}))

// Docker イメージの監視（GET /api/images）用。実APIと同じく、要更新・確認できていないものを先に並べる
const imageDefaults = {
  source_path: 'docker-compose.yml', recommended_version: null, release_url: null,
  cve_ids: [] as string[], checked_at: '2026-10-27T00:20:00+00:00',
  running_state: null as string | null, running_tag: null as string | null,
}
export const repoImages = [
  {
    ...imageDefaults, repo_full_name: 'baby-feelings/app-one', image: 'grafana/grafana', tag: '1.0.0',
    state: 'outdated', recommended_version: '1.0.1',
    release_url: 'https://github.com/grafana/grafana/releases/tag/v1.0.1', cve_ids: ['CVE-2026-0001', 'CVE-2026-0002'],
  },
  { ...imageDefaults, repo_full_name: 'baby-feelings/app-two', image: 'caddy', tag: '2.0.0', state: 'unknown', checked_at: null },
  { ...imageDefaults, repo_full_name: 'baby-feelings/app-two', image: 'example/tool', tag: 'latest', state: 'unmonitored' },
  { ...imageDefaults, repo_full_name: 'baby-feelings/app-one', image: 'prom/prometheus', tag: 'v3.0.0', state: 'ok' },
]

// 言語・実行環境のバージョン監視（GET /api/runtimes）用。状態は、実APIと同じく、使っている版と
// リリース情報から決まるが、モックでは結果の状態を直接持たせる
const RUNTIME_SEEDS = [
  { repo: 'baby-feelings/app-one', rt: 'python', label: 'Python', cycle: '3.10', state: 'eol', latest: '3.10.20', rec: '3.14', eol: '2026-10-01', days: -26, path: 'Dockerfile', pinned: true },
  { repo: 'baby-feelings/app-one', rt: 'nodejs', label: 'Node.js', cycle: '24', state: 'latest', latest: '24.22.1', rec: '24', eol: '2028-04-30', days: 550, path: '.nvmrc', pinned: true },
  { repo: 'baby-feelings/app-two', rt: 'python', label: 'Python', cycle: '3.13', state: 'update_available', latest: '3.13.17', rec: '3.14', eol: '2029-10-31', days: 1100, path: '.github/workflows/ci.yml', pinned: true },
  { repo: 'baby-feelings/app-two', rt: 'nodejs', label: 'Node.js', cycle: '22', state: 'reference', latest: '22.17.1', rec: '24', eol: '2027-04-30', days: 185, path: 'functions/package.json', pinned: false },
  { repo: 'other-owner/tool', rt: 'flutter', label: 'Flutter', cycle: '3.47', state: 'latest', latest: '3.47.8', rec: '3.47', eol: null, days: null, path: '.fvmrc', pinned: true },
]

export const repoRuntimes = RUNTIME_SEEDS.map((s) => ({
  repo_full_name: s.repo,
  runtime: s.rt,
  runtime_label: s.label,
  cycle: s.cycle,
  source_path: s.path,
  pinned: s.pinned,
  state: s.state,
  latest_version: s.latest,
  recommended_cycle: s.rec,
  recommended_version: s.rec ? `${s.rec}.x` : null,
  eol_date: s.eol,
  days_to_eol: s.days,
}))

// 最新版・サポート期限（GET /api/runtimes/releases）。recommended が推奨の系列
export const runtimeReleases = [
  { runtime: 'python', runtime_label: 'Python', cycle: '3.15', latest_version: '3.15.2', release_date: '2026-10-09', eol_date: '2031-10-31', is_eol: false, is_lts: false, recommended: false },
  { runtime: 'python', runtime_label: 'Python', cycle: '3.14', latest_version: '3.14.10', release_date: '2025-10-07', eol_date: '2030-10-31', is_eol: false, is_lts: false, recommended: true },
  { runtime: 'nodejs', runtime_label: 'Node.js', cycle: '24', latest_version: '24.22.1', release_date: '2025-05-06', eol_date: '2028-04-30', is_eol: false, is_lts: true, recommended: true },
]

export function depscanStats(keep: (repo: string) => boolean = () => true) {
  const open = depscanFindings.filter((f) => !f.resolved_at && keep(f.repo_full_name))
  const repos = new Map<string, number>()
  const sev = new Map<string, number>()
  for (const f of open) {
    repos.set(f.repo_full_name, (repos.get(f.repo_full_name) ?? 0) + 1)
    const s = f.severity ?? 'N/A'
    sev.set(s, (sev.get(s) ?? 0) + 1)
  }
  return {
    total: open.length,
    excepted_total: 0,
    repos: [...repos].map(([repo_full_name, count]) => ({ repo_full_name, count, excepted_count: 0 })),
    severities: [...sev].map(([severity, count]) => ({ severity, count })),
  }
}

// ── DEPSOPS ───────────────────────────────────────────────────────

// 解決済みPRは履歴ごと削除されるため、判定は自動マージと要確認の2種のみ
const DEPSOPS_ACTIONS = ['merged', 'flagged'] as const
export const DEPSOPS_TOTAL = 45

export const depsopsItems = Array.from({ length: DEPSOPS_TOTAL }, (_, i) => ({
  repo_full_name: i % 2 === 0 ? 'baby-feelings/app-one' : 'baby-feelings/app-two',
  pr_number: 100 + i,
  title: `Bump dep-${i + 1} from 1.0.${i} to 1.0.${i + 1}`,
  action: DEPSOPS_ACTIONS[i % 2],
  reason: DEPSOPS_ACTIONS[i % 2] === 'flagged' ? `メジャーアップデートのため要確認 (#${100 + i})` : null,
  // 3値（true/false/null）すべてを通す
  is_security_update: i % 3 === 0 ? true : i % 3 === 1 ? false : null,
  compatibility_badge_url: i % 2 === 0
    ? 'data:image/svg+xml;utf8,<svg xmlns="http://www.w3.org/2000/svg" width="80" height="20"></svg>'
    : null,
  // app-one は非公開、app-two は公開（非公開の注記の表示確認用）
  repo_visibility: i % 2 === 0 ? 'private' : 'public',
  processed_at: isoDay(i),
}))

// ── CODESCAN ──────────────────────────────────────────────────────

const CODESCAN_SEVERITIES = ['ERROR', 'WARNING', 'INFO']
export const CODESCAN_TOTAL = 35

export const codescanItems = Array.from({ length: CODESCAN_TOTAL }, (_, i) => {
  const gitleaks = i % 4 === 0
  return {
    repo_full_name: i % 2 === 0 ? 'baby-feelings/app-one' : 'baby-feelings/app-two',
    file_path: `src/module${i + 1}.ts`,
    line_start: 10 + i,
    line_end: 12 + i,
    rule_id: gitleaks ? 'gitleaks:generic-api-key' : `javascript.lang.security.rule-${i + 1}`,
    message: `CODESCAN検知メッセージ ${i + 1}`,
    severity: CODESCAN_SEVERITIES[i % 3],
    cwe_ids: i % 2 === 0 ? ['CWE-798'] : [],
    owasp_categories: i % 2 === 0 ? ['A07:2021 - Identification and Authentication Failures'] : [],
    code_snippet: i % 3 === 2 ? '' : `const secret = "***REDACTED-${i + 1}"`,
    // 先頭は7.0以上（赤バッジ）、2番目は未算出（null）、それ以外は低スコア
    cvss_score: i === 0 ? 8.6 : i === 1 ? null : 4.3,
    cvss_vector: i === 1 ? null : 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    tool: gitleaks ? 'gitleaks' : 'semgrep',
    detected_at: isoDay(i),
    // 末尾3件は解決済み
    resolved_at: i >= CODESCAN_TOTAL - 3 ? isoDay(0) : null,
  }
})

// 検査の種類（実 API の登録内容と同じ名前・ラベル・説明。登録順）
const CODESCAN_TOOLS = [
  { name: 'semgrep', label: 'コード', description: '標準ルールによる静的解析（インジェクション・認可の抜けなど）' },
  { name: 'gitleaks', label: 'シークレット', description: 'ハードコードされた鍵・トークン' },
  { name: 'zizmor', label: 'Actions', description: 'GitHub Actions のワークフローの設定不備' },
  { name: 'iac', label: 'インフラ設定', description: 'Firebase・Docker などの設定不備' },
  { name: 'crypto', label: '暗号', description: '弱いハッシュ・ECB・短い RSA 鍵・証明書検証の無効化など' },
]

export function codescanStats(keep: (repo: string) => boolean = () => true) {
  const open = codescanItems.filter((f) => !f.resolved_at && keep(f.repo_full_name))
  const repos = new Map<string, number>()
  const sev = new Map<string, number>()
  for (const f of open) {
    repos.set(f.repo_full_name, (repos.get(f.repo_full_name) ?? 0) + 1)
    sev.set(f.severity, (sev.get(f.severity) ?? 0) + 1)
  }
  return {
    total: open.length,
    excepted_total: 0,
    repos: [...repos].map(([repo_full_name, count]) => ({ repo_full_name, count, excepted_count: 0 })),
    severities: [...sev].map(([severity, count]) => ({ severity, count })),
    // 登録された種類は、0 件でも含める（モックには、semgrep・gitleaks の検知だけがある）
    tools: CODESCAN_TOOLS.map((t) => ({
      ...t, count: open.filter((f) => f.tool === t.name).length, excepted_count: 0,
    })),
  }
}

// 脆弱性への対応状況（GET /api/sla）用。期限超過の検知と、リポジトリ別の件数
export const slaOverdue = [
  { repo_full_name: 'baby-feelings/app-one', package_name: 'lodash', installed_version: '4.17.15',
    osv_id: 'GHSA-lodash-1', severity: 'CRITICAL', is_kev: true, is_malicious: false,
    detected_at: '2026-09-15T00:00:00+00:00', deadline_days: 7,
    due_at: '2026-09-22T00:00:00+00:00', overdue_days: 25 },
  { repo_full_name: 'other-owner/tool', package_name: 'express', installed_version: '4.16.0',
    osv_id: 'GHSA-express-1', severity: 'HIGH', is_kev: false, is_malicious: false,
    detected_at: '2026-08-20T00:00:00+00:00', deadline_days: 30,
    due_at: '2026-09-19T00:00:00+00:00', overdue_days: 12 },
]

export const slaRepos = [
  { repo_full_name: 'baby-feelings/app-one', open: 2, overdue: 1, resolved: 3, mttr_days: 8.5 },
  { repo_full_name: 'other-owner/tool', open: 1, overdue: 1, resolved: 0, mttr_days: null },
  { repo_full_name: 'baby-feelings/app-two', open: 1, overdue: 0, resolved: 1, mttr_days: 4 },
]

export const slaPolicy = {
  critical_days: 7, high_days: 30, medium_days: 90, kev_days: 7, triage_hours: 72, excluded_osv_ids: [] as string[],
}


// ── 態勢（GET /api/repo-audit・/api/github-alerts・/api/site-monitor）用 ─────────────

const auditCheck = (key: string, label: string, status: string, detail = '', fix = '') =>
  ({ key, label, status, weight: 1, detail, fix })

// 設定の監査。app-two は不合格が1件、app-stopped（運用停止中にして使う）も不合格が1件。
// 項目名・直し方は、API の値（画面は、これを、そのまま出す）
export const repoAuditItems = [
  {
    repo_full_name: 'baby-feelings/app-one', score: 100, issues: 0, changes: [], audited_at: '2026-11-18T00:00:00Z',
    checks: [
      auditCheck('secret_scanning', 'シークレットスキャン', 'ok'),
      auditCheck('push_protection', 'push 保護', 'ok'),
      auditCheck('branch_protection', 'ブランチ保護', 'ok'),
    ],
  },
  {
    repo_full_name: 'baby-feelings/app-two', score: 50, issues: 1, changes: [], audited_at: '2026-11-18T00:00:00Z',
    checks: [
      auditCheck('secret_scanning', 'シークレットスキャン', 'ng', '無効になっています', '設定の「セキュリティ」で、シークレットスキャンを有効にする'),
      auditCheck('push_protection', 'push 保護', 'ok'),
      auditCheck('branch_protection', 'ブランチ保護', 'not_enforceable', '非公開の無料リポジトリです'),
    ],
  },
  {
    repo_full_name: 'baby-feelings/app-stopped', score: 40, issues: 1, changes: [], audited_at: '2026-11-18T00:00:00Z',
    checks: [
      auditCheck('secret_scanning', 'シークレットスキャン', 'ok'),
      auditCheck('push_protection', 'push 保護', 'ng', '無効になっています', '設定で、push 保護を有効にする'),
      auditCheck('branch_protection', 'ブランチ保護', 'unavailable', '取得できません（権限不足、またはプランの対象外）'),
    ],
  },
]

const alertBase = { detected_at: '2026-11-17T00:00:00Z', resolved_at: null as string | null }
// GitHub のアラート。severity は、API と同じく大文字。解決済みのものは、既定では、一覧に出ない
export const githubAlertItems = [
  { ...alertBase, kind: 'secret', repo_full_name: 'baby-feelings/app-two', number: 1, severity: 'CRITICAL',
    title: 'AWS のアクセスキー（有効）', html_url: 'https://github.com/baby-feelings/app-two/security/secret-scanning/1', detail: {} },
  { ...alertBase, kind: 'code', repo_full_name: 'baby-feelings/app-one', number: 2, severity: 'HIGH',
    title: 'XSS の可能性', html_url: 'https://github.com/baby-feelings/app-one/security/code-scanning/2', detail: { tool: 'CodeQL' } },
  { ...alertBase, kind: 'dependabot', repo_full_name: 'baby-feelings/app-one', number: 3, severity: 'MEDIUM',
    title: 'lodash の脆弱性', html_url: 'https://github.com/baby-feelings/app-one/security/dependabot/3', detail: {} },
  { ...alertBase, kind: 'code', repo_full_name: 'baby-feelings/app-stopped', number: 4, severity: 'LOW',
    title: '停止中のアプリの指摘', html_url: 'https://github.com/baby-feelings/app-stopped/security/code-scanning/4', detail: { tool: 'CodeQL' } },
  { ...alertBase, kind: 'code', repo_full_name: 'baby-feelings/app-one', number: 5, severity: 'HIGH',
    title: '解決済みの指摘', html_url: 'https://github.com/baby-feelings/app-one/security/code-scanning/5', detail: {},
    resolved_at: '2026-11-16T00:00:00Z' },
]

// 取得できなかった項目（機能が無効・権限不足）
export const githubAlertUnavailable = [
  { kind: 'secret', repo_full_name: 'baby-feelings/app-web', reason: 'HTTP 404' },
  { kind: 'code', repo_full_name: 'baby-feelings/app-stopped', reason: null as string | null },
]

// 外形監視。リポジトリに紐づかないサイト（repo_full_name が null）は、運用中として扱う
export const siteMonitorItems = [
  { url: 'https://app-two.example', source: 'homepage', repo_full_name: 'baby-feelings/app-two', tls_days_left: 3, issues: 1,
    findings: [{ rule: 'tls-expiring', severity: 'ERROR', message: 'TLS 証明書の期限が、あと3日です' }],
    checked_at: '2026-11-18T00:00:00Z' },
  { url: 'https://config.example', source: 'config', repo_full_name: null, tls_days_left: 90, issues: 0, findings: [],
    checked_at: '2026-11-18T00:00:00Z' },
  { url: 'https://app-stopped.example', source: 'homepage', repo_full_name: 'baby-feelings/app-stopped', tls_days_left: 20, issues: 1,
    findings: [{ rule: 'header-missing', severity: 'WARNING', message: 'Content-Security-Policy ヘッダーがありません' }],
    checked_at: '2026-11-18T00:00:00Z' },
]

// 攻撃試行（探りアクセス）の日別集計。新しい日が先
export const accessProbeDays = [
  { day: '2026-12-07', total: 120, probes: 40, ok_hits: 0,
    paths: { '/.env': 25, '/wp-login.php': 15 }, ips: { '198.51.100.7': 30, '198.51.100.8': 10 } },
  { day: '2026-12-06', total: 90, probes: 12, ok_hits: 0,
    paths: { '/.env': 12 }, ips: { '198.51.100.7': 12 } },
]

