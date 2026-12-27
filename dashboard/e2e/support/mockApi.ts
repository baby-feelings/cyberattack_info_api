import type { Page, Route } from '@playwright/test'
import {
  accessProbeDays, codescanItems, codescanStats, depscanFindings, depscanStats, depsopsItems,
  githubAlertItems, githubAlertUnavailable, kevItems, kevStats, osvItems, osvStats,
  repoAuditItems, repoDependencies, repoImages, repoRuntimes, runtimeReleases, siteMonitorItems,
  slaOverdue, slaPolicy, slaRepos,
} from './mockData'

// バックエンドAPIのモック。全リクエストは `/__api` 配下（playwright.config.ts の
// VITE_API_BASE_URL）に向くため、page.route で一括して傍受し、実APIの
// クエリ（検索・フィルター・ページ）に反応する本物らしいレスポンスを返す。

export const API_PREFIX = '/__api'
// モックの実行履歴の、成功した実行が何時間前か（「最終取得」の既定の状態）
export const RECENT_CRAWL_HOURS_AGO = 3

export interface RecordedRequest {
  method: string
  path: string
  query: URLSearchParams
  headers: Record<string, string>
  body: unknown
}

export interface MockResponse {
  status?: number
  body?: unknown
}

export type MockHandler = (req: RecordedRequest) => MockResponse | undefined

export interface MockState {
  // /health は DB に触れない浅いチェック（db_connected は null）。DB の状態は /health/db（dbHealth）が返す
  health: { status: 'ok' | 'degraded'; environment: string; db_connected: boolean | null }
  dbHealth: { db_connected: boolean }
  // DEPSCANスキャン進捗。先頭から順に返し、最後の要素は繰り返し返す
  scanStatuses: Array<Record<string, unknown>>
  // 最新のDEPSCANクロールログID（更新バナー検知用）
  crawlerLogId: number
  // Slack通知設定（GET/PUT/DELETE で読み書きされる）
  notification: { slack_webhook_url: string | null; notifications_enabled: boolean }
  // MCPトークンの台帳（POST で追加・GET で一覧・DELETE で失効）
  mcpTokens: Array<{
    id: string; created_at: string; expires_at: string
    revoked_at: string | null; last_used_at: string | null
    status: 'active' | 'revoked' | 'expired'
  }>
  // OAuth（MCP）で接続中のクライアント（GET で一覧・DELETE で解除）
  oauthConnections: Array<{
    client_id: string; client_name: string
    connected_at: string | null; last_refreshed_at: string | null
    last_used_at: string | null; expires_at: string | null
  }>
  // 検知の例外（受容など。Issue #403）。POST で追加・DELETE で解除し、検知の一覧に反映される
  exceptions: Array<{
    id: number; kind: string; repo_full_name: string; finding_key: string
    status: string; reason: string; expires_at: string | null; approver: string
  }>
  // 運用停止中のリポジトリ（バックエンドの INACTIVE_REPOS 相当）。既定は空＝すべて運用中
  inactiveRepos: string[]
  username: string
}

export interface MockApi {
  state: MockState
  requests: RecordedRequest[]
  // 特定パスへのリクエストを新しい順でなく発生順に返す
  requestsTo: (path: string, method?: string) => RecordedRequest[]
  // 直近の特定パスへのリクエストのクエリ
  lastQuery: (path: string) => URLSearchParams | undefined
  // 既定のレスポンスを差し替える（後から登録したものが優先される）
  override: (method: string, path: string, handler: MockHandler) => void
}

function paginate<T>(items: T[], query: URLSearchParams, defaultPerPage: number) {
  const page = Number(query.get('page') ?? 1)
  const perPage = Number(query.get('per_page') ?? defaultPerPage)
  return {
    total: items.length,
    page,
    per_page: perPage,
    data: items.slice((page - 1) * perPage, page * perPage),
  }
}

// `operating=active|inactive|all`（未指定は all）に合わせて、リポジトリを残すかを返す。実APIと同じ振る舞い
function operatingKeep(query: URLSearchParams, state: MockState): (repo: string) => boolean {
  const operating = query.get('operating') ?? 'all'
  const inactive = new Set(state.inactiveRepos.map((r) => r.toLowerCase()))
  return (repo) => operating === 'all' || (inactive.has(repo.toLowerCase()) === (operating === 'inactive'))
}

const includesCI = (haystack: string, needle: string) =>
  haystack.toLowerCase().includes(needle.toLowerCase())

// 既定ハンドラー: 実APIと同様にクエリパラメータでデータを絞り込む
// 検知の一覧に埋め込む、有効な例外（実 API の `exception_key`・`exception` と同じ形）
function withException<T extends object>(
  state: MockState, kind: string, item: T & { repo_full_name: string }, key: string,
) {
  const found = state.exceptions.find(
    (e) => e.kind === kind && e.repo_full_name === item.repo_full_name && e.finding_key === key,
  )
  return {
    ...item,
    exception_key: key,
    exception: found
      ? { id: found.id, status: found.status, reason: found.reason, expires_at: found.expires_at, approver: found.approver }
      : null,
  }
}

// エンドポイントごとの、既定のモック応答（キー＝`<メソッド> <パス>`）。新しい API は、ここに1件足す。
type Handler = (req: RecordedRequest, state: MockState) => MockResponse
const HANDLERS: Record<string, Handler> = {
  'GET /health': (_req, state) => {
    return { body: state.health }
  },
  'GET /health/db': (_req, state) => {
    return { body: state.dbHealth }
  },
  // ── KEV ──
  'GET /api/vulnerabilities/recent': (req) => {
    const { query } = req
    // 実APIと同じく、過去 days 日以内に追加されたもの（モックは1日1件ずつ追加されている）
    const days = Number(query.get('days') ?? 30)
    return { body: kevItems.filter((_, i) => i <= days) }
  },
  'GET /api/vulnerabilities/stats': () => {
    return { body: kevStats() }
  },
  'GET /api/vulnerabilities': (req) => {
    const { query } = req
    const search = query.get('search')
    const minEpss = query.get('min_epss')
    const items = kevItems.filter((v) =>
      (!search || includesCI(v.vendor_project, search) || includesCI(v.product, search)
        || includesCI(v.cve_id, search))
      && (minEpss === null || (v.epss_score ?? -1) >= Number(minEpss)))
    return { body: paginate(items, query, 50) }
  },
  // ── OSV ──
  'GET /api/osv/stats': () => {
    return { body: osvStats() }
  },
  'GET /api/osv': (req) => {
    const { query } = req
    const eco = query.get('ecosystem')
    const sev = query.get('severity')
    const search = query.get('search')
    let items = osvItems.filter((v) =>
      (!eco || v.ecosystem === eco)
      && (!sev || v.severity === sev)
      && (!search || includesCI(v.osv_id, search) || includesCI(v.package_name, search)
        || includesCI(v.summary, search)))
    if (query.get('sort_by') === 'cvss') {
      items = [...items].sort((a, b) => (b.cvss_score ?? -1) - (a.cvss_score ?? -1))
    }
    return { body: paginate(items, query, 50) }
  },
  // ── DEPSCAN ──
  'GET /api/depscan/stats': (req, state) => {
    const { query } = req
    return { body: depscanStats(operatingKeep(query, state)) }
  },
  'GET /api/depscan': (req, state) => {
    const { query } = req
    const owner = query.get('owner')
    const sev = query.get('severity')
    const resolved = query.get('resolved')
    const keep = operatingKeep(query, state)
    const items = depscanFindings.filter((f) =>
      keep(f.repo_full_name)
      && (!owner || f.repo_full_name.startsWith(`${owner}/`))
      && (!sev || f.severity === sev)
      && (resolved === null || (resolved === 'true') === !!f.resolved_at))
    const data = items.map((f) => withException(
      state, 'dependency', f, `${f.ecosystem}|${f.package_name}|${f.osv_id}`,
    ))
    // include_excepted=false なら、実 API と同じく、有効な例外のある検知を除く
    const shown = query.get('include_excepted') === 'false' ? data.filter((f) => !f.exception) : data
    return { body: paginate(shown, query, 50) }
  },
  'POST /api/exceptions': (req, state) => {
    const body = req.body as Omit<MockState['exceptions'][number], 'id' | 'approver'>
    if (body.status === 'accepted' && !body.expires_at) {
      return { status: 422, body: { detail: '受容には、期限が必要です。' } }
    }
    const row = { ...body, id: state.exceptions.length + 1, approver: state.username }
    state.exceptions.push(row)
    return { status: 201, body: row }
  },
  'GET /api/depscan/dependencies/repos': (req, state) => {
    const { query } = req
    const keep = operatingKeep(query, state)
    const repos = new Map<string, { total: number; vulnerable: number }>()
    for (const d of repoDependencies.filter((x) => keep(x.repo_full_name))) {
      const stat = repos.get(d.repo_full_name) ?? { total: 0, vulnerable: 0 }
      stat.total += 1
      if (d.open_vulnerabilities > 0) stat.vulnerable += 1
      repos.set(d.repo_full_name, stat)
    }
    // 実APIと同じく、検知がある（対応が必要な）アプリを先頭に、同数ならアプリ名順
    const sorted = [...repos].sort(([a, x], [b, y]) => y.vulnerable - x.vulnerable || a.localeCompare(b))
    return { body: { repos: sorted.map(([repo_full_name, s]) => ({ repo_full_name, ...s })) } }
  },
  'GET /api/depscan/dependencies': (req, state) => {
    const { query } = req
    const pkg = query.get('package')
    const version = query.get('version')
    const ecosystem = query.get('ecosystem')
    const repo = query.get('repo')
    const vulnerable = query.get('vulnerable') === 'true'
    const keep = operatingKeep(query, state)
    const items = repoDependencies.filter((d) =>
      keep(d.repo_full_name)
      && (!pkg || includesCI(d.package_name, pkg))
      && (!version || d.version === version)
      && (!ecosystem || d.ecosystem === ecosystem)
      && (!repo || d.repo_full_name === repo)
      && (!vulnerable || d.open_vulnerabilities > 0))
    return { body: paginate(items, query, 50) }
  },
  // ── SLA（脆弱性への対応状況。期限超過・平均対応日数）──
  'GET /api/sla': (req, state) => {
    const { query } = req
    const keep = operatingKeep(query, state)
    const overdue = slaOverdue.filter((i) => keep(i.repo_full_name))
    const repos = slaRepos.filter((r) => keep(r.repo_full_name))
    const resolved = repos.reduce((n, r) => n + r.resolved, 0)
    return {
      body: {
        generated_at: '2026-10-10T00:00:00+00:00',
        mttr_window_days: 90,
        policy: slaPolicy,
        summary: {
          open_with_deadline: repos.reduce((n, r) => n + r.open, 0),
          overdue: overdue.length,
          triage_overdue: 0,
          resolved,
          mttr_days: resolved > 0 ? 7.2 : null,
          median_days: resolved > 0 ? 5 : null,
        },
        aging: {
          buckets: [
            { label: '7日以内', count: 1 }, { label: '8〜30日', count: 2 },
            { label: '31〜90日', count: 1 }, { label: '91日以上', count: 0 },
          ],
          oldest_days: 45,
        },
        verification: { passed: 3, failed: 1, pass_rate: 75 },
        by_severity: [
          { severity: 'CRITICAL', deadline_days: 7, open: 1, overdue: 1, resolved: 0, mttr_days: null },
          { severity: 'HIGH', deadline_days: 30, open: 2, overdue: 1, resolved: 4, mttr_days: 7.2 },
          { severity: 'LOW', deadline_days: null, open: 1, overdue: 0, resolved: 0, mttr_days: null },
        ],
        by_repo: repos,
        overdue,
        triage_overdue: [],
      },
    }
  },
  // ── IMAGEWATCH（Docker イメージの監視）──
  'GET /api/images': ({ query }, state) => {
    const keep = operatingKeep(query, state)
    const data = repoImages.filter((i) => keep(i.repo_full_name))
    const needsAction = data.filter((i) => i.state === 'outdated').length
    return { body: { total: data.length, needs_action: needsAction, data } }
  },
  // ── RUNTIME（言語・実行環境のバージョン監視）──
  'GET /api/runtimes/repos': (req, state) => {
    const { query } = req
    const keep = operatingKeep(query, state)
    const actionable = new Set(['below_requirement', 'eol', 'eol_soon', 'update_available'])
    const repos = new Map<string, { total: number; needs_action: number }>()
    for (const r of repoRuntimes.filter((x) => keep(x.repo_full_name))) {
      const stat = repos.get(r.repo_full_name) ?? { total: 0, needs_action: 0 }
      stat.total += 1
      if (actionable.has(r.state)) stat.needs_action += 1
      repos.set(r.repo_full_name, stat)
    }
    // 実APIと同じく、対応が必要な数が多いアプリを先頭に、同数ならアプリ名順
    const sorted = [...repos].sort(([a, x], [b, y]) => y.needs_action - x.needs_action || a.localeCompare(b))
    return { body: { repos: sorted.map(([repo_full_name, s]) => ({ repo_full_name, ...s })) } }
  },
  'GET /api/runtimes/releases': () => {
    return { body: { data: runtimeReleases } }
  },
  'GET /api/runtimes': (req, state) => {
    const { query } = req
    const repo = query.get('repo')
    const runtime = query.get('runtime')
    const needsAction = query.get('needs_action') === 'true'
    const actionable = new Set(['below_requirement', 'eol', 'eol_soon', 'update_available'])
    const keep = operatingKeep(query, state)
    const items = repoRuntimes.filter((r) =>
      keep(r.repo_full_name)
      && (!repo || r.repo_full_name === repo)
      && (!runtime || r.runtime === runtime)
      && (!needsAction || actionable.has(r.state)))
    return { body: { total: items.length, data: items } }
  },
  // ── DEPSOPS ──
  'GET /api/depsops/stats': (req, state) => {
    const { query } = req
    const repos = new Map<string, number>()
    const keep = operatingKeep(query, state)
    for (const i of depsopsItems.filter((d) => d.action === 'flagged' && keep(d.repo_full_name))) {
      repos.set(i.repo_full_name, (repos.get(i.repo_full_name) ?? 0) + 1)
    }
    return { body: { repos: [...repos].map(([repo_full_name, count]) => ({ repo_full_name, count })) } }
  },
  'GET /api/depsops': (req, state) => {
    const { query } = req
    const action = query.get('action')
    const keep = operatingKeep(query, state)
    // latest_only=true は、PR ごとの最新の判定1行だけに絞ってから、action で絞る（実 API と同じ順序）
    const latest = new Map<string, (typeof depsopsItems)[number]>()
    for (const d of depsopsItems) {
      const key = `${d.repo_full_name}#${d.pr_number}`
      const seen = latest.get(key)
      if (!seen || d.processed_at > seen.processed_at) latest.set(key, d)
    }
    const source = query.get('latest_only') === 'true' ? [...latest.values()] : depsopsItems
    const items = source.filter((d) => keep(d.repo_full_name) && (!action || d.action === action))
    return { body: paginate(items, query, 50) }
  },
  // ── クローラーログ ──
  'GET /api/crawler-logs': (req, state) => {
    const { query } = req
    // 種別ごとに、数時間前に成功した実行を返す（「最終取得」が「最新」の状態になる）。
    // 遅れ・失敗などの状態は、各テストが override で差し替える
    const finished = new Date(Date.now() - RECENT_CRAWL_HOURS_AGO * 3_600_000).toISOString()
    return {
      body: [{
        id: state.crawlerLogId, crawler_type: query.get('crawler_type') ?? 'DEPSCAN',
        status: 'success', started_at: finished, finished_at: finished,
        duration_seconds: 60, inserted: 1, updated: 0, deleted: 0, error_message: null,
      }],
    }
  },
  // ── 態勢（設定の監査・GitHub アラート・外形監視）──
  'GET /api/repo-audit': (req, state) => {
    const { query } = req
    const keep = operatingKeep(query, state)
    const rows = repoAuditItems.filter((r) => (
      keep(r.repo_full_name) && (query.get('only_issues') !== 'true' || r.issues > 0)
    ))
    return { body: { total: rows.length, repos_with_issues: rows.filter((r) => r.issues > 0).length, data: rows } }
  },
  'GET /api/github-alerts': (req, state) => {
    const { query } = req
    const keep = operatingKeep(query, state)
    const kind = query.get('kind')
    const withResolved = query.get('resolved') === 'true'
    const rows = githubAlertItems.filter((a) => (
      keep(a.repo_full_name) && (!kind || a.kind === kind) && (withResolved || !a.resolved_at)
    ))
    const unavailable = githubAlertUnavailable.filter((u) => keep(u.repo_full_name) && (!kind || u.kind === kind))
    return { body: { total: rows.length, data: rows, unavailable } }
  },
  'GET /api/site-monitor': (req, state) => {
    const { query } = req
    const keep = operatingKeep(query, state)
    const operating = query.get('operating') ?? 'all'
    // リポジトリに紐づかないサイトは、運用中として扱う（実 API と同じ）
    const rows = siteMonitorItems.filter((s) => (
      (s.repo_full_name === null ? operating !== 'inactive' : keep(s.repo_full_name))
      && (query.get('only_issues') !== 'true' || s.issues > 0)
    ))
    return { body: { total: rows.length, sites_with_issues: rows.filter((s) => s.issues > 0).length, data: rows } }
  },
  // 攻撃試行（管理者のみ）
  'GET /api/access-probes': () => ({ body: { days: accessProbeDays } }),
  // ── CODESCAN ──
  'GET /api/codescan/stats': (req, state) => {
    const { query } = req
    return { body: codescanStats(operatingKeep(query, state)) }
  },
  'GET /api/codescan': (req, state) => {
    const { query } = req
    const sev = query.get('severity')
    const repo = query.get('repo')
    const tool = query.get('tool')
    const resolved = query.get('resolved')
    const keep = operatingKeep(query, state)
    const items = codescanItems.filter((f) =>
      keep(f.repo_full_name)
      && (!repo || f.repo_full_name === repo)
      && (!sev || f.severity === sev)
      && (!tool || f.tool === tool)
      && (resolved === null || (resolved === 'true') === !!f.resolved_at))
    const data = items.map((f) => withException(
      state, 'code', f, `${f.file_path}|${f.rule_id}`,
    ))
    // include_excepted=false なら、実 API と同じく、有効な例外のある検知を除く
    const shown = query.get('include_excepted') === 'false' ? data.filter((f) => !f.exception) : data
    return { body: paginate(shown, query, 30) }
  },
  // ── 認証・設定 ──
  'GET /auth/scan-status': (_req, state) => {
    const next = state.scanStatuses.length > 1
      ? state.scanStatuses.shift()!
      : state.scanStatuses[0]
    return { body: next }
  },
  'POST /auth/exchange': (_req, state) => {
    return { body: { token: 'exchanged-token', username: state.username } }
  },
  'POST /auth/refresh': (req, state) => {
    // 実サーバーは新しいJWTを返すが、他のシナリオが Bearer の値を検証しているため、
    // 受け取ったトークンをそのまま返す（延長されたことの検証は専用シナリオで上書きする）
    return {
      body: {
        token: (req.headers['authorization'] ?? '').replace(/^Bearer /i, ''),
        username: state.username,
      },
    }
  },
  'GET /auth/notification-settings': (_req, state) => {
    return { body: state.notification }
  },
  'PUT /auth/notification-settings': (req, state) => {
    const url = (req.body as { slack_webhook_url: string }).slack_webhook_url
    state.notification = { slack_webhook_url: url, notifications_enabled: true }
    return { body: state.notification }
  },
  'POST /auth/mcp-token': (req, state) => {
    const days = (req.body as { days?: number } | null)?.days ?? 30
    const row = {
      id: `tok-${state.mcpTokens.length + 1}-aaaa-bbbb`,
      created_at: '2026-10-10T00:00:00+00:00',
      // 7日=2026-10-17 / 30日=2026-11-09 / 90日=2027-01-08（テストで期限選択を判別できる値）
      expires_at: { 7: '2026-10-17', 30: '2026-11-09', 90: '2027-01-08' }[days] + 'T00:00:00+00:00',
      revoked_at: null, last_used_at: null, status: 'active' as const,
    }
    state.mcpTokens.unshift(row)
    return { body: { ...row, token: 'mcp-test-token', username: state.username } }
  },
  'GET /auth/mcp-tokens': (_req, state) => {
    return { body: { tokens: state.mcpTokens } }
  },
  'GET /auth/oauth-connections': (_req, state) => {
    return { body: { connections: state.oauthConnections } }
  },
  'DELETE /auth/notification-settings': (_req, state) => {
    state.notification = { slack_webhook_url: null, notifications_enabled: false }
    return { body: state.notification }
  },
}

function defaultResponse(req: RecordedRequest, state: MockState): MockResponse {
  const { path, method } = req

  // 例外の解除（パスに ID を含むため、表の前で処理する）
  if (method === 'DELETE' && path.startsWith('/api/exceptions/')) {
    const id = Number(path.split('/').pop())
    const index = state.exceptions.findIndex((e) => e.id === id)
    if (index < 0) return { status: 404, body: { detail: '例外が見つかりません。' } }
    const [removed] = state.exceptions.splice(index, 1)
    return { body: { ...removed, ended_reason: 'revoked' } }
  }

  // パスに可変部分（トークンID）を含むため、表の前で処理する
  if (method === 'DELETE' && path.startsWith('/auth/mcp-tokens/')) {
    const row = state.mcpTokens.find((t) => t.id === decodeURIComponent(path.split('/').pop()!))
    if (!row) return { status: 404, body: { detail: 'Token not found.' } }
    row.status = 'revoked'
    row.revoked_at = '2026-10-10T01:00:00+00:00'
    return { body: { id: row.id, revoked: true } }
  }

  if (method === 'DELETE' && path.startsWith('/auth/oauth-connections/')) {
    const id = decodeURIComponent(path.split('/').pop()!)
    const index = state.oauthConnections.findIndex((c) => c.client_id === id)
    if (index < 0) return { status: 404, body: { detail: 'Connection not found.' } }
    state.oauthConnections.splice(index, 1)
    return { body: { client_id: id, disconnected: true } }
  }

  const handler = HANDLERS[`${method} ${path}`]
  return handler ? handler(req, state) : { status: 404, body: { detail: `unmocked: ${method} ${path}` } }
}

export async function installMockApi(page: Page): Promise<MockApi> {
  const state: MockState = {
    health: { status: 'ok', environment: 'production', db_connected: null },
    dbHealth: { db_connected: true },
    scanStatuses: [{ username: 'octocat', status: 'done', repos_scanned: 3 }],
    crawlerLogId: 100,
    notification: { slack_webhook_url: null, notifications_enabled: false },
    mcpTokens: [],
    oauthConnections: [],
    inactiveRepos: [],
    exceptions: [],
    username: 'octocat',
  }
  const requests: RecordedRequest[] = []
  const overrides = new Map<string, MockHandler[]>()

  await page.route(`**${API_PREFIX}/**`, async (route: Route) => {
    const request = route.request()
    const url = new URL(request.url())
    let body: unknown = null
    const raw = request.postData()
    if (raw) {
      try { body = JSON.parse(raw) } catch { body = raw }
    }
    const req: RecordedRequest = {
      method: request.method(),
      path: url.pathname.slice(API_PREFIX.length),
      query: url.searchParams,
      headers: request.headers(),
      body,
    }
    requests.push(req)

    // 後から登録したオーバーライドを優先し、undefined を返したら次の候補へ進む
    const handlers = overrides.get(`${req.method} ${req.path}`) ?? []
    let response: MockResponse | undefined
    for (let i = handlers.length - 1; i >= 0 && !response; i--) response = handlers[i](req)
    response ??= defaultResponse(req, state)

    await route.fulfill({
      status: response.status ?? 200,
      contentType: 'application/json',
      body: JSON.stringify(response.body ?? null),
    })
  })

  return {
    state,
    requests,
    requestsTo: (path, method = 'GET') =>
      requests.filter((r) => r.path === path && r.method === method),
    lastQuery: (path) => requests.filter((r) => r.path === path).at(-1)?.query,
    override: (method, path, handler) => {
      const key = `${method} ${path}`
      overrides.set(key, [...(overrides.get(key) ?? []), handler])
    },
  }
}
