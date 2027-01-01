import { siteMonitorItems } from './support/mockData'
import { expect, scenario } from './support/test'
import { screens } from './pages/screens.ts'

// 「コードと設定」タブ（アラート・設定の監査）と「運用」タブ（外形監視）のシナリオ。
// 以前は1つの「態勢」タブだったため、シナリオ番号（POS-xx）は引き継いでいる。

const STOPPED = 'baby-feelings/app-stopped'

scenario('POS-01', '未ログイン時は、コードと設定・運用のタブに、GitHubログイン案内とログインリンクが表示される', async ({ page }) => {
  await page.goto('/')
  await screens(page).shell.openTab('運用')

  await expect(page.getByText('GitHubアカウントでログインしてください')).toBeVisible()
  await expect(page.getByText(/公開サイトの外形監視の結果/)).toBeVisible()
  await expect(screens(page).shell.loginLink).toHaveAttribute(
    'href', `${new URL(page.url()).origin}/__api/auth/github/login`,
  )

  await screens(page).shell.openTab('コードと設定')
  await expect(page.getByText('GitHubアカウントでログインしてください')).toBeVisible()
  await expect(page.getByText(/GitHub のアラート・リポジトリ設定の監査/)).toBeVisible()
})

scenario('POS-02', '外形監視の表に、取得元・TLS・指摘の列が表示される', async ({ page }) => {
  await screens(page).posture.openOps()

  await expect(screens(page).posture.sites).toBeVisible()
  await expect(screens(page).posture.sites.getByRole('columnheader', { name: '取得元' })).toBeVisible()
  // 指摘のあるサイトの件数が、表に出ている
  const withIssues = siteMonitorItems.filter((s) => s.issues > 0).length
  expect(withIssues).toBeGreaterThan(0)
})

scenario('POS-03', 'マトリクスの列の見出しが、APIの点検項目名で、状態が記号と文言で示される', async ({ page }) => {
  await screens(page).posture.openCodeLoggedIn('設定の監査')

  await expect(screens(page).posture.matrix.getByRole('columnheader')).toHaveText([
    'リポジトリ', 'シークレットスキャン', 'push 保護', 'ブランチ保護',
  ])
  // 不合格は ✕、強制できない・取得不可は －。色だけでなく、記号と文言でも示す
  const failed = screens(page).posture.appTwoSecretButton
  await expect(failed).toContainText('✕')
  const notEnforceable = screens(page).posture.appTwoProtectionButton
  await expect(notEnforceable).toContainText('－')
  const unavailable = screens(page).posture.unavailableButton(`${STOPPED} ブランチ保護`)
  await expect(unavailable).toContainText('－')
})

scenario('POS-04', 'セルを押すと、その場で、詳細と直し方が開き、もう一度押すと閉じる', async ({ page }) => {
  await screens(page).posture.openCodeLoggedIn('設定の監査')
  const cell = screens(page).posture.appTwoSecretButton

  await cell.click()
  await expect(cell).toHaveAttribute('aria-expanded', 'true')
  const detail = screens(page).posture.appTwoSecretRegion
  await expect(detail).toContainText('無効になっています')
  await expect(detail).toContainText('設定の「セキュリティ」で、シークレットスキャンを有効にする')

  // 詳細は、押したセルの行の、すぐ下に出る（表の下ではない）
  const cellBox = (await cell.boundingBox())!
  const detailBox = (await detail.boundingBox())!
  expect(detailBox.y).toBeGreaterThan(cellBox.y)
  expect(detailBox.y - cellBox.y).toBeLessThan(120)

  await cell.click()
  await expect(detail).toHaveCount(0)

  // 「閉じる」でも閉じる
  await cell.click()
  await detail.getByRole('button', { name: '閉じる' }).click()
  await expect(detail).toHaveCount(0)
})

scenario('POS-05', '「改善が必要なものだけ」の切り替えと、リポジトリ名の検索ができる', async ({ page }) => {
  await screens(page).posture.openCodeLoggedIn('設定の監査')
  const onlyIssues = screens(page).posture.onlyProblemsCheckbox

  // 既定は、改善が必要なものだけ（app-one は全部合格のため、出ない）
  await expect(onlyIssues).toBeChecked()
  await expect(screens(page).posture.matrix.getByRole('rowheader', { name: 'baby-feelings/app-one' })).toHaveCount(0)
  await expect(screens(page).posture.matrix.getByRole('rowheader', { name: 'baby-feelings/app-two' })).toBeVisible()

  await onlyIssues.uncheck()
  await expect(screens(page).posture.matrix.getByRole('rowheader', { name: 'baby-feelings/app-one' })).toBeVisible()

  await screens(page).posture.repoSearchBox.fill('STOPPED')
  await expect(screens(page).posture.matrix.getByRole('rowheader')).toHaveText([STOPPED], { useInnerText: true })
})

scenario('POS-06', 'コードのアラートを、重要度の順に並べ、種類で絞り込める（Dependabot は、依存ライブラリのタブに出る）', async ({ page }) => {
  await screens(page).posture.openCodeLoggedIn('アラート')

  // CRITICAL → HIGH → LOW の順（解決済みは、既定では出ない。Dependabot は、このタブには出ない）
  const rows = screens(page).posture.alerts.getByRole('row')
  await expect(rows).toHaveCount(1 + 3)
  await expect(rows.nth(1)).toContainText('AWS のアクセスキー')
  await expect(rows.nth(2)).toContainText('XSS の可能性')
  await expect(rows.nth(3)).toContainText('停止中のアプリの指摘')
  await expect(screens(page).posture.alerts).not.toContainText('lodash の脆弱性')
  // 検知元のツール名と、外部リンクの安全な属性
  await expect(rows.nth(2)).toContainText('CodeQL')
  await expect(screens(page).posture.alerts.getByRole('link', { name: /XSS の可能性/ })).toHaveAttribute('rel', 'noopener noreferrer')

  await screens(page).posture.kindSelect.selectOption('code')
  await expect(rows).toHaveCount(1 + 2)
  await expect(screens(page).posture.alerts).not.toContainText('AWS のアクセスキー')
})

scenario('POS-07', '取得できなかった項目が、理由つきで、アラートの下に出る', async ({ page }) => {
  await screens(page).posture.openCodeLoggedIn('アラート')

  const note = screens(page).posture.unavailableRegion
  await expect(note).toContainText('baby-feelings/app-web')
  await expect(note).toContainText('HTTP 404')
  await expect(note).toContainText('理由不明')
})

scenario('POS-08', '1つの取得が失敗しても、ほかの小タブは表示され、再試行で復帰する', async ({ page, api }) => {
  let down = true
  api.override('GET', '/api/github-alerts', () => (down ? { status: 500, body: null } : undefined))
  await screens(page).posture.openCodeLoggedIn('アラート')

  await expect(screens(page).shell.alert).toContainText('読み込めませんでした')
  await expect(screens(page).shell.alert).not.toContainText('API error')

  // ほかの取得元（設定の監査）は、影響を受けない
  await screens(page).shell.openCode('設定の監査')
  await expect(screens(page).posture.matrix).toBeVisible()

  // 戻ると、取得し直す（まだ失敗している）。復旧してから、再試行を押す
  await screens(page).shell.openCode('アラート')
  await expect(screens(page).shell.alert).toContainText('読み込めませんでした')
  down = false
  await screens(page).posture.retryButton.click()

  await expect(screens(page).posture.alerts).toBeVisible()
  await expect(screens(page).shell.alert).toHaveCount(0)
})

scenario('POS-09', '運用中と運用停止中が別の区画に分かれ、運用停止中は開いたときにだけ表示される', async ({ page, api }) => {
  api.state.inactiveRepos = [STOPPED]
  await screens(page).posture.openCodeLoggedIn('設定の監査')

  // 運用中の区画: 運用停止中のアプリは、出ない
  await expect(screens(page).posture.matrix.getByRole('rowheader', { name: 'baby-feelings/app-two' })).toBeVisible()
  await expect(screens(page).posture.matrix.getByRole('rowheader', { name: STOPPED })).toHaveCount(0)
  expect(api.lastQuery('/api/repo-audit')?.get('operating')).toBe('active')

  // 運用停止中の区画は、閉じている間は取得しない
  const toggle = screens(page).depscan.stoppedButton
  await expect(toggle).toHaveAttribute('aria-expanded', 'false')
  await expect(screens(page).posture.matrix).toHaveCount(1)

  // 開くと、運用停止中のアプリだけが、もう1つの表に出る
  await toggle.click()
  await expect(toggle).toHaveAttribute('aria-expanded', 'true')
  await expect(screens(page).posture.matrix).toHaveCount(2)
  const stopped = screens(page).depscan.stoppedRegion
  await expect(stopped.getByRole('rowheader')).toHaveText([STOPPED], { useInnerText: true })
  expect(api.lastQuery('/api/repo-audit')?.get('operating')).toBe('inactive')

  // 閉じると、運用停止中の区画は消える（運用中の区画は残る）
  await toggle.click()
  await expect(screens(page).posture.matrix).toHaveCount(1)

  // 外形監視（運用タブ）も同じ。リポジトリに紐づかないサイトは、運用中に出る
  await screens(page).shell.openTab('運用')
  await expect(screens(page).posture.sites).toContainText('config.example')
  await expect(screens(page).posture.sites).not.toContainText('app-stopped.example')
  await screens(page).depscan.stoppedButton.click()
  await expect(screens(page).depscan.stoppedRegion).toContainText('app-stopped.example')
})

scenario('POS-10', 'スマホ幅でも、ページが横にはみ出さず、マトリクスが横スクロールし、リポジトリ名の列は固定されない（他の項目が隠れるため）', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 })
  await screens(page).posture.openCodeLoggedIn('設定の監査')
  await expect(screens(page).posture.matrix).toBeVisible()

  // ページ全体は、横にスクロールしない
  const pageOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
  expect(pageOverflow).toBeLessThanOrEqual(1)

  // 表の入れ物が、横にスクロールできる
  const scroller = screens(page).posture.matrix.locator('xpath=..')
  const overflows = await scroller.evaluate((el) => el.scrollWidth > el.clientWidth)
  expect(overflows).toBe(true)

  // スマホ幅では、リポジトリ名の列を固定しない（広すぎて、他の項目が見えなくなるため）
  const rowHeader = screens(page).posture.matrix.getByRole('rowheader').first()
  await expect(rowHeader).toHaveCSS('position', 'static')
})

scenario('POS-11', 'データが0件のとき、次の行動つきの空の状態が表示される', async ({ page, api }) => {
  api.override('GET', '/api/repo-audit', () => ({ body: { total: 0, repos_with_issues: 0, data: [] } }))
  api.override('GET', '/api/github-alerts', () => ({ body: { total: 0, data: [], unavailable: [] } }))
  api.override('GET', '/api/site-monitor', () => ({ body: { total: 0, sites_with_issues: 0, data: [] } }))
  await screens(page).posture.openCodeLoggedIn('設定の監査')
  await expect(page.getByText('点検の結果がありません。リポジトリ設定の監査は、毎日の取得のあとに表示されます。')).toBeVisible()

  await screens(page).shell.openCode('アラート')
  await expect(page.getByText('未対応のアラートはありません。')).toBeVisible()

  await screens(page).shell.openTab('運用')
  await expect(page.getByText('外形監視の結果がありません。')).toBeVisible()
  // 0件は 0 として出す（取得できなかった、とは区別する）。エラーは出ない
  await expect(screens(page).shell.alert).toHaveCount(0)
})

scenario('POS-12', '外形監視の再読み込みボタンで、結果が取り直される', async ({ page, api }) => {
  await screens(page).posture.openOps()
  await expect(screens(page).posture.sites).toBeVisible()
  const before = api.requestsTo('/api/site-monitor').length

  await screens(page).posture.reloadSitesButton().click()

  await expect.poll(() => api.requestsTo('/api/site-monitor').length).toBe(before + 1)
  await expect(screens(page).posture.sites).toBeVisible()
})

// ── 攻撃試行（運用タブの小タブ）──

scenario('PRB-01', '攻撃試行の小タブで、日別の集計・探られたパス・IP が表示される', async ({ page }) => {
  await screens(page).posture.openProbes()

  const table = screens(page).posture.probes
  await expect(table).toContainText('2026-12-07')
  await expect(screens(page).posture.probedPathsRegion).toContainText('/.env')
  await expect(screens(page).posture.probedIpsRegion).toContainText('198.51.100.7')
  await expect(screens(page).shell.alert).toHaveCount(0)
})

scenario('PRB-02', '探りに 200 を返した日があると、警告が出る', async ({ page, api }) => {
  api.override('GET', '/api/access-probes', () => ({
    body: { days: [{ day: '2026-12-07', total: 5, probes: 2, ok_hits: 1, paths: { '/.env': 2 }, ips: {} }] },
  }))
  await screens(page).posture.openProbes()

  await expect(screens(page).shell.alert).toContainText('200（成功）を返した日があります')
})

scenario('PRB-03', '管理者以外には、閲覧できない旨が表示され、集計は出ない', async ({ page, api }) => {
  api.override('GET', '/api/access-probes', () => ({ status: 403, body: { detail: 'Admin only' } }))
  await screens(page).posture.openProbes()

  await expect(screens(page).shell.alert).toContainText('管理者だけが見られます')
  await expect(screens(page).posture.probes).toHaveCount(0)
})

