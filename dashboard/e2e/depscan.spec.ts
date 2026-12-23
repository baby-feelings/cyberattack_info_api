import { API_PREFIX } from './support/mockApi'
import { expect, openDependencies, openTab, scenario, seedSession, type Locator, type Page } from './support/test'
import { DEPSOPS_TOTAL, depscanFindings, depsopsItems } from './support/mockData'

const TABLE = '依存ライブラリ脆弱性一覧'

// ログイン済みの状態で DEPSCAN タブを開き、一覧が表示されるまで待つ
// Dependabot 運用の一覧は、初期表示が「未解決」（PR ごとの最新の状態）。全件を見るテストは、先に「すべて」を選ぶ
async function showAllStates(dialog: Locator) {
  await dialog.getByRole('group', { name: '状態フィルター', exact: true }).getByRole('button', { name: 'すべて' }).click()
}

async function openDepscan(page: Page) {
  await seedSession(page)
  await page.goto('/')
  await openTab(page, '依存ライブラリ')
  const table = page.getByRole('table', { name: TABLE })
  await expect(table).toBeVisible()
  return table
}

scenario('DEP-01', '未ログイン時はGitHubログイン案内とログインリンクが表示される', async ({ page, api }) => {
  await page.goto('/')
  await openTab(page, '依存ライブラリ')

  await expect(page.getByText('GitHubアカウントでログインしてください')).toBeVisible()
  await expect(page.getByText(/あなた自身が所有する GitHub リポジトリ/)).toBeVisible()
  await expect(page.getByRole('link', { name: 'GitHubでログイン' }))
    .toHaveAttribute('href', `${new URL(page.url()).origin}${API_PREFIX}/auth/github/login`)

  // 未ログインでは検知データの取得は行われない
  expect(api.requestsTo('/api/depscan')).toHaveLength(0)
  expect(api.requestsTo('/auth/scan-status')).toHaveLength(0)
})

scenario('DEP-02', 'ログイン済みでスキャン中表示から完了後にパネルへ遷移する', async ({ page, api }) => {
  // 取得の回数に依存しないよう、「完了させる」操作をするまで、実行中を返し続ける
  // （開発サーバーの StrictMode では、画面の表示直後に、取得が2回走るため）
  let finished = false
  api.override('GET', '/auth/scan-status', () => ({
    body: finished
      ? { username: 'octocat', status: 'done', repos_scanned: 3 }
      : { username: 'octocat', status: 'running' },
  }))
  await seedSession(page)
  await page.goto('/')
  await openTab(page, '依存ライブラリ')

  await expect(page.getByText('octocat のリポジトリをスキャン中です')).toBeVisible()
  await expect(page.getByRole('table', { name: TABLE })).toHaveCount(0)

  // 4秒間隔のポーリングで完了を検知し、パネルが表示される
  finished = true
  await expect(page.getByRole('table', { name: TABLE })).toBeVisible({ timeout: 15_000 })
  await expect(page.getByText('octocat のリポジトリをスキャン中です')).toHaveCount(0)
  await expect(page.getByText('ログイン中:')).toBeVisible()
})

scenario('DEP-03', 'パッケージ単位に集約した一覧と件数サマリーが表示される', async ({ page }) => {
  const table = await openDepscan(page)

  // 未解決4件 → 3パッケージ（lodash は同一パッケージ・同一バージョンで2件を集約）
  await expect(table.getByRole('row')).toHaveCount(4)
  // 帯: 対応が必要な件数（CRITICAL 1 + HIGH 1）と、未解決の総件数
  await expect(page.getByText('件が対応必要（CRITICAL・HIGH）')).toBeVisible()
  await expect(page.getByText('未解決 4 件のうち')).toBeVisible()

  // 重大度が高いグループが先頭
  const lodash = table.getByRole('row').nth(1)
  await expect(lodash).toContainText('lodash')
  await expect(lodash).toContainText('4.17.15')
  await expect(lodash).toContainText('CRITICAL')
  await expect(lodash).toContainText('KEV')
  await expect(lodash).toContainText('計2件')
  await expect(lodash).toContainText('Public')
  await expect(lodash).toContainText('到達可能')
  await expect(lodash).toContainText('4.17.19 +1')

  // 修正版なし・Private・未使用の可能性
  const requests = page.getByRole('row', { name: /requests/ })
  await expect(requests).toContainText('未提供')
  await expect(requests).toContainText('Private')
  await expect(requests).toContainText('未使用の可能性')
  // 公開範囲・到達可能性が未取得（null）の旧レコードは「不明」、公開範囲バッジなし
  const express = page.getByRole('row', { name: /express/ })
  await expect(express).toContainText('不明')
  await expect(express).not.toContainText('Public')
  await expect(express).not.toContainText('Private')

  // グラフは最初から表示されている
  await expect(page.getByText('リポジトリ別件数（未解決）')).toBeVisible()
  await expect(page.locator('.recharts-wrapper').first()).toBeVisible()
})

scenario('DEP-04', '行クリックで個別CVE・ロックファイル・修正版が展開される', async ({ page }) => {
  const table = await openDepscan(page)
  const row = table.getByRole('row').nth(1)
  const detail = row.locator('xpath=following-sibling::tr[1]')

  await row.click()
  await expect(row).toHaveAttribute('aria-expanded', 'true')
  await expect(detail).toContainText('ロックファイル:')
  await expect(detail).toContainText('package-lock.json')
  await expect(detail.getByRole('link', { name: 'GHSA-lodash-1' }))
    .toHaveAttribute('href', 'https://osv.dev/vulnerability/GHSA-lodash-1')
  await expect(detail.getByRole('link', { name: 'GHSA-lodash-2' })).toBeVisible()
  await expect(detail).toContainText('lodash の脆弱性 (GHSA-lodash-1)')
  // 優先度判定に寄与した要因のバッジ
  await expect(detail).toContainText('KEV掲載')
  await expect(detail).toContainText('到達可能')
  await expect(detail).toContainText('公開リポジトリ')
  await expect(detail).toContainText('修正版:')
  await expect(detail).toContainText('4.17.21')

  await row.click()
  await expect(row).toHaveAttribute('aria-expanded', 'false')
  await expect(page.getByText('ロックファイル:')).toBeHidden()
})

scenario('DEP-05', '深刻度フィルターでリクエストと一覧が絞り込まれる', async ({ page, api }) => {
  const table = await openDepscan(page)
  const sev = page.getByRole('group', { name: '深刻度フィルター' })

  await sev.getByRole('button', { name: 'MEDIUM' }).click()
  await expect(sev.getByRole('button', { name: 'MEDIUM' })).toHaveAttribute('aria-pressed', 'true')
  await expect(table.getByRole('row')).toHaveCount(2)
  await expect(table.getByRole('row').nth(1)).toContainText('requests')
  expect(api.lastQuery('/api/depscan')?.get('severity')).toBe('MEDIUM')

  await sev.getByRole('button', { name: 'ALL' }).click()
  await expect(table.getByRole('row')).toHaveCount(4)
  expect(api.lastQuery('/api/depscan')?.get('severity')).toBeNull()
})

scenario('DEP-06', '「解決済みを含む」切替で解決済みが表示される', async ({ page, api }) => {
  const table = await openDepscan(page)
  const toggle = page.getByRole('button', { name: '解決済みを含む' })

  // 既定は未解決のみ（resolved=false）
  expect(api.lastQuery('/api/depscan')?.get('resolved')).toBe('false')
  await expect(toggle).toHaveAttribute('aria-pressed', 'false')
  await expect(page.getByRole('row', { name: /minimist/ })).toHaveCount(0)

  await toggle.click()
  await expect(toggle).toHaveAttribute('aria-pressed', 'true')
  const minimist = page.getByRole('row', { name: /minimist/ })
  await expect(minimist).toBeVisible()
  await expect(minimist).toContainText('解決済み')
  await expect(table.getByRole('row')).toHaveCount(5)
  expect(api.lastQuery('/api/depscan')?.has('resolved')).toBe(false)

  await toggle.click()
  await expect(page.getByRole('row', { name: /minimist/ })).toHaveCount(0)
})

scenario('DEP-07', '複数オーナーのときオーナーフィルターが表示され絞り込める', async ({ page, api }) => {
  const table = await openDepscan(page)
  const owners = page.getByRole('group', { name: 'オーナーフィルター' })

  await expect(owners.getByRole('button')).toHaveText(['ALL', 'baby-feelings', 'other-owner'])
  await owners.getByRole('button', { name: 'other-owner' }).click()

  await expect(owners.getByRole('button', { name: 'other-owner' })).toHaveAttribute('aria-pressed', 'true')
  await expect(table.getByRole('row')).toHaveCount(2)
  await expect(table.getByRole('row').nth(1)).toContainText('express')
  expect(api.lastQuery('/api/depscan')?.get('owner')).toBe('other-owner')

  await owners.getByRole('button', { name: 'ALL' }).click()
  await expect(table.getByRole('row')).toHaveCount(4)
})

scenario('DEP-08', 'Dependabot運用状況モーダルを開き一覧・フィルターを操作できる', async ({ page, api }) => {
  await openDepscan(page)
  await openDependencies(page, 'Dependabot運用')

  const dialog = page.getByRole('region', { name: 'Dependabot 運用状況' })
  const table = dialog.getByRole('table', { name: 'Dependabot PR 一覧' })
  await expect(dialog).toBeVisible()
  await expect(dialog.getByText('Dependabot 運用状況（DEPSOPS）')).toBeVisible()
  await expect(dialog.locator('.recharts-wrapper').first()).toBeVisible()

  // 初期表示は「未解決」（PR ごとの最新の状態だけを取得する）
  const filters = dialog.getByRole('group', { name: '状態フィルター', exact: true })
  await expect(filters.getByRole('button', { name: '未解決' })).toHaveAttribute('aria-pressed', 'true')
  expect(api.lastQuery('/api/depsops')?.get('action')).toBe('flagged')
  expect(api.lastQuery('/api/depsops')?.get('latest_only')).toBe('true')
  const unresolved = depsopsItems.filter((d) => d.action === 'flagged').length
  await expect(table.getByRole('row')).toHaveCount(Math.min(unresolved, 20) + 1)
  await expect(table.getByText('マージ済み')).toHaveCount(0)
  // 未解決の行: 状態バッジ・理由・種別・互換性スコアなし（奇数番目の PR）
  const row = table.getByRole('row').nth(1)
  await expect(row).toContainText('未解決')
  await expect(row).toContainText('バージョン更新')
  await expect(row).toContainText('メジャーアップデートのため要確認 (#101)')

  // 「すべて」: マージ済みも並ぶ。互換性スコア画像・PRリンク・種別バッジ
  await filters.getByRole('button', { name: 'すべて' }).click()
  await expect(filters.getByRole('button', { name: 'すべて' })).toHaveAttribute('aria-pressed', 'true')
  expect(api.lastQuery('/api/depsops')?.has('action')).toBe(false)
  expect(api.lastQuery('/api/depsops')?.get('latest_only')).toBe('true')
  await expect(table.getByRole('row')).toHaveCount(21)
  const first = table.getByRole('row').nth(1)
  await expect(first).toContainText('マージ済み')
  await expect(first).toContainText('セキュリティ更新')
  await expect(first.getByRole('img', { name: 'Dependabot compatibility score' })).toBeVisible()
  await expect(first.getByRole('link', { name: /#100 Bump dep-1/ }))
    .toHaveAttribute('href', 'https://github.com/baby-feelings/app-one/pull/100')
  await expect(table.getByRole('row').nth(3)).toContainText('マージ済み')
  await expect(table.getByRole('row').nth(3)).toContainText('不明')
  // 非公開リポジトリ（app-one）の行だけ、サインインが必要という注記が出る
  await expect(first).toContainText('GitHub へのサインインが必要')
  await expect(table.getByRole('row').nth(2)).not.toContainText('サインインが必要')

  // 「マージ済み」: 未解決は並ばない
  await filters.getByRole('button', { name: 'マージ済み' }).click()
  expect(api.lastQuery('/api/depsops')?.get('action')).toBe('merged')
  await expect(table.getByText('未解決')).toHaveCount(0)
  // 解決済みPRは履歴ごと削除されるため「解消済み」フィルターは存在しない
  await expect(filters.getByRole('button', { name: '解消済み' })).toHaveCount(0)
})

scenario('DEP-09', '検知とDependabot運用の小タブを切り替えられ、Dependabot運用は表示したときだけ取得する', async ({ page, api }) => {
  await openDepscan(page)
  // 検知の画面では、DEPSOPS のデータを取得しない
  expect(api.requestsTo('/api/depsops')).toHaveLength(0)

  await openDependencies(page, 'Dependabot運用')
  const panel = page.getByRole('region', { name: 'Dependabot 運用状況' })
  await expect(panel).toBeVisible()
  await expect(panel.getByRole('table', { name: 'Dependabot PR 一覧' })).toBeVisible()
  const callsWhileShown = api.requestsTo('/api/depsops').length
  expect(callsWhileShown).toBeGreaterThan(0)

  // 検知へ戻ると、検知の一覧が表示され、Dependabot運用の画面は消える
  await openDependencies(page, '検知')
  await expect(page.getByRole('table', { name: TABLE })).toBeVisible()
  await expect(panel).toHaveCount(0)
  expect(api.requestsTo('/api/depsops')).toHaveLength(callsWhileShown)
})

scenario('DEP-10', 'ログアウトは確認ダイアログを経て未ログインに戻る（キャンセルで維持）', async ({ page }) => {
  await openDepscan(page)
  const logout = page.getByRole('button', { name: 'ログアウト' })

  // キャンセルすると、ログイン状態のまま
  page.once('dialog', (dialog) => {
    expect(dialog.message()).toBe('ログアウトしますか？')
    void dialog.dismiss()
  })
  await logout.click()
  await expect(page.getByText('ログイン中:')).toBeVisible()
  expect(await page.evaluate(() => localStorage.getItem('depscan_session_token'))).toBe('test-session-token')

  // 承認するとセッションが破棄され、ログイン案内に戻る
  page.once('dialog', (dialog) => void dialog.accept())
  await logout.click()
  await expect(page.getByText('GitHubアカウントでログインしてください')).toBeVisible()
  expect(await page.evaluate(() => localStorage.getItem('depscan_session_token'))).toBeNull()
  expect(await page.evaluate(() => localStorage.getItem('depscan_session_user'))).toBeNull()
})

scenario('DEP-11', 'スキャンエラー状態のときエラーバナーが表示される', async ({ page, api }) => {
  api.state.scanStatuses = [{ username: 'octocat', status: 'error', error_message: 'rate limit exceeded' }]
  await seedSession(page)
  await page.goto('/')
  await openTab(page, '依存ライブラリ')

  await expect(page.getByText('スキャン中にエラーが発生しました: rate limit exceeded')).toBeVisible()
  // エラーでもスキャン中表示にはならず、既存データのパネルは閲覧できる
  await expect(page.getByRole('table', { name: TABLE })).toBeVisible()
})

scenario('DEP-12', 'セッション失効（401）で自動的にログアウトされる', async ({ page, api }) => {
  api.override('GET', '/auth/scan-status', () => ({ status: 401, body: { detail: 'expired' } }))
  await seedSession(page)
  await page.goto('/')
  await openTab(page, '依存ライブラリ')

  await expect(page.getByText('GitHubアカウントでログインしてください')).toBeVisible()
  expect(await page.evaluate(() => localStorage.getItem('depscan_session_token'))).toBeNull()
})

scenario('DEP-18', '表示時にセッションが延長され、新しいトークンが保存される（Issue #337）', async ({ page, api }) => {
  api.override('POST', '/auth/refresh', () => ({
    body: { token: 'refreshed-token', username: 'octocat' },
  }))
  await seedSession(page)
  await page.goto('/')
  await openTab(page, '依存ライブラリ')

  await expect.poll(() => page.evaluate(() => localStorage.getItem('depscan_session_token')))
    .toBe('refreshed-token')
  expect(api.requestsTo('/auth/refresh', 'POST')).toHaveLength(1)
})

scenario('DEP-19', '延長できない（ログインから上限日数を超えた等）セッションはログアウトされる', async ({ page, api }) => {
  api.override('POST', '/auth/refresh', () => ({ status: 401, body: { detail: 'expired' } }))
  await seedSession(page)
  await page.goto('/')
  await openTab(page, '依存ライブラリ')

  await expect(page.getByText('GitHubアカウントでログインしてください')).toBeVisible()
  expect(await page.evaluate(() => localStorage.getItem('depscan_session_token'))).toBeNull()
})

scenario('DEP-13', '新しいクロールを検知すると更新バナーが表示され更新できる', async ({ page, api }) => {
  // 2分間隔の確認ポーリングを待たずに進められるよう、ブラウザの時計を制御する
  await page.clock.install()
  await seedSession(page)
  await page.goto('/')
  await openTab(page, '依存ライブラリ')
  await expect(page.getByRole('table', { name: TABLE })).toBeVisible()
  // 表示データの基準となるクロールログIDが記録されるまで待つ
  await expect.poll(() => api.requestsTo('/api/crawler-logs').length).toBeGreaterThan(0)
  await expect(page.getByText('新しいデータがあります')).toHaveCount(0)

  // 新しいクロールが完了した状態にして2分以上進める
  api.state.crawlerLogId = 101
  await page.clock.runFor(125_000)
  await expect(page.getByText('新しいデータがあります')).toBeVisible()

  // バナーの「更新」で再取得し、バナーは消える
  const before = api.requestsTo('/api/depscan').length
  await page.getByRole('button', { name: '更新', exact: true }).click()
  await expect(page.getByText('新しいデータがあります')).toHaveCount(0)
  expect(api.requestsTo('/api/depscan').length).toBeGreaterThan(before)

  // 以降、同じIDのままではバナーは再表示されない
  await page.clock.runFor(125_000)
  await expect(page.getByText('新しいデータがあります')).toHaveCount(0)
})

scenario('DEP-14', '該当なしのとき空状態メッセージが表示される', async ({ page, api }) => {
  api.override('GET', '/api/depscan', () => ({ body: { total: 0, page: 1, per_page: 200, data: [] } }))
  await seedSession(page)
  await page.goto('/')
  await openTab(page, '依存ライブラリ')

  await expect(page.getByText('該当する依存ライブラリ脆弱性はありません')).toBeVisible()
  await expect(page.getByRole('table', { name: TABLE })).toHaveCount(0)
})

scenario('DEP-15', 'リクエストにBearerトークンが付与される（X-API-KEYではない）', async ({ page, api }) => {
  await openDepscan(page)

  for (const path of ['/api/depscan', '/api/depscan/stats', '/auth/scan-status']) {
    const [req] = api.requestsTo(path)
    expect(req.headers['authorization'], path).toBe('Bearer test-session-token')
    expect(req.headers['x-api-key'], path).toBeUndefined()
  }
  // 「最終取得」（crawler-logs）も、ログイン中はセッショントークンで呼ぶ（公開キーには KEV・OSV の行しか
  // 返らないため。Issue #739）
  const [logsReq] = api.requestsTo('/api/crawler-logs')
  expect(logsReq.headers['authorization']).toBe('Bearer test-session-token')
  expect(logsReq.headers['x-api-key']).toBeUndefined()
  // 全件取得は API の最大 per_page=200 で行う
  expect(api.requestsTo('/api/depscan')[0].query.get('per_page')).toBe('200')
})

scenario('DEP-16', 'モーダルのページ送りと該当なし状態', async ({ page, api }) => {
  await openDepscan(page)
  await openDependencies(page, 'Dependabot運用')
  const dialog = page.getByRole('region', { name: 'Dependabot 運用状況' })
  await showAllStates(dialog)
  const bottom = dialog.getByRole('navigation', { name: 'ページ送り（下部）' })

  // 45件 / 20件 = 3ページ。最終ページは5件
  await expect(bottom).toContainText('1 / 3')
  await expect(bottom).toContainText(`（${DEPSOPS_TOTAL} 件）`)
  await bottom.getByRole('button', { name: '次へ →' }).click()
  await expect(bottom).toContainText('2 / 3')
  expect(api.lastQuery('/api/depsops')?.get('page')).toBe('2')
  expect(api.lastQuery('/api/depsops')?.get('per_page')).toBe('20')
  await bottom.getByRole('button', { name: '次へ →' }).click()
  await expect(dialog.getByRole('table', { name: 'Dependabot PR 一覧' }).getByRole('row')).toHaveCount(6)

  // 該当するPRがない状態フィルターでは空状態になる
  api.override('GET', '/api/depsops', (req) => (
    req.query.get('action') === 'flagged' ? { body: { total: 0, page: 1, per_page: 20, data: [] } } : undefined
  ))
  await dialog.getByRole('group', { name: '状態フィルター', exact: true }).getByRole('button', { name: '未解決' }).click()
  await expect(dialog.getByText('該当する PR はありません')).toBeVisible()
})

scenario('DEP-17', 'モーダルのページ送りの最初/最後ボタンとページ番号の直接入力', async ({ page, api }) => {
  await openDepscan(page)
  await openDependencies(page, 'Dependabot運用')
  const dialog = page.getByRole('region', { name: 'Dependabot 運用状況' })
  await showAllStates(dialog)
  const bottom = dialog.getByRole('navigation', { name: 'ページ送り（下部）' })
  const first = bottom.getByRole('button', { name: '最初のページへ' })
  const last = bottom.getByRole('button', { name: '最後のページへ' })
  const jump = bottom.getByLabel('ページ番号を入力')
  const move = bottom.getByRole('button', { name: '入力したページへ移動' })

  // 1ページ目: 「最初」は押せず「最後」は押せる。入力欄が空のうちは「移動」も押せない
  await expect(bottom).toContainText('1 / 3')
  await expect(first).toBeDisabled()
  await expect(last).toBeEnabled()
  await expect(move).toBeDisabled()

  // 「最後」で最終ページへ一気に移動する
  await last.click()
  await expect(bottom).toContainText('3 / 3')
  await expect(last).toBeDisabled()
  expect(api.lastQuery('/api/depsops')?.get('page')).toBe('3')

  // 「最初」で1ページ目へ戻る
  await first.click()
  await expect(bottom).toContainText('1 / 3')
  expect(api.lastQuery('/api/depsops')?.get('page')).toBe('1')

  // 数字以外は入力できず、「移動」ボタンで指定ページへ移動する
  await jump.fill('2')
  await expect(jump).toHaveValue('2')
  await move.click()
  await expect(bottom).toContainText('2 / 3')
  expect(api.lastQuery('/api/depsops')?.get('page')).toBe('2')
  await expect(jump).toHaveValue('')

  // 範囲外は最終ページに丸められ、Enterでも確定できる
  await jump.fill('999')
  await jump.press('Enter')
  await expect(bottom).toContainText('3 / 3')
  expect(api.lastQuery('/api/depsops')?.get('page')).toBe('3')

  // 0 は1ページ目に丸められる
  await jump.fill('0')
  await move.click()
  await expect(bottom).toContainText('1 / 3')
})

scenario('DEP-20', '運用中／運用停止中を切り替えると、リクエストと一覧が分かれる', async ({ page, api }) => {
  api.state.inactiveRepos = ['baby-feelings/app-two']
  const table = await openDepscan(page)
  const group = page.getByRole('group', { name: '運用状態フィルター' })

  // 初期表示は運用中のみ（lodash と express。停止中の app-two の requests は出ない）
  await expect(group.getByRole('button', { name: '運用中' })).toHaveAttribute('aria-pressed', 'true')
  expect(api.lastQuery('/api/depscan')?.get('operating')).toBe('active')
  expect(api.lastQuery('/api/depscan/stats')?.get('operating')).toBe('active')
  await expect(table.getByRole('row')).toHaveCount(3)
  await expect(table).not.toContainText('requests')

  await group.getByRole('button', { name: '運用停止中' }).click()
  await expect(group.getByRole('button', { name: '運用停止中' })).toHaveAttribute('aria-pressed', 'true')
  expect(api.lastQuery('/api/depscan')?.get('operating')).toBe('inactive')
  await expect(table.getByRole('row')).toHaveCount(2)
  await expect(table).toContainText('requests')

  // すべては、従来どおり operating を付けない
  await group.getByRole('button', { name: 'すべて' }).click()
  expect(api.lastQuery('/api/depscan')?.has('operating')).toBe(false)
  await expect(table.getByRole('row')).toHaveCount(4)
})

scenario('DEP-21', 'Dependabot運用状況モーダルも運用中／運用停止中で分かれる', async ({ page, api }) => {
  api.state.inactiveRepos = ['baby-feelings/app-two']
  await openDepscan(page)
  await openDependencies(page, 'Dependabot運用')
  const dialog = page.getByRole('region', { name: 'Dependabot 運用状況' })
  await showAllStates(dialog)
  const bottom = dialog.getByRole('navigation', { name: 'ページ送り（下部）' })
  const group = dialog.getByRole('group', { name: '運用状態フィルター' })

  // 45件のうち、app-one（運用中）は23件
  await expect(bottom).toContainText('（23 件）')
  expect(api.lastQuery('/api/depsops')?.get('operating')).toBe('active')
  expect(api.lastQuery('/api/depsops/stats')?.get('operating')).toBe('active')
  await expect(dialog).not.toContainText('baby-feelings/app-two')

  // 運用停止中の app-two は22件。切り替えるとページは1に戻る
  await group.getByRole('button', { name: '運用停止中' }).click()
  await expect(bottom).toContainText('（22 件）')
  expect(api.lastQuery('/api/depsops')?.get('operating')).toBe('inactive')
  expect(api.lastQuery('/api/depsops')?.get('page')).toBe('1')
  await expect(dialog).not.toContainText('baby-feelings/app-one')

  await group.getByRole('button', { name: 'すべて' }).click()
  await expect(bottom).toContainText('（45 件）')
  expect(api.lastQuery('/api/depsops')?.has('operating')).toBe(false)
})

scenario('DEP-22', '左のアプリ一覧で、対応が必要なアプリが上に並び、選ぶと一覧がそのアプリに絞られる', async ({ page }) => {
  const table = await openDepscan(page)
  const rail = page.getByRole('navigation', { name: 'アプリ一覧' })

  // 先頭は「すべてのアプリ」、次に対応が必要（CRITICAL・HIGH）を持つ app-one
  const buttons = rail.getByRole('button')
  await expect(buttons.first()).toContainText('すべてのアプリ')
  await expect(buttons.nth(1)).toContainText('app-one')
  await expect(table.getByRole('row')).toHaveCount(4)

  // app-one を選ぶと lodash だけになり、リポジトリ列は消える
  await buttons.nth(1).click()
  await expect(table.getByRole('row')).toHaveCount(2)
  await expect(table.getByRole('row').nth(1)).toContainText('lodash')
  await expect(table.getByRole('columnheader', { name: 'リポジトリ' })).toHaveCount(0)

  // 「すべてのアプリ」で元に戻る
  await buttons.first().click()
  await expect(table.getByRole('row')).toHaveCount(4)
  await expect(table.getByRole('columnheader', { name: 'リポジトリ' })).toBeVisible()
})


scenario('DEP-23', '依存パッケージのモーダルで、アプリごとに閲覧し、パッケージ・版・エコシステムで検索できる', async ({ page, api }) => {
  await openDepscan(page)
  await openDependencies(page, '依存パッケージ')

  const dialog = page.getByRole('region', { name: '依存パッケージ' })
  await expect(dialog).toBeVisible()
  // 開いただけで、運用中のアプリすべての依存が一覧に出る（何も入力しなくてよい）。Bearer トークンで取得する
  const table = dialog.getByRole('table', { name: '依存パッケージ一覧' })
  // ヘッダー行 + 4件
  await expect(table.getByRole('row')).toHaveCount(5)
  expect(api.lastQuery('/api/depscan/dependencies')?.get('operating')).toBe('active')
  expect(api.requestsTo('/api/depscan/dependencies')[0].headers.authorization).toMatch(/^Bearer /)

  // 左のアプリ一覧: 検知がある依存の多いアプリが先頭。「すべてのアプリ」には依存の総数
  const rail = dialog.getByRole('navigation', { name: 'アプリ一覧' })
  await expect(rail.getByRole('button').first()).toContainText('すべてのアプリ')
  await expect(rail.getByRole('button').nth(1)).toContainText('app-one')
  await expect(rail.getByRole('button').nth(1)).toContainText('1')

  // アプリを選ぶと、そのアプリの依存だけになり、アプリ列は消える
  await rail.getByRole('button', { name: /app-two/ }).click()
  await expect(table.getByRole('row')).toHaveCount(3)
  expect(api.lastQuery('/api/depscan/dependencies')?.get('repo')).toBe('baby-feelings/app-two')
  await expect(table.getByRole('columnheader', { name: 'アプリ' })).toHaveCount(0)
  await rail.getByRole('button', { name: /すべてのアプリ/ }).click()
  await expect(table.getByRole('columnheader', { name: 'アプリ' })).toBeVisible()

  // 脆弱性ありのみ: 未解決の検知がある版は赤いバッジ
  await dialog.getByRole('button', { name: '脆弱性ありのみ' }).click()
  await expect(table.getByRole('row')).toHaveCount(4)
  await expect(table.getByRole('row').nth(1)).toContainText('未解決 2 件')
  expect(api.lastQuery('/api/depscan/dependencies')?.get('vulnerable')).toBe('true')
  await dialog.getByRole('button', { name: '脆弱性ありのみ' }).click()
  await expect(table.getByRole('row')).toHaveCount(5)

  // パッケージ名（部分一致）で検索
  await dialog.getByLabel('パッケージ名（部分一致）').fill('lodash')
  await dialog.getByRole('button', { name: '検索' }).click()
  await expect(table.getByRole('row')).toHaveCount(3)
  await expect(table.getByRole('row').nth(2)).toContainText('検知なし')
  expect(api.lastQuery('/api/depscan/dependencies')?.get('package')).toBe('lodash')

  // バージョン（完全一致）を足す
  await dialog.getByLabel('バージョン（完全一致）').fill('4.17.21')
  await dialog.getByRole('button', { name: '検索' }).click()
  await expect(table.getByRole('row')).toHaveCount(2)
  await expect(table.getByRole('row').nth(1)).toContainText('baby-feelings/app-two')

  // エコシステムで絞り込み、該当なしの表示
  await dialog.getByLabel('バージョン（完全一致）').fill('')
  await dialog.getByLabel('パッケージ名（部分一致）').fill('')
  await dialog.getByLabel('エコシステム').selectOption('Pub')
  await expect(dialog.getByText('該当する依存パッケージはありません')).toBeVisible()
  expect(api.lastQuery('/api/depscan/dependencies')?.get('ecosystem')).toBe('Pub')
})

scenario('DEP-24', 'スマホ幅でも、小タブの文字が縦に崩れず、帯が縦に動かず、ページが横にはみ出さない', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await openDepscan(page)

  const tabs = page.getByRole('tablist', { name: '小タブ' }).getByRole('tab')
  await expect(tabs).toHaveCount(7)
  // 小タブの文字は折り返されず、1行の高さに収まり、全部が同じ1行に並ぶ（入り切らない分は、横にスクロールする）
  const boxes = await tabs.evaluateAll((els) => els.map((el) => el.getBoundingClientRect()))
  for (const box of boxes) {
    expect(box.height).toBeLessThan(60)
    expect(box.width).toBeGreaterThan(40)
  }
  expect(new Set(boxes.map((box) => Math.round(box.top))).size).toBe(1)
  // 帯は縦にスクロールしない（はみ出すと、スマホで触ったときに、帯の中の文字が上下に動く）
  const bar = page.getByRole('tablist', { name: '小タブ' })
  expect(await bar.evaluate((el) => el.scrollHeight - el.clientHeight)).toBeLessThanOrEqual(0)
  await expect(bar).toHaveCSS('overflow-y', 'hidden')
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
  expect(overflow).toBeLessThanOrEqual(1)
})

scenario('DEP-25', '言語・実行環境のモーダルで、アプリごとに版と状態を閲覧し、更新が必要なものだけに絞れる', async ({ page, api }) => {
  await openDepscan(page)
  await openDependencies(page, '言語・実行環境')

  const dialog = page.getByRole('region', { name: '言語・実行環境' })
  await expect(dialog).toBeVisible()
  // 開いただけで、運用中のアプリすべての言語・実行環境が一覧に出る（何も入力しなくてよい）。Bearer トークンで取得する
  const table = dialog.getByRole('table', { name: '言語・実行環境一覧' })
  // ヘッダー行 + 5件
  await expect(table.getByRole('row')).toHaveCount(6)
  expect(api.lastQuery('/api/runtimes')?.get('operating')).toBe('active')
  expect(api.requestsTo('/api/runtimes')[0].headers.authorization).toMatch(/^Bearer /)

  // 対応が急ぐもの（サポート終了）が先頭の行に、状態のバッジと終了済みの表示が出る
  await expect(table.getByRole('row').nth(1)).toContainText('サポート終了')
  await expect(table.getByRole('row').nth(1)).toContainText('終了済み')
  // 下限の指定は「参考」として、警告にしない
  await expect(table).toContainText('参考（下限の指定）')

  // 言語ごとの推奨の版（サポート中で公開から経った最新）。公開直後の 3.15 は出さない
  const strip = dialog.getByLabel('推奨の版')
  await expect(strip).toContainText('Python 3.14')
  await expect(strip).toContainText('Node.js 24')
  await expect(strip).not.toContainText('3.15')

  // 左のアプリ一覧: 対応が必要な数が多いアプリが先頭。「すべてのアプリ」には検出した数の合計
  const rail = dialog.getByRole('navigation', { name: 'アプリ一覧' })
  await expect(rail.getByRole('button').first()).toContainText('すべてのアプリ')
  await expect(rail.getByRole('button').nth(1)).toContainText('app-one')

  // アプリを選ぶと、そのアプリの設定だけになり、アプリ列は消える
  await rail.getByRole('button', { name: /app-two/ }).click()
  await expect(table.getByRole('row')).toHaveCount(3)
  expect(api.lastQuery('/api/runtimes')?.get('repo')).toBe('baby-feelings/app-two')
  await expect(table.getByRole('columnheader', { name: 'アプリ' })).toHaveCount(0)
  await rail.getByRole('button', { name: /すべてのアプリ/ }).click()
  await expect(table.getByRole('columnheader', { name: 'アプリ' })).toBeVisible()

  // 更新が必要なものだけ（サポート終了・期限間近・更新あり）
  await dialog.getByRole('button', { name: '更新が必要なものだけ' }).click()
  await expect(table.getByRole('row')).toHaveCount(3)
  expect(api.lastQuery('/api/runtimes')?.get('needs_action')).toBe('true')
  await dialog.getByRole('button', { name: '更新が必要なものだけ' }).click()
  await expect(table.getByRole('row')).toHaveCount(6)

  // 言語で絞り込み、該当なしの表示
  // 「言語」は、一覧の列見出しとは別の、絞り込みの選択欄（コンボボックス）を指す
  await dialog.getByRole('combobox', { name: '言語' }).selectOption('dart')
  await expect(dialog.getByText('該当する言語・実行環境はありません')).toBeVisible()
  expect(api.lastQuery('/api/runtimes')?.get('runtime')).toBe('dart')
})

scenario('DEP-26', '悪意あるパッケージ（MAL-*）は「悪意あり」バッジで区別され、対応が削除であることが分かる', async ({ page, api }) => {
  // 既存の検知を1件だけ、悪意あるパッケージ（脆弱性ではなくマルウェア）に差し替えて返す
  const malicious = {
    ...depscanFindings[0],
    package_name: 'evil-pkg',
    installed_version: '1.0.0',
    osv_id: 'MAL-2026-1234',
    severity: 'CRITICAL',
    cvss_score: null,
    summary: 'Malicious code in evil-pkg (npm)',
    fixed_versions: [],
    is_malicious: true,
    priority_reasons: ['malicious_package'],
  }
  api.override('GET', '/api/depscan', () => ({
    body: { total: 1, page: 1, per_page: 200, data: [malicious] },
  }))

  const table = await openDepscan(page)

  const badge = table.getByText('🛑 悪意あり')
  await expect(badge).toBeVisible()
  await expect(badge).toHaveAttribute('title', /削除/)
  await expect(table).toContainText('evil-pkg')

  // 展開すると、優先度の理由として「悪意あるパッケージ」が示される
  await table.getByText('evil-pkg').click()
  await expect(table.getByText('悪意あるパッケージ', { exact: true })).toBeVisible()
})

scenario('DEP-27', '対応状況のモーダルで、期限超過の検知と平均対応日数を見られ、運用中／運用停止中で分かれる', async ({ page, api }) => {
  api.state.inactiveRepos = ['other-owner/tool']
  await openDepscan(page)
  await openDependencies(page, '対応状況')

  const dialog = page.getByRole('region', { name: '対応状況' })
  await expect(dialog).toBeVisible()
  // Bearer トークンで、運用中のアプリだけを取得する
  const tiles = dialog.getByLabel('対応状況の概要')
  await expect(tiles).toBeVisible()
  expect(api.lastQuery('/api/sla')?.get('operating')).toBe('active')
  expect(api.requestsTo('/api/sla')[0].headers.authorization).toMatch(/^Bearer /)

  // 概要: 運用中は app-one の期限超過 1 件と、平均対応日数
  await expect(tiles).toContainText('期限超過')
  await expect(tiles).toContainText('1 件')
  await expect(tiles).toContainText('7.2 日')
  await expect(dialog.getByLabel('対応期限')).toContainText('CRITICAL 7日 / HIGH 30日 / MEDIUM 90日 / KEV掲載 7日')
  // 対応の速さと質: 中央値・未解決の最長・検証合格率・滞留の分布
  const metrics = dialog.getByLabel('対応の速さと質')
  await expect(metrics).toContainText('対応日数の中央値')
  await expect(metrics).toContainText('5 日')
  await expect(metrics).toContainText('45 日')
  await expect(metrics).toContainText('75%')
  await expect(metrics).toContainText('8〜30日')

  // 期限超過の一覧: 超過日数と、KEV 掲載の印
  const table = dialog.getByRole('table', { name: '期限超過の検知一覧' })
  await expect(table.getByRole('row')).toHaveCount(2)
  await expect(table).toContainText('lodash')
  await expect(table).toContainText('25 日超過')
  await expect(table).toContainText('KEV')
  await expect(table).not.toContainText('express')
  await expect(dialog.getByRole('table', { name: '重要度別の対応状況' })).toContainText('CRITICAL')
  await expect(dialog.getByRole('table', { name: 'リポジトリ別の対応状況' })).toContainText('baby-feelings/app-one')

  // 運用停止中に切り替えると、停止中のアプリだけになる
  await dialog.getByRole('group', { name: '運用状態フィルター' }).getByRole('button', { name: '運用停止中' }).click()
  await expect(table).toContainText('express')
  await expect(table).not.toContainText('lodash')
  expect(api.lastQuery('/api/sla')?.get('operating')).toBe('inactive')

})

scenario('DEP-28', '検知を受容（理由・期限つき）にすると一覧から外れ、「例外を含む」でタグつきで見られ、解除すると元に戻る', async ({ page, api }) => {
  const table = await openDepscan(page)

  // 展開して、検知ごとの「例外にする」から、受容を登録する
  await table.getByText('lodash').click()
  const form = async () => {
    await page.getByRole('button', { name: '例外にする' }).first().click()
    return page.getByRole('form', { name: '例外の登録' })
  }
  const registerForm = await form()
  // 受容は期限が必須（既定の期限が入っている）。理由が空の間は、登録できない
  await expect(registerForm.getByLabel(/期限/)).not.toHaveValue('')
  await expect(registerForm.getByRole('button', { name: '登録' })).toBeDisabled()
  await registerForm.getByLabel(/理由/).fill('修正版が公開されるまで受容する')
  await registerForm.getByRole('button', { name: '登録' }).click()

  // Bearer トークンで POST し、同一性キー・状態・理由・期限を送る
  await expect.poll(() => api.requestsTo('/api/exceptions', 'POST')).toHaveLength(1)
  const posted = api.requestsTo('/api/exceptions', 'POST')[0]
  expect(posted.headers.authorization).toMatch(/^Bearer /)
  expect(posted.body).toMatchObject({
    kind: 'dependency', repo_full_name: 'baby-feelings/app-one',
    finding_key: expect.stringMatching(/^npm\|lodash\|GHSA-lodash-/),
    status: 'accepted', reason: '修正版が公開されるまで受容する',
  })
  expect((posted.body as { expires_at: string }).expires_at).toMatch(/T23:59:59Z$/)

  // 登録後に一覧と件数が読み直される（例外にした検知は、初期表示では隠れる）。
  // 「例外を含む」で取り直して展開すると、受容の内容（理由・承認者）が出る
  await expect.poll(() => api.requestsTo('/api/depscan').length).toBeGreaterThan(1)
  await page.getByRole('button', { name: /例外を含む/ }).click()
  await expect.poll(() => api.lastQuery('/api/depscan')?.get('include_excepted')).toBeNull()
  await table.getByText('lodash').click()
  const group = page.getByRole('group', { name: '例外' })
  await expect(group).toContainText('受容')
  await expect(group).toContainText('理由: 修正版が公開されるまで受容する')
  await expect(group).toContainText('承認者: octocat')

  // 解除すると、DELETE して、元の「例外にする」に戻る
  await group.getByRole('button', { name: '解除' }).click()
  await expect.poll(() => api.requestsTo('/api/exceptions/1', 'DELETE')).toHaveLength(1)
  await expect.poll(() => api.requestsTo('/api/depscan').length).toBeGreaterThan(3)
  // 読み直しが終わり、行が折りたたまれる（詳細が消えて、lodash が1つになる）のを待ってから開く
  await expect(table.getByText('lodash')).toHaveCount(1)
  await table.getByText('lodash').click()
  await expect(page.getByRole('group', { name: '例外' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: '例外にする' }).first()).toBeVisible()
})

scenario('DEP-29', '例外の検知は初期表示では隠れ、「例外を含む」で表示できる', async ({ page, api }) => {
  // lodash の検知の 1 件（GHSA-lodash-1）を、あらかじめ「受容」にしておく
  api.state.exceptions.push({
    id: 1, kind: 'dependency', repo_full_name: 'baby-feelings/app-one',
    finding_key: 'npm|lodash|GHSA-lodash-1', status: 'accepted',
    reason: '到達しないため受容', expires_at: '2099-12-31T23:59:59Z', approver: 'octocat',
  })
  const table = await openDepscan(page)

  // 初期表示は、例外を除いて取得する。展開しても、例外のタグは出ない
  await expect.poll(() => api.lastQuery('/api/depscan')?.get('include_excepted')).toBe('false')
  await table.getByText('lodash').click()
  await expect(page.getByRole('group', { name: '例外' })).toHaveCount(0)

  // 「例外を含む」で取り直すと、受容の検知も出る
  const toggle = page.getByRole('button', { name: /例外を含む/ })
  await expect(toggle).toHaveAttribute('aria-pressed', 'false')
  await toggle.click()
  await expect(toggle).toHaveAttribute('aria-pressed', 'true')
  await expect.poll(() => api.lastQuery('/api/depscan')?.get('include_excepted')).toBeNull()
  await table.getByText('lodash').click()
  await expect(page.getByRole('group', { name: '例外' })).toContainText('到達しないため受容')
})

scenario('DEP-30', '並び順を検知日順にすると、検知日ごとの区切りが入る（重要度順では出ない）', async ({ page }) => {
  const table = await openDepscan(page)
  const sort = page.getByRole('group', { name: '並び順' })
  const dividers = table.getByRole('row', { name: /の区切り$/ })

  // 既定は重要度順。区切りは出ない
  await expect(sort.getByRole('button', { name: '重要度' })).toHaveAttribute('aria-pressed', 'true')
  await expect(dividers).toHaveCount(0)

  // 検知日順にすると、検知日ごとの区切りが入る
  await sort.getByRole('button', { name: '検知日' }).click()
  await expect(sort.getByRole('button', { name: '検知日' })).toHaveAttribute('aria-pressed', 'true')
  await expect(dividers.first()).toBeVisible()

  // 重要度順に戻すと、区切りは消える
  await sort.getByRole('button', { name: '重要度' }).click()
  await expect(dividers).toHaveCount(0)
})

scenario('DEP-31', '依存ライブラリのアラートの小タブには、Dependabot のアラートだけが出て、運用停止中は折りたたまれている', async ({ page, api }) => {
  api.state.inactiveRepos = ['baby-feelings/app-stopped']
  await openDepscan(page)
  await openDependencies(page, 'アラート')

  // 運用中の区画: Dependabot の種別だけ。コード・シークレットのアラートは、出ない
  const alerts = page.getByRole('table', { name: 'GitHub のセキュリティアラート' })
  await expect(alerts).toContainText('lodash の脆弱性')
  await expect(alerts).not.toContainText('XSS の可能性')
  await expect(alerts).not.toContainText('AWS のアクセスキー')
  expect(api.lastQuery('/api/github-alerts')?.get('operating')).toBe('active')

  // 運用停止中の区画は、開くまで取得しない。開くと、運用停止中のアプリの Dependabot（ここでは0件）を取得する
  const toggle = page.getByRole('button', { name: /運用停止中/ })
  await expect(toggle).toHaveAttribute('aria-expanded', 'false')
  await toggle.click()
  await expect(toggle).toHaveAttribute('aria-expanded', 'true')
  await expect.poll(() => api.lastQuery('/api/github-alerts')?.get('operating')).toBe('inactive')
  await expect(page.getByRole('region', { name: '運用停止中' })).toContainText('未対応のアラートはありません。')
})

scenario('DEP-32', '対応状況の再読み込みボタンで、結果が取り直される', async ({ page, api }) => {
  await openDepscan(page)
  await openDependencies(page, '対応状況')
  await expect(page.getByRole('region', { name: '対応状況' }).getByLabel('対応状況の概要')).toBeVisible()
  const before = api.requestsTo('/api/sla').length

  await page.getByRole('button', { name: '対応状況を再読み込み' }).click()

  await expect.poll(() => api.requestsTo('/api/sla').length).toBe(before + 1)
  await expect(page.getByRole('region', { name: '対応状況' }).getByLabel('対応状況の概要')).toBeVisible()
})

scenario('DEP-33', 'Docker イメージの画面で、要更新の版と確認できていないものを見分け、更新が必要なものだけに絞れる', async ({ page, api }) => {
  await openDepscan(page)
  await openDependencies(page, 'Docker イメージ')

  const panel = page.getByRole('region', { name: 'Docker イメージ' })
  const table = panel.getByRole('table', { name: 'Docker イメージ一覧' })
  // ヘッダー行 + 4件。Bearer トークンで取得する
  await expect(table.getByRole('row')).toHaveCount(5)
  expect(api.requestsTo('/api/images')[0].headers.authorization).toMatch(/^Bearer /)

  // 要更新が先頭。勧める版はリリースへのリンクで、CVE の件数が出る
  const first = table.getByRole('row').nth(1)
  await expect(first).toContainText('要更新')
  await expect(first.getByRole('link', { name: '1.0.1' })).toHaveAttribute('href', /releases\/tag\/v1\.0\.1$/)
  await expect(first).toContainText('2 件')
  // 確認できていないものは「問題なし」と区別される
  await expect(table.getByRole('row').nth(2)).toContainText('確認できていない')

  await panel.getByRole('button', { name: '更新が必要なものだけ' }).click()
  await expect(table.getByRole('row')).toHaveCount(2)
})

scenario('DEP-34', 'Docker イメージの画面で、運用中と運用停止中のアプリを切り替えられる', async ({ page, api }) => {
  api.state.inactiveRepos = ['baby-feelings/app-two']
  await openDepscan(page)
  await openDependencies(page, 'Docker イメージ')

  const panel = page.getByRole('region', { name: 'Docker イメージ' })
  const table = panel.getByRole('table', { name: 'Docker イメージ一覧' })
  // 初期表示は運用中だけ
  await expect(table.getByRole('row')).toHaveCount(3)
  await expect(table).not.toContainText('app-two')

  await panel.getByRole('button', { name: '運用停止中' }).click()
  await expect(table.getByRole('row')).toHaveCount(3)
  await expect(table).toContainText('app-two')
  await expect(table).not.toContainText('app-one')

  await panel.getByRole('group', { name: '運用状態フィルター' }).getByRole('button', { name: 'すべて' }).click()
  await expect(table.getByRole('row')).toHaveCount(5)
})
