import { expect, scenario } from './support/test'

scenario('HLT-01', '正常時に API が OK・DB 接続が正常と、行を分けて表示され、実行環境の行は表示されない', async ({ page }) => {
  await page.goto('/')

  await expect(page.getByText('サーバー稼働状況')).toBeVisible()
  await expect(page.getByText('API', { exact: true })).toBeVisible()
  await expect(page.getByText('DB 接続', { exact: true })).toBeVisible()
  await expect(page.getByText('OK', { exact: true })).toBeVisible()
  await expect(page.getByText('正常', { exact: true })).toBeVisible()
  // フッターの「言語・実行環境」に部分一致しないよう、完全一致で確認する
  await expect(page.getByText('実行環境', { exact: true })).toHaveCount(0)
  await expect(page.getByText('本番環境', { exact: true })).toHaveCount(0)
  await expect(page.getByText(/最終確認:/)).toBeVisible()
})

scenario('HLT-02', 'DB だけが止まっているとき、API は OK のまま、DB 接続がエラー表示になる', async ({ page, api }) => {
  api.state.dbHealth = { db_connected: false }
  await page.goto('/')

  await expect(page.getByText('OK', { exact: true })).toBeVisible()
  await expect(page.getByText('エラー', { exact: true })).toBeVisible()
  await expect(page.getByText('正常', { exact: true })).toHaveCount(0)
})

scenario('HLT-03', 'APIが到達不能のとき UNREACHABLE が表示される', async ({ page, api }) => {
  api.override('GET', '/health', () => ({ status: 503, body: { detail: 'down' } }))
  await page.goto('/')

  await expect(page.getByText('UNREACHABLE')).toBeVisible()
})

scenario('HLT-04', '再確認ボタンで /health を再取得し状態が更新される', async ({ page, api }) => {
  // 障害中は500、復旧後は既定（正常）のレスポンスに戻す
  // （開発モードのStrictModeで初回取得が複数回走るため、回数ではなくフラグで切り替える）
  let down = true
  api.override('GET', '/health', () => (down ? { status: 500, body: null } : undefined))
  await page.goto('/')
  await expect(page.getByText('UNREACHABLE')).toBeVisible()
  const callsBeforeRecheck = api.requestsTo('/health').length
  const dbCallsBeforeRecheck = api.requestsTo('/health/db').length

  down = false
  await page.getByRole('button', { name: '再確認' }).click()

  await expect(page.getByText('OK', { exact: true })).toBeVisible()
  expect(api.requestsTo('/health')).toHaveLength(callsBeforeRecheck + 1)
  // DB 接続も、再確認で取り直す（/health とは別のリクエスト）
  expect(api.requestsTo('/health/db')).toHaveLength(dbCallsBeforeRecheck + 1)
})

scenario('HLT-05', 'DB の確認ができなくても、API は OK のまま、DB 接続がエラー表示になる', async ({ page, api }) => {
  api.override('GET', '/health/db', () => ({ status: 403, body: { detail: 'forbidden' } }))
  await page.goto('/')

  await expect(page.getByText('OK', { exact: true })).toBeVisible()
  await expect(page.getByText('エラー', { exact: true })).toBeVisible()
})
