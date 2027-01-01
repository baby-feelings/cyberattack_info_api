import { expect, scenario, seedSession } from './support/test'
import { screens } from './pages/screens.ts'
import { API_PREFIX } from './support/mockApi'

const WEBHOOK = 'https://hooks.slack.com/services/T000/B000/XXXXXXXX'

scenario('SET-01', 'メニュー→設定で開き、未ログイン時はログイン案内が表示される', async ({ page, api }) => {
  await page.goto('/')
  await screens(page).settings.open()

  const dialog = screens(page).settings.dialog
  await expect(dialog.getByText('Slack通知の登録にはGitHubアカウントでのログインが必要です。')).toBeVisible()
  await expect(dialog.getByRole('link', { name: 'GitHubでログイン' }))
    .toHaveAttribute('href', `${new URL(page.url()).origin}${API_PREFIX}/auth/github/login`)
  // メニューは設定を開くと閉じる。未ログインでは設定APIを呼ばない
  await expect(screens(page).shell.menuButton).toHaveAttribute('aria-expanded', 'false')
  expect(api.requestsTo('/auth/notification-settings')).toHaveLength(0)
})

scenario('SET-02', '閉じるボタン・背景クリックで閉じられる', async ({ page }) => {
  await page.goto('/')
  const dialog = screens(page).settings.dialog

  await screens(page).settings.open()
  await dialog.getByRole('button', { name: '閉じる' }).click()
  await expect(dialog).toBeHidden()

  await screens(page).settings.open()
  // ダイアログ内のクリックでは閉じない
  await dialog.getByRole('heading', { name: '設定' }).click()
  await expect(dialog).toBeVisible()
  // 背景（ダイアログの外側）をクリックすると閉じる
  await screens(page).settings.backdrop.click({ position: { x: 5, y: 5 } })
  await expect(dialog).toBeHidden()
})

scenario('SET-03', 'ログイン済みで既存の登録URLが読み込まれる', async ({ page, api }) => {
  api.state.notification = { slack_webhook_url: WEBHOOK, notifications_enabled: true }
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()

  const dialog = screens(page).settings.dialog
  await expect(dialog.getByLabel('Slack Incoming Webhook URL')).toHaveValue(WEBHOOK)
  await expect(dialog.getByText(/octocat さんのリポジトリの検知結果/)).toBeVisible()
  await expect(dialog.getByRole('button', { name: '登録解除' })).toBeVisible()
  expect(api.requestsTo('/auth/notification-settings')[0].headers['authorization'])
    .toBe('Bearer test-session-token')
})

scenario('SET-04', 'Webhook URLを保存すると成功メッセージが表示される', async ({ page, api }) => {
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  await expect(dialog.getByRole('button', { name: '登録解除' })).toHaveCount(0)
  await dialog.getByLabel('Slack Incoming Webhook URL').fill(`  ${WEBHOOK}  `)
  await dialog.getByRole('button', { name: 'テスト送信して保存' }).click()

  await expect(dialog.getByText('テスト送信に成功し、登録しました。')).toBeVisible()
  // 前後の空白は取り除いて送信される
  const [put] = api.requestsTo('/auth/notification-settings', 'PUT')
  expect(put.body).toEqual({ slack_webhook_url: WEBHOOK })
  expect(put.headers['authorization']).toBe('Bearer test-session-token')
  // 登録後は「登録解除」が使えるようになる
  await expect(dialog.getByRole('button', { name: '登録解除' })).toBeVisible()
})

scenario('SET-05', '保存失敗時にサーバーのエラー詳細が表示される', async ({ page, api }) => {
  api.override('PUT', '/auth/notification-settings', () => ({
    status: 400, body: { detail: 'Slackへのテスト送信に失敗しました' },
  }))
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  await dialog.getByLabel('Slack Incoming Webhook URL').fill(WEBHOOK)
  await dialog.getByRole('button', { name: 'テスト送信して保存' }).click()

  await expect(dialog.getByText('Slackへのテスト送信に失敗しました')).toBeVisible()
  await expect(dialog.getByText('テスト送信に成功し、登録しました。')).toHaveCount(0)
  await expect(dialog.getByRole('button', { name: '登録解除' })).toHaveCount(0)
  // 失敗しても再試行できるよう、保存ボタンは押せる状態に戻る
  await expect(dialog.getByRole('button', { name: 'テスト送信して保存' })).toBeEnabled()
})

scenario('SET-06', '登録解除でURLがクリアされる', async ({ page, api }) => {
  api.state.notification = { slack_webhook_url: WEBHOOK, notifications_enabled: true }
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  await dialog.getByRole('button', { name: '登録解除' }).click()

  await expect(dialog.getByLabel('Slack Incoming Webhook URL')).toHaveValue('')
  await expect(dialog.getByRole('button', { name: '登録解除' })).toHaveCount(0)
  expect(api.requestsTo('/auth/notification-settings', 'DELETE')).toHaveLength(1)
  expect(api.state.notification.slack_webhook_url).toBeNull()
})

scenario('SET-07', '入力が空の間は保存ボタンが無効', async ({ page }) => {
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog
  const save = dialog.getByRole('button', { name: 'テスト送信して保存' })
  const input = dialog.getByLabel('Slack Incoming Webhook URL')

  await expect(save).toBeDisabled()
  await input.fill('   ')
  await expect(save).toBeDisabled()
  await input.fill(WEBHOOK)
  await expect(save).toBeEnabled()
  await input.fill('')
  await expect(save).toBeDisabled()
})

scenario('SET-08', '設定の取得失敗時にエラーメッセージが表示される', async ({ page, api }) => {
  api.override('GET', '/auth/notification-settings', () => ({ status: 500, body: { detail: 'boom' } }))
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  await expect(dialog.getByText('通知設定の取得に失敗しました')).toBeVisible()
  // フォーム自体は表示され、新規登録は試せる
  await expect(dialog.getByLabel('Slack Incoming Webhook URL')).toBeVisible()
})

scenario('SET-09', '設定画面からのログアウト', async ({ page }) => {
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  page.once('dialog', (confirm) => void confirm.accept())
  await dialog.getByRole('button', { name: 'ログアウト' }).click()

  await expect(dialog.getByText('Slack通知の登録にはGitHubアカウントでのログインが必要です。')).toBeVisible()
  expect(await page.evaluate(() => localStorage.getItem('depscan_session_token'))).toBeNull()
})

scenario('SET-10', 'MCPトークンを発行すると登録コマンドと有効期限が表示される', async ({ page, api }) => {
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  // 発行前はコマンドを表示しない
  await expect(dialog.getByLabel('Claude Code に登録するコマンド')).toHaveCount(0)
  await dialog.getByRole('button', { name: 'MCPトークンを発行' }).click()

  const command = dialog.getByLabel('Claude Code に登録するコマンド')
  await expect(command).toHaveValue(/claude mcp add --transport http cyberattack-info .*\/mcp /)
  await expect(command).toHaveValue(/Authorization: Bearer mcp-test-token/)
  await expect(dialog.getByText('有効期限: 2026-11-09')).toBeVisible()
  await expect(dialog.getByText('このトークンは再表示できません。', { exact: false })).toBeVisible()
  // ログイン中のセッショントークンで発行を要求する
  const [req] = api.requestsTo('/auth/mcp-token', 'POST')
  expect(req.headers['authorization']).toBe('Bearer test-session-token')
})

scenario('SET-11', 'MCPトークンの発行に失敗するとエラーが表示される', async ({ page, api }) => {
  api.override('POST', '/auth/mcp-token', () => ({ status: 500, body: { detail: 'boom' } }))
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  await dialog.getByRole('button', { name: 'MCPトークンを発行' }).click()

  await expect(dialog.getByText('トークンの発行に失敗しました')).toBeVisible()
  await expect(dialog.getByLabel('Claude Code に登録するコマンド')).toHaveCount(0)
})

scenario('SET-12', 'MCPトークンの有効期限（7/30/90日）を選んで発行できる', async ({ page, api }) => {
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  // 既定は30日
  await expect(dialog.getByLabel('有効期限')).toHaveValue('30')
  await dialog.getByLabel('有効期限').selectOption('7')
  await dialog.getByRole('button', { name: 'MCPトークンを発行' }).click()

  await expect(dialog.getByText('有効期限: 2026-10-17')).toBeVisible()
  const [req] = api.requestsTo('/auth/mcp-token', 'POST')
  expect(req.body).toEqual({ days: 7 })
})

scenario('SET-13', '発行済みMCPトークンが一覧に表示され、個別に失効できる', async ({ page, api }) => {
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog
  await dialog.getByRole('button', { name: 'MCPトークンを発行' }).click()

  const list = dialog.getByRole('list', { name: '発行済みのMCPトークン' })
  await expect(list.getByRole('listitem')).toHaveCount(1)
  await expect(list.getByText('有効')).toBeVisible()
  await expect(list.getByText('未使用', { exact: false })).toBeVisible()

  // 失効の確認ダイアログを承諾すると、失効したトークンは折りたたまれ、表示を切り替えると
  // 「失効済み」で見える。表示中のコマンドも消える
  page.once('dialog', (confirm) => void confirm.accept())
  await list.getByRole('button', { name: /を失効する/ }).click()
  await expect(list.getByRole('listitem')).toHaveCount(0)
  await dialog.getByRole('button', { name: '失効済み・期限切れを表示（1件）' }).click()
  await expect(list.getByText('失効済み')).toBeVisible()
  await expect(list.getByRole('button', { name: /を失効する/ })).toHaveCount(0)
  await expect(dialog.getByLabel('Claude Code に登録するコマンド')).toHaveCount(0)
  expect(api.requestsTo('/auth/mcp-tokens/tok-1-aaaa-bbbb', 'DELETE')).toHaveLength(1)
})

scenario('SET-14', 'MCPトークンが上限に達していると説明が表示される', async ({ page, api }) => {
  api.override('POST', '/auth/mcp-token', () => ({
    status: 409,
    body: { detail: '有効なMCPトークンが上限（10個）に達しています。使っていないトークンを失効してから発行してください。' },
  }))
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  await dialog.getByRole('button', { name: 'MCPトークンを発行' }).click()

  await expect(dialog.getByText('有効なMCPトークンが上限（10個）に達しています。', { exact: false })).toBeVisible()
})

scenario('SET-15', 'OAuthで接続中のアプリが一覧に表示され、接続を解除できる', async ({ page, api }) => {
  api.state.oauthConnections = [
    {
      client_id: 'client-1111', client_name: 'Claude Code',
      connected_at: '2026-10-10T00:00:00+00:00', last_refreshed_at: '2026-10-12T00:00:00+00:00',
      last_used_at: '2026-10-12T09:00:00+00:00', expires_at: '2026-11-11T00:00:00+00:00',
    },
    {
      // 自己申告のアプリ名は HTML として解釈されず、そのままテキストで表示される
      client_id: 'client-2222', client_name: '<img src=x onerror=alert(1)>',
      connected_at: '2026-10-11T00:00:00+00:00', last_refreshed_at: '2026-10-11T00:00:00+00:00',
      last_used_at: null, expires_at: '2026-11-10T00:00:00+00:00',
    },
  ]
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  const list = dialog.getByRole('list', { name: 'OAuthで接続中のアプリ' })
  await expect(list.getByRole('listitem')).toHaveCount(2)
  await expect(list.getByText('Claude Code')).toBeVisible()
  await expect(list.getByText('最終使用 2026-10-12')).toBeVisible()
  await expect(list.getByText('<img src=x onerror=alert(1)>')).toBeVisible()
  await expect(list.locator('img')).toHaveCount(0)

  // 解除の確認ダイアログを承諾すると、そのアプリが一覧から消える（もう一方は残る）
  page.once('dialog', (confirm) => void confirm.accept())
  await list.getByRole('button', { name: 'Claude Code の接続を解除する' }).click()
  await expect(list.getByRole('listitem')).toHaveCount(1)
  await expect(list.getByText('Claude Code')).toHaveCount(0)
  expect(api.requestsTo('/auth/oauth-connections/client-1111', 'DELETE')).toHaveLength(1)
})

scenario('SET-16', 'OAuthの接続が無くても推奨の登録コマンドを表示し、接続中の一覧は出さない', async ({ page, api }) => {
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  // OAuth欄（見出し・登録コマンド）は常に出るが、接続中のアプリの一覧は出ない
  await expect(dialog.getByRole('heading', { name: 'OAuth で接続（推奨）' })).toBeVisible()
  await expect(dialog.getByLabel('OAuth の登録コマンド')).toContainText('claude mcp add --scope user --transport http')
  await expect.poll(() => api.requestsTo('/auth/oauth-connections', 'GET').length).toBeGreaterThan(0)
  await expect(dialog.getByRole('list', { name: 'OAuthで接続中のアプリ' })).toHaveCount(0)
})

scenario('SET-17', '設定画面はOAuth欄を先に、OAuth非対応向けのMCPトークン欄を後に表示する', async ({ page }) => {
  await seedSession(page)
  await page.goto('/')
  await screens(page).settings.open()
  const dialog = screens(page).settings.dialog

  const oauth = dialog.getByRole('heading', { name: 'OAuth で接続（推奨）' })
  const token = dialog.getByRole('heading', { name: 'MCPトークン（OAuth 非対応のクライアント向け）' })
  await expect(oauth).toBeVisible()
  await expect(token).toBeVisible()
  // 画面上の位置: OAuth 欄がトークン欄より上
  const oauthBox = await oauth.boundingBox()
  const tokenBox = await token.boundingBox()
  expect(oauthBox!.y).toBeLessThan(tokenBox!.y)
})
