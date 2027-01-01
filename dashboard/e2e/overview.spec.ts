import { expect, scenario, seedSession } from './support/test'
import { screens } from './pages/screens.ts'

scenario('OVW-01', '最初に開くタブが概要で、未ログインならログイン案内が出る', async ({ page }) => {
  await page.goto('/')

  await expect(screens(page).shell.overviewTab).toHaveAttribute('aria-selected', 'true')
  await expect(page.getByText('GitHubアカウントでログインしてください')).toBeVisible()
  await expect(page.getByText('ログインすると、あなたのリポジトリの、対応が必要な件数をまとめて確認できます')).toBeVisible()
})

scenario('OVW-02', 'ログイン済みで指標の件数が出て、取得できなかった指標だけ「不明」と出る', async ({ page, api }) => {
  await seedSession(page)
  // 対応期限の取得だけ失敗させる
  api.override('GET', '/api/sla', () => ({ status: 500, body: { detail: 'error' } }))
  await page.goto('/')

  const card = (name: RegExp) => screens(page).overview.card(name)
  await expect(card(/対応期限を超過/)).toContainText('不明')
  await expect(card(/未解決の脆弱性/)).toContainText(/\d+ 件/)
  await expect(card(/リポジトリ設定の達成率/)).toContainText('%')
  expect(api.lastQuery('/api/depscan/stats')?.get('operating')).toBe('active')
})

scenario('OVW-03', 'カードを押すと、該当のタブ・小タブが開く', async ({ page }) => {
  await seedSession(page)
  await page.goto('/')

  await screens(page).overview.auditRateCard.click()
  await expect(screens(page).shell.codeTab).toHaveAttribute('aria-selected', 'true')
  await expect(screens(page).shell.auditSubTab).toHaveAttribute('aria-selected', 'true')

  // 概要へ戻って、別のカードも押せる
  await screens(page).shell.openTab('概要')
  await screens(page).overview.siteProblemCard.click()
  await expect(screens(page).shell.opsTab).toHaveAttribute('aria-selected', 'true')
})

scenario('OVW-04', '再読み込みボタンで、すべての指標が取り直される', async ({ page, api }) => {
  await seedSession(page)
  await page.goto('/')
  await expect(screens(page).overview.vulnerabilityCard).toContainText(/\d+ 件/)
  const before = api.requestsTo('/api/depscan/stats').length

  await screens(page).overview.reloadButton.click()

  await expect.poll(() => api.requestsTo('/api/depscan/stats').length).toBe(before + 1)
  await expect(screens(page).overview.vulnerabilityCard).toContainText(/\d+ 件/)
})

scenario('OVW-05', '未ログインでも、ログイン後に並ぶ指標の見本が出る（押せず、数値は出ない）', async ({ page }) => {
  await page.goto('/')

  const preview = screens(page).overview.lockedPreview
  await expect(preview).toBeVisible()
  // 指標の名前が、グループごとに並ぶ
  await expect(preview.getByText('未解決の脆弱性')).toBeVisible()
  await expect(preview.getByText('問題のある公開サイト')).toBeVisible()
  // 見本は押せない（ボタンではない）。行動できるのは、ログインのリンクだけ
  await expect(preview.getByRole('button')).toHaveCount(0)
  await expect(screens(page).shell.loginLink).toBeVisible()
})
