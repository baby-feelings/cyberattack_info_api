// 依存ライブラリタブ
import { expect, type Locator } from '@playwright/test'
import { ShellPage } from './shell.page.ts'
import { seedSession } from '../support/session.ts'
import { BasePage } from './base.page.ts'

export class DepscanPage extends BasePage {
  get reloadStatusButton(): Locator { return this.page.getByRole('button', { name: '対応状況を再読み込み' }) }
  get updateButton(): Locator { return this.page.getByRole('button', { name: '更新', exact: true }) }
  get includeResolvedButton(): Locator { return this.page.getByRole('button', { name: '解決済みを含む' }) }
  get stoppedButton(): Locator { return this.page.getByRole('button', { name: /運用停止中/ }) }
  get ownerFilter(): Locator { return this.page.getByRole('group', { name: 'オーナーフィルター' }) }
  get sortGroup(): Locator { return this.page.getByRole('group', { name: '並び順' }) }
  get dependabotRegion(): Locator { return this.page.getByRole('region', { name: 'Dependabot 運用状況' }) }
  get dockerRegion(): Locator { return this.page.getByRole('region', { name: 'Docker イメージ' }) }
  get dependencyRegion(): Locator { return this.page.getByRole('region', { name: '依存パッケージ' }) }
  get statusRegion(): Locator { return this.page.getByRole('region', { name: '対応状況' }) }
  get stoppedRegion(): Locator { return this.page.getByRole('region', { name: '運用停止中' }) }
  get expressRow(): Locator { return this.page.getByRole('row', { name: /express/ }) }
  get minimistRow(): Locator { return this.page.getByRole('row', { name: /minimist/ }) }
  get requestsRow(): Locator { return this.page.getByRole('row', { name: /requests/ }) }
  get githubAlertTable(): Locator { return this.page.getByRole('table', { name: 'GitHub のセキュリティアラート' }) }
  get table(): Locator { return this.page.getByRole('table', { name: '依存ライブラリ脆弱性一覧' }) }

  // ログイン済みの状態で DEPSCAN タブを開き、一覧が表示されるまで待つ
  async open() {
    await seedSession(this.page)
    await this.page.goto('/')
    await new ShellPage(this.page).openTab('依存ライブラリ')
    await expect(this.table).toBeVisible()
    return this.table
  }
}
