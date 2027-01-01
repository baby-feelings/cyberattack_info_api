// コードと設定タブの検知
import { expect, type Locator } from '@playwright/test'
import { ShellPage } from './shell.page.ts'
import { seedSession } from '../support/session.ts'
import { BasePage } from './base.page.ts'

export class CodescanPage extends BasePage {
  get scanKindRegion(): Locator { return this.page.getByRole('region', { name: '検査の種類' }) }
  get module6Row(): Locator { return this.page.getByRole('row', { name: /src\/module6\.ts:15/ }) }
  get table(): Locator { return this.page.getByRole('table', { name: 'コード脆弱性一覧' }) }

  // ログイン済みの状態で「コードと設定」タブを開き、一覧が表示されるまで待つ
  async open() {
    await seedSession(this.page)
    await this.page.goto('/')
    await new ShellPage(this.page).openTab('コードと設定')
    await expect(this.table).toBeVisible()
    return this.table
  }
}
