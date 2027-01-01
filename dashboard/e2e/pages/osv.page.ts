// 公開情報タブの OSV
import { expect, type Locator } from '@playwright/test'
import { ShellPage } from './shell.page.ts'
import { BasePage } from './base.page.ts'

export class OsvPage extends BasePage {
  get title(): Locator { return this.page.getByRole('heading', { name: /OSV — Open Source Vulnerabilities/ }) }
  get table(): Locator { return this.page.getByRole('table', { name: 'OSV 脆弱性一覧' }) }
  get anyTable(): Locator { return this.page.getByRole('table') }
  get ecosystemFilter(): Locator { return this.page.getByRole('group', { name: 'エコシステムフィルター' }) }
  get sortGroup(): Locator { return this.page.getByRole('group', { name: 'ソート' }) }
  get summaryHeading(): Locator { return this.page.getByRole('heading', { name: '概要 2' }) }
  get advisoryLink(): Locator { return this.page.getByRole('link', { name: 'https://example.test/advisory/2' }) }
  get secondRow(): Locator { return this.page.getByRole('row', { name: /GHSA-e2e0002/ }) }
  get searchBox(): Locator { return this.page.getByRole('textbox', { name: 'OSV ID・パッケージ名・概要' }) }
  get packageCode(): Locator { return this.page.locator('code', { hasText: 'pkg' }) }
  get highLabel(): Locator { return this.page.locator('strong', { hasText: '高' }) }

  async open() {
    await this.page.goto('/')
    await new ShellPage(this.page).openPublic('OSV')
    await expect(this.table).toBeVisible()
    return this.table
  }
}
