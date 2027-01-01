// 公開情報タブの KEV
import { expect, type Locator } from '@playwright/test'
import { BasePage } from './base.page.ts'

export class KevPage extends BasePage {
  get title(): Locator { return this.page.getByRole('heading', { name: /CISA KEV/ }) }
  get reloadButton(): Locator { return this.page.getByRole('button', { name: '再読み込み' }) }
  get clearSearchButton(): Locator { return this.page.getByRole('button', { name: '検索をクリア' }) }
  get countSummary(): Locator { return this.page.getByRole('group', { name: '件数の集計' }) }
  get periodFilter(): Locator { return this.page.getByRole('group', { name: '期間フィルター' }) }
  get stackKeywords(): Locator { return this.page.getByRole('group', { name: '自分のスタックのキーワード' }) }
  get firstCveLink(): Locator { return this.page.getByRole('link', { name: 'CVE-2026-0001' }) }
  get firstRow(): Locator { return this.page.getByRole('row', { name: /CVE-2026-0001/ }) }
  get secondRow(): Locator { return this.page.getByRole('row', { name: /CVE-2026-0002/ }) }
  get keywordBox(): Locator { return this.page.getByRole('textbox', { name: 'キーワードを追加' }) }
  get searchBox(): Locator { return this.page.getByRole('textbox', { name: 'ベンダー名・製品名' }) }
  get table(): Locator { return this.page.getByRole('table', { name: 'KEV 脆弱性一覧' }) }

  // 期間を「すべて」に切り替える（サーバー側のページ分割に切り替わる）
  async showAll(total: number) {
    await this.periodFilter.getByRole('button', { name: 'すべて' }).click()
    await expect(this.page.getByRole('navigation', { name: 'ページ送り（下部）' })).toContainText(`（${total} 件）`)
  }

  // 表の CVE ID リンク（日付の区切り行を数えないため、行ではなくリンクで件数を数える）
  cveLinks() {
    return this.table.getByRole('link', { name: /^CVE-2026-/ })
  }
}
