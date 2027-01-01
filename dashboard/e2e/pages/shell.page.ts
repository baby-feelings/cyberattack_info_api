// 画面の共通部分（下部のタブ・小タブ・メニュー・ページ送り）と、タブを開く操作
import { expect, type Locator } from '@playwright/test'
import { BasePage } from './base.page.ts'

export type TabName = '概要' | '公開情報' | '依存ライブラリ' | 'コードと設定' | '運用'
export type DependenciesSubTab = '検知' | '対応状況' | 'Dependabot運用' | '依存パッケージ' | '言語・実行環境' | 'Docker イメージ' | 'アラート'
export type CodeSubTab = '検知' | 'アラート' | '設定の監査' | '外形監視' | '攻撃試行'

export class ShellPage extends BasePage {
  get banner(): Locator { return this.page.getByRole('banner') }
  get contentInfo(): Locator { return this.page.getByRole('contentinfo') }
  get main(): Locator { return this.page.getByRole('main') }
  get mainElement(): Locator { return this.page.locator('main') }
  get navElement(): Locator { return this.page.locator('nav') }
  get tableRows(): Locator { return this.page.locator('main table tbody tr') }
  get menuButton(): Locator { return this.page.getByRole('button', { name: 'メニュー' }) }
  get settingsMenuItem(): Locator { return this.page.getByRole('button', { name: '設定', exact: true }) }
  get logoutButton(): Locator { return this.page.getByRole('button', { name: 'ログアウト' }) }
  get loginLink(): Locator { return this.page.getByRole('link', { name: 'GitHubでログイン' }) }
  get tablist(): Locator { return this.page.getByRole('tablist') }
  get subTabList(): Locator { return this.page.getByRole('tablist', { name: '小タブ' }) }
  get tabPanels(): Locator { return this.page.locator('[role="tabpanel"][id^="tabpanel-"]') }
  get overviewTab(): Locator { return this.page.getByRole('tab', { name: '概要', exact: true }) }
  get publicTab(): Locator { return this.page.getByRole('tab', { name: '公開情報', exact: true }) }
  get dependenciesTab(): Locator { return this.page.getByRole('tab', { name: '依存ライブラリ', exact: true }) }
  get codeTab(): Locator { return this.page.getByRole('tab', { name: 'コードと設定', exact: true }) }
  get opsTab(): Locator { return this.page.getByRole('tab', { name: '運用', exact: true }) }
  get osvSubTab(): Locator { return this.page.getByRole('tab', { name: 'OSV', exact: true }) }
  get findingsSubTab(): Locator { return this.page.getByRole('tab', { name: '検知', exact: true }) }
  get statusSubTab(): Locator { return this.page.getByRole('tab', { name: '対応状況', exact: true }) }
  get auditSubTab(): Locator { return this.page.getByRole('tab', { name: '設定の監査', exact: true }) }
  get codePanel(): Locator { return this.page.getByRole('tabpanel', { name: 'コードと設定', exact: true }) }
  get dependenciesPanel(): Locator { return this.page.getByRole('tabpanel', { name: '依存ライブラリ', exact: true }) }
  get appList(): Locator { return this.page.getByRole('navigation', { name: 'アプリ一覧' }) }
  get pagerBottom(): Locator { return this.page.getByRole('navigation', { name: 'ページ送り（下部）' }) }
  get pagerTop(): Locator { return this.page.getByRole('navigation', { name: 'ページ送り（上部）' }) }
  get charts(): Locator { return this.page.locator('.recharts-wrapper') }
  get alert(): Locator { return this.page.getByRole('alert') }
  heading(heading: string | RegExp): Locator { return this.page.getByRole('heading', { name: heading }) }
  panel(tab: string): Locator { return this.page.getByRole('tabpanel', { name: tab, exact: true }) }

  // 下部固定タブバーのタブを選ぶ（タブは role=tab・名前＝タブ名）
  async openTab(name: TabName) {
    const target = this.page.getByRole('tab', { name, exact: true })
    await target.click()
    await expect(target).toHaveAttribute('aria-selected', 'true')
  }

  // 開いているタブの中の小タブを選ぶ
  async openSubTab(sub: string) {
    const target = this.subTabList.getByRole('tab', { name: sub, exact: true })
    await target.click()
    await expect(target).toHaveAttribute('aria-selected', 'true')
  }

  // 「公開情報」タブを開き、小タブ（KEV / OSV）を選ぶ
  async openPublic(sub: 'KEV' | 'OSV') {
    await this.openTab('公開情報')
    await this.openSubTab(sub)
  }

  // 「依存ライブラリ」タブを開き、小タブを選ぶ（省略は、先頭の「検知」のまま）
  async openDependencies(sub?: DependenciesSubTab) {
    await this.openTab('依存ライブラリ')
    if (sub) await this.openSubTab(sub)
  }

  // 「コードと設定」タブを開き、小タブを選ぶ（省略は、先頭の「検知」のまま）
  async openCode(sub?: CodeSubTab) {
    await this.openTab('コードと設定')
    if (sub) await this.openSubTab(sub)
  }
}
