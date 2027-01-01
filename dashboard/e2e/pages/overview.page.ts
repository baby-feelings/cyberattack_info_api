// 概要タブ
import type { Locator } from '@playwright/test'
import { BasePage } from './base.page.ts'

export class OverviewPage extends BasePage {
  get title(): Locator { return this.page.getByRole('heading', { name: /概要 — いま対応が必要なもの/ }) }
  get reloadButton(): Locator { return this.page.getByRole('button', { name: '概要を再読み込み' }) }
  get auditRateCard(): Locator { return this.page.getByRole('button', { name: /リポジトリ設定の達成率/ }) }
  get siteProblemCard(): Locator { return this.page.getByRole('button', { name: /問題のある公開サイト/ }) }
  get vulnerabilityCard(): Locator { return this.page.getByRole('button', { name: /未解決の脆弱性/ }) }
  get lockedPreview(): Locator { return this.page.getByTestId('overview-locked-preview') }
  card(name: RegExp): Locator { return this.page.getByRole('button', { name }) }
}
