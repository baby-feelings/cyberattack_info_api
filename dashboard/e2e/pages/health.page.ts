// サーバー稼働状況
import type { Locator } from '@playwright/test'
import { BasePage } from './base.page.ts'

export class HealthPage extends BasePage {
  get recheckButton(): Locator { return this.page.getByRole('button', { name: '再確認' }) }
  get apiRow(): Locator { return this.page.getByRole('group', { name: 'API' }) }
  get databaseRow(): Locator { return this.page.getByRole('group', { name: 'DB 接続' }) }
}
