// 検知の一覧（依存ライブラリ・コードと設定）で共通の、絞り込みと例外の登録
import type { Locator } from '@playwright/test'
import { BasePage } from './base.page.ts'

export class FindingsPage extends BasePage {
  get exceptionButton(): Locator { return this.page.getByRole('button', { name: '例外にする' }) }
  get includeExceptionsButton(): Locator { return this.page.getByRole('button', { name: /例外を含む/ }) }
  get exceptionForm(): Locator { return this.page.getByRole('form', { name: '例外の登録' }) }
  get exceptionGroup(): Locator { return this.page.getByRole('group', { name: '例外' }) }
  get severityFilter(): Locator { return this.page.getByRole('group', { name: '深刻度フィルター' }) }
  get statusFilter(): Locator { return this.page.getByRole('group', { name: '状態フィルター' }) }
  get operationFilter(): Locator { return this.page.getByRole('group', { name: '運用状態フィルター' }) }
}
