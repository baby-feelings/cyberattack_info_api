// 設定画面
import { expect, type Locator } from '@playwright/test'
import { BasePage } from './base.page.ts'

export class SettingsPage extends BasePage {
  get dialog(): Locator { return this.page.getByRole('dialog', { name: '設定' }) }
  get backdrop(): Locator { return this.page.getByTestId('settings-backdrop') }

  // ハンバーガーメニューから設定画面を開く
  async open() {
    await this.page.getByRole('button', { name: 'メニュー' }).click()
    await this.page.getByRole('button', { name: '設定', exact: true }).click()
    await expect(this.page.getByRole('heading', { name: '設定', exact: true })).toBeVisible()
  }
}
