// データの鮮度
import type { Locator } from '@playwright/test'
import { BasePage } from './base.page.ts'

export class FreshnessPage extends BasePage {
  regionStartingWith(title: string): Locator { return this.page.getByRole('region', { name: new RegExp(`^${title}`) }) }
  get lastFetched(): Locator { return this.page.getByTestId('last-fetched') }
  get runtimeRegion(): Locator { return this.page.getByRole('region', { name: '言語・実行環境' }) }
}
