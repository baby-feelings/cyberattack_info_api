import {
  expect, test as base,
  type Locator, type Page, type PlaywrightTestArgs, type PlaywrightTestOptions, type TestInfo,
} from '@playwright/test'
import { installMockApi, type MockApi } from './mockApi'
import type { ScenarioId } from './scenarios'

// 全E2Eテスト共通のフィクスチャ。
//  - api: バックエンドAPIのモック。{ auto: true } により、テストが引数に取らなくても
//    必ず有効化される（有効化されないと実サーバーに問い合わせてしまうため）
//  - ブラウザ内で未捕捉の例外（pageerror）が起きたらテストを失敗させる
const test = base.extend<{ api: MockApi }>({
  api: [async ({ page }, use) => {
    const pageErrors: string[] = []
    page.on('pageerror', (error) => pageErrors.push(error.message))
    const api = await installMockApi(page)
    await use(api)
    expect(pageErrors, 'ブラウザ内で未捕捉の例外が発生した').toEqual([])
  }, { auto: true }],
})

type ScenarioArgs = PlaywrightTestArgs & PlaywrightTestOptions & { api: MockApi }

// シナリオカタログ（scenarios.ts）のIDに紐づけてテストを登録する。
// annotation にIDを載せ、シナリオ網羅率レポーターが集計に使う。
export function scenario(
  id: ScenarioId,
  title: string,
  body: (args: ScenarioArgs, testInfo: TestInfo) => Promise<void>,
) {
  test(`[${id}] ${title}`, { annotation: { type: 'scenario', description: id } }, body)
}

export { expect }

// 表の「データ行」（日付の区切り行を除く）。区切りが入る一覧（KEV・OSV・CODESCAN）で行数や位置を見るときに使う
export const dataRows = (table: Locator) => table.locator('tr:not([data-divider])')
export type { Locator, Page }

export { seedSession } from './session.ts'
