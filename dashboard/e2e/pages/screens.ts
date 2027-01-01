// 画面ごとのクラスをまとめる。テストは screens(page).<画面>.<部品> の形で使う
import type { Page } from '@playwright/test'
import { ShellPage } from './shell.page.ts'
import { FindingsPage } from './findings.page.ts'
import { OverviewPage } from './overview.page.ts'
import { HealthPage } from './health.page.ts'
import { FreshnessPage } from './freshness.page.ts'
import { KevPage } from './kev.page.ts'
import { OsvPage } from './osv.page.ts'
import { DepscanPage } from './depscan.page.ts'
import { CodescanPage } from './codescan.page.ts'
import { PosturePage } from './posture.page.ts'
import { SettingsPage } from './settings.page.ts'

export const screens = (page: Page) => ({
  shell: new ShellPage(page),
  findings: new FindingsPage(page),
  overview: new OverviewPage(page),
  health: new HealthPage(page),
  freshness: new FreshnessPage(page),
  kev: new KevPage(page),
  osv: new OsvPage(page),
  depscan: new DepscanPage(page),
  codescan: new CodescanPage(page),
  posture: new PosturePage(page),
  settings: new SettingsPage(page),
})
