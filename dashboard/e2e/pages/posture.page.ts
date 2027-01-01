// アラート・設定の監査・外形監視・攻撃試行
import type { Locator } from '@playwright/test'
import { ShellPage } from './shell.page.ts'
import { seedSession } from '../support/session.ts'
import { BasePage } from './base.page.ts'

export class PosturePage extends BasePage {
  get appTwoSecretButton(): Locator { return this.page.getByRole('button', { name: 'baby-feelings/app-two シークレットスキャン 不合格' }) }
  get appTwoProtectionButton(): Locator { return this.page.getByRole('button', { name: 'baby-feelings/app-two ブランチ保護 強制できない' }) }
  get retryButton(): Locator { return this.page.getByRole('button', { name: '再試行' }) }
  get onlyProblemsCheckbox(): Locator { return this.page.getByRole('checkbox', { name: '改善が必要なものだけ' }) }
  get kindSelect(): Locator { return this.page.getByRole('combobox', { name: '種類' }) }
  get unavailableRegion(): Locator { return this.page.getByRole('region', { name: '取得できなかった項目（機能が無効・権限不足）' }) }
  get probedPathsRegion(): Locator { return this.page.getByRole('region', { name: '探られたパス（上位）' }) }
  get probedIpsRegion(): Locator { return this.page.getByRole('region', { name: '接続元 IP（上位）' }) }
  get appTwoSecretRegion(): Locator { return this.page.getByRole('region', { name: /app-two.*シークレットスキャン/ }) }
  get repoSearchBox(): Locator { return this.page.getByRole('searchbox', { name: 'リポジトリ名で検索' }) }
  get matrix(): Locator { return this.page.getByRole('table', { name: 'リポジトリ × 点検項目' }) }
  get alerts(): Locator { return this.page.getByRole('table', { name: 'GitHub のセキュリティアラート' }) }
  get sites(): Locator { return this.page.getByRole('table', { name: '公開サイトの外形監視' }) }
  get probes(): Locator { return this.page.getByRole('table', { name: '攻撃試行（探りアクセス）' }) }

  // ログイン済みの状態で、「コードと設定」タブの小タブを開く
  async openCodeLoggedIn(sub: 'アラート' | '設定の監査') {
    await seedSession(this.page)
    await this.page.goto('/')
    await new ShellPage(this.page).openCode(sub)
  }

  // ログイン済みの状態で、「運用」タブを開く
  async openOps() {
    await seedSession(this.page)
    await this.page.goto('/')
    await new ShellPage(this.page).openTab('運用')
  }

  // 取得できなかった点検の印（リポジトリ名と項目で指す）
  unavailableButton(label: string): Locator {
    return this.page.getByRole('button', { name: `${label} 取得不可` })
  }

  reloadSitesButton(): Locator {
    return this.page.getByRole('button', { name: '公開サイトの外形監視を再読み込み' })
  }

  async openProbes() {
    await this.openOps()
    await new ShellPage(this.page).openSubTab('攻撃試行')
  }
}
