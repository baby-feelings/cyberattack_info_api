import { AppLogo } from './components/AppLogo'
import { useState } from 'react'
import { HealthStatus } from './components/HealthStatus'
import { SettingsPanel } from './components/SettingsPanel'
import { HeaderMenu } from './components/layout/HeaderMenu'
import { TabBar } from './components/layout/TabBar'
import { TabPanel } from './components/layout/TabPanel'
import { TAB_DEFINITIONS, type TabKey } from './components/layout/tabs'
import type { NavTarget } from './components/overview/overviewConfig'
import { parseDeepLink } from './components/layout/deepLink'

export default function App() {
  // GitHub OAuth コールバックからの復帰（?depscan_code=...）時は DEPSCAN タブを自動選択する
  const [initial] = useState(() => {
    const search = window.location.search
    // OAuth 復帰は依存ライブラリ。それ以外で URL に ?tab=…&sub=…（Slack 通知などのリンク）があれば、そこを開く
    if (new URLSearchParams(search).has('depscan_code')) return { tab: 'dependencies' as TabKey, subTab: undefined }
    return parseDeepLink(search, TAB_DEFINITIONS) ?? { tab: 'overview' as TabKey, subTab: undefined }
  })
  const [activeTab, setActiveTab] = useState<TabKey>(initial.tab)
  // タブごとの選択中の小タブ。タブを離れて戻ったときに、直前の小タブへ戻すため、App で持つ（未選択は先頭）
  const [subTabKeys, setSubTabKeys] = useState<Partial<Record<TabKey, string>>>(
    initial.subTab ? { [initial.tab]: initial.subTab } : {},
  )
  const [settingsOpen, setSettingsOpen] = useState(false)
  // 概要のカードから、該当のタブ・小タブへ移る
  const navigate = ({ tab, subTab }: NavTarget) => {
    setActiveTab(tab)
    if (subTab) setSubTabKeys((prev) => ({ ...prev, [tab]: subTab }))
  }
  const activeDefinition = TAB_DEFINITIONS.find((tab) => tab.key === activeTab)

  return (
    <div className="min-h-screen bg-[#0a0e1a] text-slate-100 flex flex-col items-center">

      {/* ヘッダー */}
      <header className="w-full sticky top-0 z-20 border-b border-slate-800/60 bg-[#0a0e1a]/90 backdrop-blur-md">
        <div className="max-w-screen-xl mx-auto px-4 sm:px-8 lg:px-12 h-14 flex items-center justify-between gap-4">

          <div className="flex items-center gap-2.5 min-w-0">
            <AppLogo size={32} />
            <div className="min-w-0">
              <p className="text-sm font-semibold text-white leading-tight truncate">
                サイバー攻撃情報ダッシュボード
              </p>
              <p className="text-[10px] text-slate-500 leading-tight hidden sm:block">
                CISA KEV / Open Source Vulnerabilities
              </p>
            </div>
          </div>

          <HeaderMenu onOpenSettings={() => setSettingsOpen(true)} />

        </div>
      </header>

      {settingsOpen && <SettingsPanel onClose={() => setSettingsOpen(false)} />}

      {/* メインコンテンツ（下部固定タブバーの高さ分、下に余白を確保） */}
      <main className="flex-1 max-w-screen-xl w-full px-4 sm:px-6 lg:px-12 py-6 sm:py-8 lg:py-10 pb-24 sm:pb-24 flex flex-col gap-6 sm:gap-8 lg:gap-10">

        {/* サーバー稼働状況（全タブ共通） */}
        <HealthStatus />

        {/* 選択中のタブのパネル（見出し＋本体） */}
        {activeDefinition && (
          <TabPanel
            tab={activeDefinition}
            subTabKey={subTabKeys[activeDefinition.key]}
            onNavigate={navigate}
            onSubTabChange={(key) => setSubTabKeys((prev) => ({ ...prev, [activeDefinition.key]: key }))}
          />
        )}

      </main>

      {/* フッター（下部固定タブバーに隠れないよう下部余白を確保） */}
      <footer className="w-full border-t border-slate-800/60 pb-20">
        <div className="max-w-screen-xl mx-auto px-4 sm:px-8 lg:px-12 py-5 flex flex-col sm:flex-row sm:items-start items-center justify-between gap-1 sm:gap-6 text-xs text-slate-400">
          <span>データソース: CISA KEV / Open Source Vulnerabilities (OSV) / DEPSCAN / CODESCAN / 言語・実行環境（endoflife.date・Flutter 公式）/ GitHub セキュリティ態勢（アラート・設定の監査・外形監視）</span>
          <span className="sm:shrink-0 whitespace-nowrap">毎日 JST 00:00〜00:55 に自動更新</span>
        </div>
      </footer>

      {/* 下部固定タブバー */}
      <TabBar activeTab={activeTab} onSelect={setActiveTab} />

    </div>
  )
}
