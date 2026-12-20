import { TAB_DEFINITIONS, type TabKey } from './tabs'

// 下部固定タブバー
export function TabBar({
  activeTab, onSelect,
}: {
  activeTab: TabKey
  onSelect: (key: TabKey) => void
}) {
  return (
    <nav className="fixed bottom-0 inset-x-0 z-20 border-t border-line/60 bg-canvas/95 backdrop-blur-md">
      {/* 列数はタブの数に合わせる（固定値だと、タブを増減したときに幅が均等にならない） */}
      <div
        role="tablist"
        className="max-w-screen-xl mx-auto grid"
        style={{ gridTemplateColumns: `repeat(${TAB_DEFINITIONS.length}, minmax(0, 1fr))` }}
      >
        {TAB_DEFINITIONS.map((tab) => {
          const isActive = activeTab === tab.key
          return (
            <button
              key={tab.key}
              id={`tab-${tab.key}`}
              role="tab"
              aria-selected={isActive}
              aria-controls={`tabpanel-${tab.key}`}
              onClick={() => onSelect(tab.key)}
              className={`flex flex-col items-center justify-center gap-1 px-0.5 py-2.5 text-[10px] sm:text-xs whitespace-nowrap font-medium transition-colors ${
                isActive ? 'text-accent' : 'text-ink-muted hover:text-ink'
              }`}
            >
              {/* アイコンの個別の色（見出し用）は打ち消し、文字色（選択中=紫、他=灰）に統一する */}
              <span className="[&_svg]:!text-current">{tab.icon(20)}</span>
              <span>{tab.label}</span>
              <span
                className={`h-0.5 w-8 rounded-full transition-colors ${
                  isActive ? 'bg-accent' : 'bg-transparent'
                }`}
              />
            </button>
          )
        })}
      </div>
    </nav>
  )
}
