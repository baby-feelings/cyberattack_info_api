import { PanelFrame } from '../../shared/PanelFrame'
import { LastFetched } from '../../freshness/LastFetched'
import { SCREEN_FETCH_SOURCE } from '../../freshness/freshnessConfig'
import { Cpu, AlertTriangle } from 'lucide-react'
import { TableLoadingSkeleton, EmptyState } from '../../shared/VulnPanelParts'
import { OperatingFilter } from '../../shared/OperatingFilter'
import { ToggleButton } from '../../shared/ToggleButton'
import { RepoRail } from '../../shared/RepoRail'
import { repoShortName } from '../../shared/repoName'
import { INPUT_CLS, RUNTIMES_TEXT, RUNTIME_OPTIONS } from './runtimesConfig'
import { NewerSeriesNote, RecommendedStrip, RepoBadge } from './RuntimesSections'
import { RuntimesTable } from './RuntimesTable'
import { useRuntimes } from './useRuntimes'

// 使っている画面（タブの中の小タブ）。取得は、表示されたときに始まる
export function RuntimesPanel({ authToken }: { authToken?: string }) {
  const { filters, update, handleOperating, loading, reload, failed, items, repos, releases } = useRuntimes(authToken)

  return (
    <PanelFrame
      label={RUNTIMES_TEXT.label}
      icon={Cpu}
      onReload={reload}
      reloading={loading}
    >
      <p className="text-xs text-ink-muted">{RUNTIMES_TEXT.intro}</p>

      {/* 言語・実行環境の情報を最後に取得した日時 */}
      <LastFetched crawlerType={SCREEN_FETCH_SOURCE.runtimes} />

      <RecommendedStrip releases={releases} />
      <NewerSeriesNote releases={releases} />

      <div className="flex flex-wrap items-center gap-3">
        <OperatingFilter value={filters.operating} onChange={handleOperating} />
      </div>

      <div className="flex flex-col md:flex-row gap-4">
        <RepoRail
          selected={filters.repo}
          onSelect={repo => update({ repo })}
          allBadge={
            <span className="text-ink-muted tabular-nums">
              {repos.reduce((n, r) => n + r.total, 0)}
            </span>
          }
          items={repos.map(r => ({
            key: r.repo_full_name,
            label: repoShortName(r.repo_full_name),
            muted: r.needs_action === 0,
            badge: <RepoBadge stat={r} />,
          }))}
        />

        <div className="flex-1 min-w-0 flex flex-col gap-4">
          <div className="flex flex-wrap items-end gap-3">
            <label className="flex flex-col gap-1 text-xs text-ink-muted">
              {RUNTIMES_TEXT.language}
              <select
                value={filters.runtime ?? ''}
                onChange={e => update({ runtime: e.target.value || null })}
                className={`${INPUT_CLS} w-32`}
              >
                <option value="">{RUNTIMES_TEXT.all}</option>
                {RUNTIME_OPTIONS.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
              </select>
            </label>
            <ToggleButton
              icon={AlertTriangle} active={filters.needsActionOnly}
              onToggle={() => update({ needsActionOnly: !filters.needsActionOnly })}
              tone="high" className="whitespace-nowrap"
            >
              {RUNTIMES_TEXT.needsActionOnly}
            </ToggleButton>
          </div>

          {loading ? (
            <TableLoadingSkeleton columnWidths={['w-40', 'w-24', 'w-24', 'w-32', 'flex-1']} />
          ) : failed ? (
            <EmptyState icon={<Cpu size={24} />} message={RUNTIMES_TEXT.failed} />
          ) : items.length === 0 ? (
            <EmptyState
              icon={<Cpu size={24} />}
              message={filters.needsActionOnly
                ? RUNTIMES_TEXT.emptyNeedsAction
                : RUNTIMES_TEXT.empty}
            />
          ) : (
            <RuntimesTable items={items} showRepo={!filters.repo} />
          )}
        </div>
      </div>
    </PanelFrame>
  )
}
