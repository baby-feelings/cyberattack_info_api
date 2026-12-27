import { AlertTriangle, Container } from 'lucide-react'
import { LastFetched } from '../../freshness/LastFetched'
import { SCREEN_FETCH_SOURCE } from '../../freshness/freshnessConfig'
import { OperatingFilter } from '../../shared/OperatingFilter'
import { PanelFrame } from '../../shared/PanelFrame'
import { RepoRail } from '../../shared/RepoRail'
import { repoShortName } from '../../shared/repoName'
import { ToggleButton } from '../../shared/ToggleButton'
import { EmptyState, TableLoadingSkeleton } from '../../shared/VulnPanelParts'
import { IMAGES_TEXT as T } from './imagesConfig'
import { ImageRepoBadge, ImagesTable } from './ImagesSections'
import { useImages } from './useImages'

// 使っている Docker イメージの画面（「依存ライブラリ」タブの小タブ）
export function ImagesPanel({ authToken }: { authToken?: string }) {
  const images = useImages(authToken)
  const icon = <Container size={24} />

  return (
    <PanelFrame label={T.label} icon={Container} onReload={images.reload} reloading={images.loading}>
      <p className="text-xs text-ink-muted">{T.intro}</p>
      <LastFetched crawlerType={SCREEN_FETCH_SOURCE.images} />

      <div className="flex flex-wrap items-center gap-3">
        <OperatingFilter value={images.operating} onChange={images.handleOperating} />
      </div>

      <div className="flex flex-col md:flex-row gap-4">
        <RepoRail
          selected={images.repo}
          onSelect={images.setRepo}
          allBadge={<span className="text-ink-muted tabular-nums">{images.total}</span>}
          items={images.repos.map((stat) => ({
            key: stat.repo,
            label: repoShortName(stat.repo),
            muted: stat.needsAction === 0,
            badge: <ImageRepoBadge stat={stat} />,
          }))}
        />

        <div className="flex-1 min-w-0 flex flex-col gap-4">
          <ToggleButton
            icon={AlertTriangle} active={images.needsActionOnly} onToggle={images.toggleNeedsAction}
            tone="high" className="self-start whitespace-nowrap"
          >
            {T.needsActionOnly}
          </ToggleButton>

          {images.loading ? (
            <TableLoadingSkeleton columnWidths={['w-40', 'w-32', 'w-24', 'w-28', 'flex-1']} />
          ) : images.failed ? (
            <EmptyState icon={icon} message={T.failed} />
          ) : images.items.length === 0 ? (
            <EmptyState icon={icon} message={images.needsActionOnly && images.total > 0 ? T.emptyNeedsAction : T.empty} />
          ) : (
            <ImagesTable items={images.items} showRepo={images.repo === null} />
          )}
        </div>
      </div>
    </PanelFrame>
  )
}
