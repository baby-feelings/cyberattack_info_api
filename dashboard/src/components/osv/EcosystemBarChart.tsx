import { BarChart2 } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip as ReTooltip, XAxis, YAxis } from 'recharts'
import { type OsvStatsResponse } from '../../api/client'
import { ChartCard } from '../shared/VulnPanelParts'
import { formatEcosystemTooltipValue } from '../shared/chartFormat'
import { ChartPalette } from '../../theme/chartColors'

// エコシステム別グラフの色（順番で割り当て）
const ECO_CHART_COLORS = ChartPalette.SERIES

// エコシステム別棒グラフ（エコシステムごとに色分け。汎用 MonthlyBarChart とは形が異なるため専用実装）
export function EcosystemBarChart({ stats, loading }: { stats: OsvStatsResponse | null; loading: boolean }) {
  // 上位 8 エコシステムのみ表示
  const data = (stats?.ecosystems ?? []).slice(0, 8)

  return (
    <ChartCard
      icon={<BarChart2 size={13} className="text-ink-muted" />}
      title="エコシステム別件数"
      loading={loading}
      isEmpty={data.length === 0}
      height={160}
    >
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke={ChartPalette.grid} vertical={false} />
          <XAxis
            dataKey="ecosystem"
            tick={{ fill: ChartPalette.tick, fontSize: 10 }}
            tickLine={false}
            axisLine={false}
          />
          <YAxis
            tick={{ fill: ChartPalette.tick, fontSize: 10 }}
            tickLine={false}
            axisLine={false}
            allowDecimals={false}
          />
          <ReTooltip
            contentStyle={ChartPalette.tooltipStyle}
            formatter={formatEcosystemTooltipValue}
          />
          <Bar dataKey="count" radius={[3, 3, 0, 0]}>
            {data.map((_entry, index) => (
              <Cell
                key={`cell-${index}`}
                fill={ECO_CHART_COLORS[index % ECO_CHART_COLORS.length]}
              />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </ChartCard>
  )
}
