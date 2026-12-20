import { Trophy } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip as ReTooltip, XAxis, YAxis } from 'recharts'
import { type StatsResponse } from '../../api/client'
import { ChartCard } from '../shared/VulnPanelParts'
import { formatVendorTooltipValue } from '../shared/chartFormat'
import { ChartPalette } from '../../theme/chartColors'

// ベンダー別棒グラフの色（順番で割り当て。OSV の EcosystemBarChart と同じパレット）
const VENDOR_CHART_COLORS = ChartPalette.SERIES

// ベンダー別棒グラフ（上位8件。OSV の EcosystemBarChart と同じくベンダーごとに色分け）
export function VendorBarChart({ stats, loading }: { stats: StatsResponse | null; loading: boolean }) {
  const data = (stats?.top_vendors ?? []).slice(0, 8)

  return (
    <ChartCard
      icon={<Trophy size={13} className="text-ink-muted" />}
      title="ベンダー別件数 TOP8"
      loading={loading}
      isEmpty={data.length === 0}
      height={160}
    >
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke={ChartPalette.grid} vertical={false} />
          <XAxis
            dataKey="vendor_project"
            tick={{ fill: ChartPalette.tick, fontSize: 9 }}
            tickLine={false}
            axisLine={false}
            interval={0}
            angle={-30}
            textAnchor="end"
            height={40}
          />
          <YAxis
            tick={{ fill: ChartPalette.tick, fontSize: 10 }}
            tickLine={false}
            axisLine={false}
            allowDecimals={false}
          />
          <ReTooltip
            contentStyle={ChartPalette.tooltipStyle}
            formatter={formatVendorTooltipValue}
          />
          <Bar dataKey="count" radius={[3, 3, 0, 0]}>
            {data.map((_entry, index) => (
              <Cell key={`cell-${index}`} fill={VENDOR_CHART_COLORS[index % VENDOR_CHART_COLORS.length]} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </ChartCard>
  )
}
