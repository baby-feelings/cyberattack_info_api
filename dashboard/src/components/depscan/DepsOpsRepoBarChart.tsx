import { RepoBarChart } from '../shared/RepoBarChart'
import type { DepsOpsRepoStat } from '../../api/client'
import { ChartPalette } from '../../theme/chartColors'

// 要確認PRの棒の色（系列の色を使う）
const DEPSOPS_PALETTE = ChartPalette.SERIES

// リポジトリ別「要確認」PR件数の棒グラフ（上位8件。同一PRの重複日数分はAPI
// 側（GET /api/depsops/stats）で最新状態のみに集約済みのデータを受け取る）
export function DepsOpsRepoBarChart({ stats, loading }: { stats: DepsOpsRepoStat[]; loading: boolean }) {
  return (
    <RepoBarChart
      data={stats}
      loading={loading}
      title="リポジトリ別 要確認PR件数（未解決）"
      description="セキュリティ課題の件数ではありません。CI未設定のリポジトリは全PRが機械的に「要確認」になります。"
      palette={DEPSOPS_PALETTE}
    />
  )
}
