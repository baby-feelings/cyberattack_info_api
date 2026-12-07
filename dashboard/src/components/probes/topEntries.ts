import type { AccessProbeDay } from '../../api/accessProbes'
import { PROBES_TOP_N } from './probesConfig'

// 複数日の「キー → 件数」を足し合わせ、多い順に上位だけ返す
export function topEntries(days: AccessProbeDay[], pick: (d: AccessProbeDay) => Record<string, number>) {
  const sum = new Map<string, number>()
  for (const day of days) {
    for (const [key, count] of Object.entries(pick(day))) sum.set(key, (sum.get(key) ?? 0) + count)
  }
  return [...sum.entries()].sort((a, b) => b[1] - a[1]).slice(0, PROBES_TOP_N)
}
