// 攻撃試行（探りアクセス）の日別集計の API クライアント（管理者だけが見られる。Issue #588）。

import { authorizedFetch } from './auth/request'

export const ACCESS_PROBES_PATH = '/api/access-probes'

export interface AccessProbeDay {
  day: string
  total: number
  probes: number
  // 探られたパス → 件数、接続元 IP → 件数（上位）
  paths: Record<string, number>
  ips: Record<string, number>
  // 探りに 200（成功）を返した件数
  ok_hits: number
  // 200 以外の成功・転送（要確認）の件数。古い API は返さない
  review_hits?: number
}

export async function fetchAccessProbes(authToken: string, days = 30): Promise<AccessProbeDay[]> {
  const res = await authorizedFetch(`${ACCESS_PROBES_PATH}?days=${days}`, authToken, 'Access probes API error:')
  const body = (await res.json()) as { days: AccessProbeDay[] }
  return body.days
}

