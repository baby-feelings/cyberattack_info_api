// Docker イメージの監視（IMAGEWATCH）の API クライアント（バックエンドの /api/images）。
import { apiFetch, type OperatingStatus } from './shared'

// outdated=要更新 / ok=問題なし / unmonitored=監視できない / unknown=確認できていない
export type ImageState = 'outdated' | 'ok' | 'unmonitored' | 'unknown'

// サーバーで稼働中の版との比較。match=一致 / mismatch=版が違う / not_running=動いていない /
// stale=報告が届いていない
export type RunningState = 'match' | 'mismatch' | 'not_running' | 'stale'

export interface RepoImageOut {
  repo_full_name: string
  source_path: string
  image: string
  tag: string
  state: ImageState
  // 以下の3つは、要更新のときだけ入る
  recommended_version: string | null
  release_url: string | null
  cve_ids: string[]
  // 最後に判定できた日時（一度も判定できていなければ null）
  checked_at: string | null
  // 稼働中の状態と、動いているタグ（報告の対象でなければ null）
  running_state: RunningState | null
  running_tag: string | null
}

export interface RepoImageListResponse {
  total: number
  needs_action: number
  data: RepoImageOut[]
}

// 件数が少ないため、運用状態ごとに全件を1回で取得する（ほかの絞り込みは画面側で行う）
export async function fetchImages(
  { operating = 'all', authToken }: { operating?: OperatingStatus; authToken?: string } = {},
): Promise<RepoImageListResponse> {
  const query = operating === 'all' ? '' : `?operating=${operating}`
  return apiFetch<RepoImageListResponse>(`/api/images${query}`, authToken)
}
