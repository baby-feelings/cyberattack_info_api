// クローラー実行ログ（DEPSCAN 画面の新着データ検知に利用）関連の API クライアント。

import { apiFetch, readStoredSessionToken } from './shared'

export interface CrawlerLogOut {
  id: number
  crawler_type: string
  status: string
  started_at: string
  finished_at: string
  duration_seconds: number
  inserted: number
  updated: number
  deleted: number
  error_message: string | null
}

export async function fetchCrawlerLogs(params: {
  crawlerType?: string
  status?: string
  limit?: number
}): Promise<CrawlerLogOut[]> {
  const p = new URLSearchParams()
  if (params.crawlerType) p.set('crawler_type', params.crawlerType)
  if (params.status) p.set('status', params.status)
  p.set('limit', String(params.limit ?? 30))
  const path = `/api/crawler-logs?${p}`
  // 公開キー（JS に埋め込まれる）には、KEV / OSV の行しか返らない（Issue #739）。
  // ログイン済みなら、保存済みのセッショントークンで呼び、DEPSCAN など全種別の最終取得を読む。
  // トークンが無効・期限切れで拒否されたら、公開キーで 1 回だけ取り直す（公開の画面を壊さない）
  const token = readStoredSessionToken()
  if (token) {
    try {
      return await apiFetch<CrawlerLogOut[]>(path, token)
    } catch {
      // 公開キーで取り直す
    }
  }
  return apiFetch<CrawlerLogOut[]>(path)
}
