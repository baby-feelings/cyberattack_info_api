import { useEffect, useState, type ReactNode } from 'react'
import { Activity, Database, RefreshCw, CheckCircle, XCircle, Server } from 'lucide-react'
import { fetchDbHealth, fetchHealth, type HealthResponse } from '../api/client'

// 1 行（アイコン・名前・状態）。API と DB 接続で同じ見た目にそろえる
function StatusRow({ icon, label, loading, ok, text }: {
  icon: ReactNode
  label: string
  loading: boolean
  ok: boolean
  text: string
}) {
  return (
    // role=group と名前（label）で、行を 1 つのまとまりとして読み上げられる（テストでも行ごとに探せる）
    <div
      role="group"
      aria-label={label}
      className="flex items-center justify-between rounded-xl bg-slate-800/60 px-3 py-2.5"
    >
      <div className="flex items-center gap-2">
        {icon}
        <span className="text-sm text-slate-400">{label}</span>
      </div>
      <div className="flex items-center gap-1.5">
        {!loading && (
          ok
            ? <CheckCircle size={14} className="text-emerald-400" />
            : <XCircle size={14} className="text-red-400" />
        )}
        <span className={`text-sm font-medium ${
          loading ? 'text-slate-600' : ok ? 'text-emerald-400' : 'text-red-400'
        }`}>
          {loading ? '—' : text}
        </span>
      </div>
    </div>
  )
}

// 「API」の行の文言。「DB 接続」の行と同じ「正常」／「エラー」にそろえる。
// それ以外（degraded など）は、サーバーが返した値を、そのまま大文字で出す
function apiStatusText(error: boolean, data: HealthResponse | null): string {
  if (error) return 'エラー'
  if (data?.status === 'ok') return '正常'
  return data?.status.toUpperCase() ?? ''
}

export function HealthStatus() {
  const [data, setData] = useState<HealthResponse | null>(null)
  const [error, setError] = useState(false)
  // DB の確認の結果（null＝まだ確認していない／確認できなかった）
  const [dbConnected, setDbConnected] = useState<boolean | null>(null)
  const [loading, setLoading] = useState(true)
  const [lastChecked, setLastChecked] = useState<Date | null>(null)

  // API（/health。DB に触れない）と DB 接続（/health/db）を、別々に確認する。片方が失敗しても、
  // もう片方の結果は表示する。DB の確認は Neon を起こすため、画面を開いたときと再確認のときだけ行う
  async function load() {
    setLoading(true)
    const [health, db] = await Promise.allSettled([fetchHealth(), fetchDbHealth()])
    if (health.status === 'fulfilled') {
      setData(health.value)
      setError(false)
    } else {
      setData(null)
      setError(true)
    }
    setDbConnected(db.status === 'fulfilled' ? db.value.db_connected : null)
    setLoading(false)
    setLastChecked(new Date())
  }

  useEffect(() => { load() }, [])

  const isOk = !error && data?.status === 'ok'
  const isDbConnected = dbConnected === true

  return (
    <div className="h-full rounded-2xl border border-slate-800 bg-slate-900 p-4 shadow-lg flex flex-col gap-3">

      {/* ヘッダー */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Activity size={15} className="text-slate-400" />
          <span className="text-sm font-semibold text-slate-400 uppercase tracking-wider">サーバー稼働状況</span>
        </div>
        <button
          onClick={load}
          disabled={loading}
          className="text-slate-500 hover:text-slate-300 transition-colors disabled:opacity-40 p-1 rounded"
          title="再確認"
        >
          <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
        </button>
      </div>

      {/* 状態の行（API・DB 接続） */}
      <div className="flex flex-col gap-2 flex-1">
        <StatusRow
          icon={<Server size={14} className="text-slate-500" />}
          label="API"
          loading={loading}
          ok={isOk}
          text={apiStatusText(error, data)}
        />
        <StatusRow
          icon={<Database size={14} className="text-slate-500" />}
          label="DB 接続"
          loading={loading}
          ok={isDbConnected}
          text={isDbConnected ? '正常' : 'エラー'}
        />
      </div>

      {/* 最終確認時刻 */}
      {lastChecked && (
        <p className="text-xs text-slate-600 text-right">
          最終確認: {lastChecked.toLocaleTimeString('ja-JP')}
        </p>
      )}
    </div>
  )
}
