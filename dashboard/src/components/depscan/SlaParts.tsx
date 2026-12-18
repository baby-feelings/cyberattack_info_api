// 対応状況（SLA）の画面の、共通の小さな部品（平均対応日数の表示・タイル・期限超過のバッジ）
// 期限超過が1件でもあれば目立たせる。0件は落ち着いた色にする
export function Tile({ label, value, tone = 'neutral', hint }: {
  label: string; value: string; tone?: 'neutral' | 'danger'; hint?: string
}) {
  const cls = tone === 'danger'
    ? 'border-red-500/30 bg-red-500/10 text-red-300'
    : 'border-slate-800 bg-slate-900 text-slate-200'
  return (
    <div className={`rounded-xl border px-4 py-3 ${cls}`} title={hint}>
      <p className="text-[11px] text-slate-500">{label}</p>
      <p className="text-xl font-bold tabular-nums mt-0.5">{value}</p>
    </div>
  )
}

export function OverdueBadge({ count }: { count: number }) {
  if (count === 0) return <span className="text-slate-600 tabular-nums">0</span>
  return <span className="text-red-400 font-semibold tabular-nums">{count}</span>
}
