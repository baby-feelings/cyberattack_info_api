// 一覧の表で共通の見た目。短い文言（見出し・識別番号）は、スマホ幅でも途中で折り返さない。
// 列が画面より広くなったときは、表の側を横にスクロールする（overflow-x-auto）

// 見出しのセル（列の幅は、呼び出し側で足す）
export const TH = 'text-left text-xs font-semibold text-ink-muted pb-2 pr-3 whitespace-nowrap'

// 見出しの行（セルに余白を持つ表。態勢・攻撃試行）
export const HEAD_ROW = 'text-left text-xs text-ink-muted whitespace-nowrap'

// 外部のページへつなぐ識別番号（CVE・GHSA など）
export const ID_LINK =
  'inline-flex items-center gap-1 font-mono text-accent hover:text-accent text-xs whitespace-nowrap transition-colors'
