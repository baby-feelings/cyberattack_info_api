// バッジ・ボタンの色の組（背景・文字・枠線）。意味で選び、クラスを画面ごとに書かない。
// 枠線を出すには、使う側で `border` も付ける。
// Tailwind はクラス名を文字列として拾うため、動的に組み立てず、ここに書き並べる
export const TONE_CLS = {
  alert: 'bg-sev-alert/15 text-sev-alert border-sev-alert/30',
  // 赤のバッジが並ぶ中で、さらに目立たせるもの（KEV 掲載・高い CVSS）
  alertStrong: 'bg-sev-alert/20 text-sev-alert border-sev-alert/40',
  high: 'bg-sev-high/15 text-sev-high border-sev-high/30',
  notice: 'bg-sev-notice/15 text-sev-notice border-sev-notice/30',
  info: 'bg-sev-info/15 text-sev-info border-sev-info/30',
  accent: 'bg-accent/15 text-accent border-accent/30',
  muted: 'bg-line/40 text-ink-muted border-line',
} as const
