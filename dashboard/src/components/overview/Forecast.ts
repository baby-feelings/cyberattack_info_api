import { FORECAST_TEXT, type ForecastTone } from './overviewConfig'

// 予報の構成要素。value が null は「取得できなかった」で、0 とは区別する
export interface ForecastPart {
  id: string
  label: string
  value: number | null
}

// 概要の「今朝の予報」: いま対応が必要な件数の合計と、その文。不変。
// 取得できなかった値があるときは、「0 件」と言い切らない（安全だと誤解させないため）
export class Forecast {
  private readonly parts: readonly ForecastPart[]

  constructor(parts: readonly ForecastPart[]) {
    this.parts = parts
  }

  // 取得できた値の合計
  get total(): number {
    return this.parts.reduce((sum, p) => sum + (p.value ?? 0), 0)
  }

  get hasUnknown(): boolean {
    return this.parts.some((p) => p.value === null)
  }

  get tone(): ForecastTone {
    if (this.total > 0) return 'attention'
    return this.hasUnknown ? 'unknown' : 'ok'
  }

  // 予報の 1 文
  headline(): string {
    if (this.tone === 'attention') return FORECAST_TEXT.some(this.total)
    return this.tone === 'unknown' ? FORECAST_TEXT.unknown : FORECAST_TEXT.none
  }

  // 数え方の注記。不明があるときは、含まない分があることを伝える
  note(): string {
    return this.hasUnknown && this.total > 0 ? FORECAST_TEXT.partial : FORECAST_TEXT.basis
  }
}
