import type { CSSProperties } from 'react'
import { PromptHeading } from '../shared/PromptHeading'
import type { Forecast } from './Forecast'
import { FORECAST_TEXT, FORECAST_TONE_CLASS } from './overviewConfig'

// 今朝の予報: いま対応が必要な件数を、1 文で大きく出す。数え方は、その下に小さく書く。
// animate のときだけ、1 文が打たれるように出る（theme/motion.css。動きを減らす設定では止まる）
export function ForecastBand({ forecast, animate }: { forecast: Forecast; animate: boolean }) {
  const headline = forecast.headline()
  const typingStyle = { '--chars': headline.length } as CSSProperties
  return (
    <section aria-label={FORECAST_TEXT.heading} className="flex flex-col gap-2 border-b border-line pb-5">
      <PromptHeading className="text-sm text-ink-muted">{FORECAST_TEXT.heading}</PromptHeading>
      {animate ? (
        // 打たれる動き: 全文は読み上げ用のラベルに持たせ、1 文字ずつの要素は読み上げから外す
        <p
          aria-label={headline}
          className={`text-3xl md:text-4xl font-bold leading-tight ${FORECAST_TONE_CLASS[forecast.tone]} forecast-typing`}
          style={typingStyle}
        >
          {[...headline].map((ch, i) => (
            <span key={i} aria-hidden="true" className="forecast-char" style={{ '--i': i } as CSSProperties}>{ch}</span>
          ))}
        </p>
      ) : (
        <p className={`text-3xl md:text-4xl font-bold leading-tight ${FORECAST_TONE_CLASS[forecast.tone]}`}>
          {headline}
        </p>
      )}
      <p className="text-xs text-ink-muted">{forecast.note()}</p>
    </section>
  )
}
