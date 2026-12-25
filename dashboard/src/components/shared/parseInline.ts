import { safeHttpUrl } from './safeUrl'

// マークダウンの、文の中の記法（コード・リンク・強調）の解析。ブロック単位の解析は parseMarkdown.ts。
// 解析する文章は外部データのため、入れ子の深さと長さに上限を設け、正規表現は「重なる量指定子」を避ける（ReDoS 対策）。

export type Inline =
  | { type: 'text'; text: string }
  | { type: 'code'; text: string }
  | { type: 'strong'; children: Inline[] }
  | { type: 'em'; children: Inline[] }
  | { type: 'link'; href: string; children: Inline[] }

// 強調・引用などの入れ子の最大の深さ。これより深い分は、ただの文字として扱う
export const MAX_DEPTH = 6
// リンクの文字・URL の最大の長さ（正規表現の探索量を、入力の長さに比例する範囲に抑える）
const MAX_LINK_TEXT = 300
const MAX_LINK_URL = 2000

const ESCAPABLE = '\\`*_{}[]()#+-.!|<>~'

// 前後が英数字でない（単語の途中ではない）か。snake_case の「_」を強調と誤認しないために使う
const isWordChar = (ch: string | undefined) => ch !== undefined && /[A-Za-z0-9]/.test(ch)
const isSpace = (ch: string | undefined) => ch === ' ' || ch === '\t' || ch === '\n'

// 位置 i から始まる記法に一致するかを調べる（rest を切り出さず、sticky で位置を指定する）
function matchAt(re: RegExp, src: string, i: number): RegExpExecArray | null {
  re.lastIndex = i
  return re.exec(src)
}

// 画像 ![alt](url) とリンク [text](url)。文字・URL の長さに上限があり、探索が入力の長さの2乗にならない
const IMAGE = new RegExp(`!\\[([^\\]\\n]{0,${MAX_LINK_TEXT}})\\]\\(([^)\\s]{0,${MAX_LINK_URL}})(?:\\s+"[^"\\n]{0,${MAX_LINK_TEXT}}")?\\)`, 'y')
const LINK = new RegExp(`\\[([^\\]\\n]{1,${MAX_LINK_TEXT}})\\]\\(([^)\\s]{1,${MAX_LINK_URL}})(?:\\s+"[^"\\n]{0,${MAX_LINK_TEXT}}")?\\)`, 'y')

// 位置 start から始まる、長さ len のバッククォートの並びの「閉じ」を探す。見つからなければ -1
function findClosingBackticks(src: string, from: number, len: number): number {
  let pos = from
  while (pos < src.length) {
    const next = src.indexOf('`', pos)
    if (next === -1) return -1
    let end = next
    while (end < src.length && src[end] === '`') end++
    if (end - next === len) return next
    pos = end
  }
  return -1
}

// 文の中の記法（コード・リンク・強調）を解析する
export function parseInline(src: string, depth = 0): Inline[] {
  // 深すぎる入れ子は解釈せず、そのまま文字にする
  if (depth > MAX_DEPTH) return src ? [{ type: 'text', text: src }] : []

  const out: Inline[] = []
  let text = ''
  const flush = () => {
    if (text) {
      out.push({ type: 'text', text })
      text = ''
    }
  }

  let i = 0
  while (i < src.length) {
    const ch = src[i]

    // バックスラッシュによるエスケープ（\* → *）
    if (ch === '\\' && i + 1 < src.length && ESCAPABLE.includes(src[i + 1])) {
      text += src[i + 1]
      i += 2
      continue
    }

    // コード（`code`）。中身は記法を解釈しない
    if (ch === '`') {
      let len = 1
      while (src[i + len] === '`') len++
      const close = findClosingBackticks(src, i + len, len)
      if (close !== -1 && close > i + len) {
        flush()
        out.push({ type: 'code', text: src.slice(i + len, close).trim() })
        i = close + len
        continue
      }
      // 閉じが無ければ、バッククォートの並びをそのまま文字にする
      text += src.slice(i, i + len)
      i += len
      continue
    }

    // 画像（![alt](url)）は読み込まず、代わりの文字だけを出す
    if (ch === '!' && src[i + 1] === '[') {
      const m = matchAt(IMAGE, src, i)
      if (m) {
        text += m[1]
        i += m[0].length
        continue
      }
    }

    // リンク（[text](url)）。http(s) 以外（javascript: など）はリンクにせず、文字だけを出す
    if (ch === '[') {
      const m = matchAt(LINK, src, i)
      if (m) {
        flush()
        const href = safeHttpUrl(m[2])
        const children = parseInline(m[1], depth + 1)
        if (href) out.push({ type: 'link', href, children })
        else out.push(...children)
        i += m[0].length
        continue
      }
    }

    // 太字（**bold** / __bold__）
    if (src.startsWith('**', i) || src.startsWith('__', i)) {
      const marker = src.slice(i, i + 2)
      const end = src.indexOf(marker, i + 2)
      const intraword = marker === '__' && end !== -1 && (isWordChar(src[i - 1]) || isWordChar(src[end + 2]))
      if (end > i + 2 && !intraword) {
        flush()
        out.push({ type: 'strong', children: parseInline(src.slice(i + 2, end), depth + 1) })
        i = end + 2
        continue
      }
    }

    // 斜体（*em* / _em_）。「_」は単語の途中（snake_case）では強調にしない
    if ((ch === '*' || ch === '_') && src[i + 1] !== undefined && !isSpace(src[i + 1])) {
      const end = src.indexOf(ch, i + 1)
      const intraword = ch === '_' && end !== -1 && (isWordChar(src[i - 1]) || isWordChar(src[end + 1]))
      if (end > i + 1 && !isSpace(src[end - 1]) && !intraword) {
        flush()
        out.push({ type: 'em', children: parseInline(src.slice(i + 1, end), depth + 1) })
        i = end + 1
        continue
      }
    }

    text += ch
    i++
  }
  flush()
  return out
}
