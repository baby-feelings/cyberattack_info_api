import { MAX_DEPTH, parseInline, type Inline } from './parseInline'

// 外部データ（OSV の詳細など）のマークダウンを、画面の部品に変換するための解析。
// 新しいライブラリを増やさず、GitHub Advisory で使われる範囲（見出し・段落・箇条書き・表・コード・
// 強調・リンク・引用・区切り線）だけを扱う。結果は構造（木）で返し、画面側が React の要素に直接変換する
// （文字列を HTML として埋め込まないため、XSS が起きない。リンクは http(s) だけ）。
//
// 解析する文章は外部データ（悪意ある入力もありうる）のため、ブラウザが固まらないように、
// 入力の長さ・入れ子の深さに上限を設け、正規表現は「重なる量指定子」を避け、長さを制限している（ReDoS 対策）。

export { parseInline, type Inline }

export type Block =
  | { type: 'heading'; level: number; children: Inline[] }
  | { type: 'paragraph'; children: Inline[] }
  | { type: 'code'; text: string }
  | { type: 'list'; ordered: boolean; items: Inline[][] }
  | { type: 'quote'; blocks: Block[] }
  | { type: 'table'; header: Inline[][]; rows: Inline[][][] }
  | { type: 'rule' }

// 解析する文章の最大文字数。これを超える分は省略する
export const MAX_SOURCE_LENGTH = 20_000

// ── 行の種類の判定 ─────────────────────────────────────────────
// 正規表現は、量指定子が重ならない（同じ文字を2つの部分が奪い合わない）形にしている

const FENCE = /^ {0,3}(```|~~~)/
// 見出し: # の並び、続けて「空白＋本文」（または行末）。本文末尾の閉じの # は、後で文字単位で取り除く
const HEADING = /^ {0,3}(#{1,6})(?:[ \t]+(.*))?$/
const LIST_ITEM = /^[ \t]*([-*+]|\d{1,9}[.)])[ \t]+(.*)$/
const QUOTE = /^ {0,3}>[ \t]?(.*)$/

// 見出し末尾の閉じの「#」（空白の直後に続く # の並び）を取り除く。C# のような語の途中の # は残す
function stripClosingHashes(text: string): string {
  let end = text.length
  while (end > 0 && (text[end - 1] === ' ' || text[end - 1] === '\t')) end--
  let hashes = end
  while (hashes > 0 && text[hashes - 1] === '#') hashes--
  if (hashes < end && (hashes === 0 || text[hashes - 1] === ' ' || text[hashes - 1] === '\t')) {
    let trimmed = hashes
    while (trimmed > 0 && (text[trimmed - 1] === ' ' || text[trimmed - 1] === '\t')) trimmed--
    return text.slice(0, trimmed)
  }
  return text.slice(0, end)
}

// 区切り線（---・***・___。間に空白があってもよい）。3個以上の同じ記号だけで構成される行
function isRule(line: string): boolean {
  const body = line.trim()
  const marker = body[0]
  if ((marker !== '-' && marker !== '*' && marker !== '_') || line.length - line.trimStart().length > 3) return false
  let count = 0
  for (const ch of body) {
    if (ch === marker) count++
    else if (ch !== ' ' && ch !== '\t') return false
  }
  return count >= 3
}

// 表の区切り行（| --- | :---: |）か。セルごとに「:?---:?」かを調べる
function isTableSeparator(line: string): boolean {
  let body = line.trim()
  if (body.startsWith('|')) body = body.slice(1)
  if (body.endsWith('|')) body = body.slice(0, -1)
  const cells = body.split('|')
  return cells.every(cell => {
    const c = cell.trim()
    const dashes = c.replace(/^:/, '').replace(/:$/, '')
    return dashes.length >= 3 && !/[^-]/.test(dashes)
  })
}

// 表の1行をセルに分ける（行頭・行末の「|」は除く）
function splitRow(line: string): string[] {
  let body = line.trim()
  if (body.startsWith('|')) body = body.slice(1)
  if (body.endsWith('|') && !body.endsWith('\\|')) body = body.slice(0, -1)
  return body.split(/(?<!\\)\|/).map(cell => cell.trim().replace(/\\\|/g, '|'))
}

const startsBlock = (line: string, next: string | undefined) => (
  FENCE.test(line) || HEADING.test(line) || isRule(line) || LIST_ITEM.test(line) || QUOTE.test(line)
  || (line.includes('|') && next !== undefined && isTableSeparator(next))
)

function parseBlocks(src: string, depth: number): Block[] {
  const lines = src.replace(/\r\n?/g, '\n').split('\n')
  const blocks: Block[] = []
  let i = 0

  while (i < lines.length) {
    const line = lines[i]

    if (line.trim() === '') {
      i++
      continue
    }

    // コードブロック（``` で囲む）。閉じる印が無ければ、最後までをコードとして扱う
    const fence = FENCE.exec(line)
    if (fence) {
      const code: string[] = []
      i++
      while (i < lines.length && !lines[i].trimStart().startsWith(fence[1])) {
        code.push(lines[i])
        i++
      }
      i++
      blocks.push({ type: 'code', text: code.join('\n') })
      continue
    }

    const heading = HEADING.exec(line)
    if (heading) {
      blocks.push({
        type: 'heading',
        level: heading[1].length,
        children: parseInline(stripClosingHashes(heading[2] ?? ''), 0),
      })
      i++
      continue
    }

    if (isRule(line)) {
      blocks.push({ type: 'rule' })
      i++
      continue
    }

    // 表（見出し行の次が「---|---」の区切り行）
    if (line.includes('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const header = splitRow(line).map(cell => parseInline(cell))
      const rows: Inline[][][] = []
      i += 2
      while (i < lines.length && lines[i].trim() !== '' && lines[i].includes('|')) {
        rows.push(splitRow(lines[i]).map(cell => parseInline(cell)))
        i++
      }
      blocks.push({ type: 'table', header, rows })
      continue
    }

    // 引用（> で始まる行）。中身は、もう一度マークダウンとして解析する（入れ子の深さには上限がある）
    if (QUOTE.test(line)) {
      const quoted: string[] = []
      while (i < lines.length && QUOTE.test(lines[i])) {
        quoted.push(QUOTE.exec(lines[i])![1])
        i++
      }
      if (depth >= MAX_DEPTH) {
        blocks.push({ type: 'paragraph', children: [{ type: 'text', text: quoted.join(' ') }] })
      } else {
        blocks.push({ type: 'quote', blocks: parseBlocks(quoted.join('\n'), depth + 1) })
      }
      continue
    }

    // 箇条書き（番号つき・なし）。字下げされた続きの行は、直前の項目につなげる
    const item = LIST_ITEM.exec(line)
    if (item) {
      const ordered = /\d/.test(item[1])
      const items: string[] = []
      while (i < lines.length) {
        const m = LIST_ITEM.exec(lines[i])
        if (m) {
          items.push(m[2])
          i++
        } else if (lines[i].trim() !== '' && /^[ \t]/.test(lines[i]) && items.length > 0) {
          items[items.length - 1] += ' ' + lines[i].trim()
          i++
        } else {
          break
        }
      }
      blocks.push({ type: 'list', ordered, items: items.map(it => parseInline(it)) })
      continue
    }

    // 段落（空行・他のブロックが始まるまで）。行は空白でつなぐ
    const para: string[] = []
    while (i < lines.length && lines[i].trim() !== '' && !(para.length > 0 && startsBlock(lines[i], lines[i + 1]))) {
      para.push(lines[i].trim())
      i++
    }
    blocks.push({ type: 'paragraph', children: parseInline(para.join(' ')) })
  }

  return blocks
}

// マークダウン全体を解析する。長すぎる文章は、上限で切って、省略したことを末尾に示す
export function parseMarkdown(src: string): Block[] {
  if (src.length <= MAX_SOURCE_LENGTH) return parseBlocks(src, 0)
  const blocks = parseBlocks(src.slice(0, MAX_SOURCE_LENGTH), 0)
  blocks.push({ type: 'paragraph', children: [{ type: 'em', children: [{ type: 'text', text: '（文章が長いため、以降は省略しました）' }] }] })
  return blocks
}
