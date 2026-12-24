/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    // 小さいフォントを、data: の URL として CSS に埋め込まない（既定では 4 KB 未満が埋め込まれる）。
    // 本番の CSP は font-src 'self' のため、埋め込むと遮断される
    assetsInlineLimit: 0,
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    globals: true,
    // CSS は処理しない。ただし、色・書体のトークン（theme/*.css）は、?raw で中身を読んで検査する
    css: { include: [/src\/theme\/.*\.css/] },
    // テストの接続先は固定する（開発者の手元の .env.local に、別の API の URL が書かれていても、
    // テストの結果が変わらないようにするため）
    env: { VITE_API_BASE_URL: 'http://localhost:8000' },
    // e2e/ 配下は Playwright のテスト（`npm run e2e`）。Vitest が拾わないよう src/ に限定する
    include: ['src/**/*.test.{ts,tsx}'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'html'],
      // include を指定すると、テストが一切 import しないファイルもレポートに
      // 含まれる（未着手箇所を可視化するため）
      include: ['src/**/*.{ts,tsx}'],
      exclude: ['src/main.tsx', 'src/vite-env.d.ts', 'src/test/**', '**/*.test.{ts,tsx}'],
      // バックエンド（pytest --cov-fail-under=90）に合わせ、プロジェクト全体で
      // 90%を下回ったらテスト失敗にする（ファイル単位のしきい値ではない。
      // RepoBarChart.tsx の recharts tooltip formatter 等、jsdom では現実的に
      // 到達できない分岐が一部あるため）
      thresholds: {
        statements: 90,
        lines: 90,
        functions: 85,
        branches: 85,
      },
    },
  },
})
