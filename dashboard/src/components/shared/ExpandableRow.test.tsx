import { describe, it, expect } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { ExpandableRow } from './ExpandableRow'
import { DetailRow } from './DetailRow'

function renderRow() {
  return render(
    <table>
      <tbody>
        <ExpandableRow
          detail={<DetailRow colSpan={2}>詳細の中身</DetailRow>}
        >
          <td>
            <a href="#x" onClick={e => e.stopPropagation()}>リンク</a>
            要約
          </td>
        </ExpandableRow>
      </tbody>
    </table>,
  )
}

describe('ExpandableRow', () => {
  it('最初は閉じていて、行を押すと詳細を開閉する', () => {
    renderRow()
    const row = screen.getByRole('row')
    expect(row).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByText('詳細の中身')).toBeNull()

    fireEvent.click(row)
    expect(row).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByText('詳細の中身')).toHaveAttribute('colspan', '2')

    fireEvent.click(row)
    expect(screen.queryByText('詳細の中身')).toBeNull()
  })

  it('行の中で伝播を止めたリンクは、開閉しない', () => {
    renderRow()
    fireEvent.click(screen.getByText('リンク'))
    expect(screen.queryByText('詳細の中身')).toBeNull()
  })
})
