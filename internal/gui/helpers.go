package gui

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/dhcp"
)

func formatSvcStatus(st dhcp.StatusSnapshot) string {
	switch st.State {
	case dhcp.StateRunning:
		if st.Addr != "" {
			return fmt.Sprintf("Running (%s)", st.Addr)
		}
		return "Running"
	case dhcp.StateError:
		if st.Err != "" {
			return fmt.Sprintf("Error: %s", st.Err)
		}
		return "Error"
	default:
		return string(st.State)
	}
}

func runAsync(w fyne.Window, fn func() error, onDone func(error)) {
	go func() {
		err := fn()
		fyne.Do(func() {
			if err != nil {
				dialog.ShowError(err, w)
			}
			if onDone != nil {
				onDone(err)
			}
		})
	}()
}

func makeSectionHeader(title string) *widget.Label {
	lbl := widget.NewLabelWithStyle(title, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	return lbl
}

func newReadOnlyEntry(text string) *widget.Entry {
	e := widget.NewEntry()
	e.SetText(text)
	e.Disable()
	return e
}

func wrapCard(title string, content fyne.CanvasObject) *widget.Card {
	return widget.NewCard(title, "", content)
}

func simpleTable(headers []string, widths []float32, rowsFn func() [][]string, onSelect func(row int)) *widget.Table {
	t := widget.NewTableWithHeaders(
		func() (int, int) {
			return len(rowsFn()), len(headers)
		},
		func() fyne.CanvasObject {
			l := widget.NewLabel("sample")
			l.Truncation = fyne.TextTruncateEllipsis
			return l
		},
		func(id widget.TableCellID, obj fyne.CanvasObject) {
			rows := rowsFn()
			lbl := obj.(*widget.Label)
			if id.Row < 0 || id.Row >= len(rows) || id.Col < 0 || id.Col >= len(headers) {
				lbl.SetText("")
				return
			}
			lbl.SetText(rows[id.Row][id.Col])
		},
	)
	t.ShowHeaderColumn = false
	t.CreateHeader = func() fyne.CanvasObject {
		return widget.NewLabelWithStyle("hdr", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	}
	t.UpdateHeader = func(id widget.TableCellID, obj fyne.CanvasObject) {
		lbl := obj.(*widget.Label)
		if id.Row == -1 && id.Col >= 0 && id.Col < len(headers) {
			lbl.SetText(headers[id.Col])
		} else {
			lbl.SetText("")
		}
	}
	for i, w := range widths {
		t.SetColumnWidth(i, w)
	}
	if onSelect != nil {
		t.OnSelected = func(id widget.TableCellID) {
			if id.Row >= 0 {
				onSelect(id.Row)
			}
		}
	}
	return t
}

func kvGrid(pairs [][2]fyne.CanvasObject) *fyne.Container {
	items := make([]fyne.CanvasObject, 0, len(pairs)*2)
	for _, p := range pairs {
		items = append(items, p[0], p[1])
	}
	return container.NewGridWithColumns(2, items...)
}

func joinNonEmpty(sep string, items ...string) string {
	var out []string
	for _, s := range items {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, sep)
}
