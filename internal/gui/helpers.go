package gui

import (
	"fmt"
	"math"
	"strings"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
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
		if err != nil {
			dialog.ShowError(err, w)
		}
		if onDone != nil {
			onDone(err)
		}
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
		t.SetColumnWidth(i, sc(w))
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

// flowLayout wraps child widgets across rows without inflating horizontal MinSize,
// keeping toolbars responsive on narrow and high-DPI viewports.
type flowLayout struct {
	mu    sync.Mutex
	lastW float32
}

func (f *flowLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	pad := theme.Padding()
	var maxW, maxH float32
	for _, o := range objects {
		if !o.Visible() {
			continue
		}
		ms := o.MinSize()
		if ms.Width > maxW {
			maxW = ms.Width
		}
		if ms.Height > maxH {
			maxH = ms.Height
		}
	}
	f.mu.Lock()
	w := f.lastW
	f.mu.Unlock()
	if w <= maxW {
		return fyne.NewSize(maxW, maxH)
	}
	x := float32(0)
	y := float32(0)
	rowH := float32(0)
	for _, o := range objects {
		if !o.Visible() {
			continue
		}
		ms := o.MinSize()
		if x > 0 && x+ms.Width > w {
			y += rowH + pad
			x = 0
			rowH = 0
		}
		x += ms.Width + pad
		if ms.Height > rowH {
			rowH = ms.Height
		}
	}
	return fyne.NewSize(maxW, y+rowH)
}

func (f *flowLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	pad := theme.Padding()
	if size.Width > 0 {
		f.mu.Lock()
		if math.Abs(float64(size.Width-f.lastW)) > 1 {
			f.lastW = size.Width
		}
		f.mu.Unlock()
	}
	x := float32(0)
	y := float32(0)
	rowH := float32(0)
	for _, o := range objects {
		if !o.Visible() {
			continue
		}
		ms := o.MinSize()
		if x > 0 && x+ms.Width > size.Width {
			y += rowH + pad
			x = 0
			rowH = 0
		}
		o.Resize(ms)
		o.Move(fyne.NewPos(x, y))
		x += ms.Width + pad
		if ms.Height > rowH {
			rowH = ms.Height
		}
	}
}

func toolbar(objs ...fyne.CanvasObject) *fyne.Container {
	return container.New(&flowLayout{}, objs...)
}

// twoColLayout places two cards side-by-side when width is sufficient and stacks them vertically
// on narrow viewports so horizontal MinSize never exceeds one column.
type twoColLayout struct {
	mu    sync.Mutex
	lastW float32
}

func (l *twoColLayout) isTwoCol(width float32) bool {
	return width >= sc(540)
}

func (l *twoColLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	if len(objects) < 2 {
		if len(objects) == 1 {
			return objects[0].MinSize()
		}
		return fyne.Size{}
	}
	pad := theme.Padding()
	m0 := objects[0].MinSize()
	m1 := objects[1].MinSize()
	maxW := m0.Width
	if m1.Width > maxW {
		maxW = m1.Width
	}
	l.mu.Lock()
	w := l.lastW
	l.mu.Unlock()
	if l.isTwoCol(w) {
		maxH := m0.Height
		if m1.Height > maxH {
			maxH = m1.Height
		}
		return fyne.NewSize(maxW, maxH)
	}
	return fyne.NewSize(maxW, m0.Height+pad+m1.Height)
}

func (l *twoColLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	if len(objects) < 2 {
		if len(objects) == 1 {
			objects[0].Resize(size)
			objects[0].Move(fyne.NewPos(0, 0))
		}
		return
	}
	pad := theme.Padding()
	if size.Width > 0 {
		l.mu.Lock()
		if math.Abs(float64(size.Width-l.lastW)) > 1 {
			l.lastW = size.Width
		}
		l.mu.Unlock()
	}
	if l.isTwoCol(size.Width) {
		colW := (size.Width - pad) / 2
		h := size.Height
		m0 := objects[0].MinSize()
		m1 := objects[1].MinSize()
		if m0.Height > h {
			h = m0.Height
		}
		if m1.Height > h {
			h = m1.Height
		}
		objects[0].Resize(fyne.NewSize(colW, h))
		objects[0].Move(fyne.NewPos(0, 0))
		objects[1].Resize(fyne.NewSize(colW, h))
		objects[1].Move(fyne.NewPos(colW+pad, 0))
		return
	}
	m0 := objects[0].MinSize()
	m1 := objects[1].MinSize()
	objects[0].Resize(fyne.NewSize(size.Width, m0.Height))
	objects[0].Move(fyne.NewPos(0, 0))
	objects[1].Resize(fyne.NewSize(size.Width, m1.Height))
	objects[1].Move(fyne.NewPos(0, m0.Height+pad))
}

func responsiveTwoCol(a, b fyne.CanvasObject) *fyne.Container {
	return container.New(&twoColLayout{}, a, b)
}

// sizedDialog clamps modal dialog dimensions to at most 92% of the current window canvas.
func sizedDialog(d dialog.Dialog, w fyne.Window, wantW, wantH float32) {
	if d == nil {
		return
	}
	cw, ch := sc(wantW), sc(wantH)
	if w != nil && w.Canvas() != nil {
		cs := w.Canvas().Size()
		if maxW := cs.Width * 0.92; maxW > 200 && cw > maxW {
			cw = maxW
		}
		if maxH := cs.Height * 0.92; maxH > 180 && ch > maxH {
			ch = maxH
		}
	}
	d.Resize(fyne.NewSize(cw, ch))
}
