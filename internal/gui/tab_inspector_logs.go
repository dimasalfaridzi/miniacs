package gui

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
	"miniacs/internal/cwmp"
	"miniacs/internal/logging"
	"miniacs/internal/security"
)

type inspectorTab struct {
	root fyne.CanvasObject
	ctrl *app.Controller

	entries        []cwmp.InspectorEntry
	selected       int
	table          *widget.Table
	xmlView        *widget.Entry
	chkReveal      *widget.Check
	suppressReveal bool
	btnCopy        *widget.Button
}

func newInspectorTab(a fyne.App, w fyne.Window, ctrl *app.Controller) *inspectorTab {
	t := &inspectorTab{
		ctrl:     ctrl,
		selected: -1,
		xmlView:  widget.NewMultiLineEntry(),
	}
	t.xmlView.Disable()
	t.xmlView.Wrapping = fyne.TextWrapOff

	t.btnCopy = widget.NewButton("Copy Sanitized XML", func() {
		if w != nil && w.Clipboard() != nil {
			w.Clipboard().SetContent(t.xmlView.Text)
			kind := "Sanitized"
			if ctrl.RevealSensitive() {
				kind = "Raw (unredacted)"
			}
			dialog.ShowInformation("Copied", kind+" SOAP/XML copied to clipboard.", w)
		}
	})

	t.chkReveal = widget.NewCheck("Show Sensitive Values", func(checked bool) {
		if t.suppressReveal {
			return
		}
		ctrl.SetRevealSensitive(checked)
		t.updateCopyLabel(checked)
		t.renderSelectedPayload()
	})
	t.chkReveal.SetChecked(ctrl.RevealSensitive())

	t.table = simpleTable([]string{"Time", "Device", "Direction", "HTTP", "CWMP Method", "CWMP ID"}, []float32{80, 145, 90, 50, 165, 110}, func() [][]string {
		rows := make([][]string, len(t.entries))
		for i := range t.entries {
			e := t.entries[len(t.entries)-1-i]
			rows[i] = []string{
				e.Time.Format("15:04:05"),
				e.DeviceKey,
				e.Direction,
				fmt.Sprintf("%d", e.HTTPStatus),
				e.Method,
				e.CWMPID,
			}
		}
		return rows
	}, func(row int) {
		idx := len(t.entries) - 1 - row
		if idx < 0 || idx >= len(t.entries) {
			return
		}
		t.selected = idx
		t.renderSelectedPayload()
	})

	btnClear := widget.NewButton("Clear Inspector", func() {
		ctrl.Inspector().Clear()
		t.entries = nil
		t.selected = -1
		t.xmlView.SetText("")
		t.table.Refresh()
	})

	detailCard := container.NewBorder(
		container.NewHBox(makeSectionHeader("SOAP / XML Payload"), widget.NewSeparator(), t.chkReveal, t.btnCopy, btnClear),
		nil, nil, nil,
		t.xmlView,
	)

	split := container.NewVSplit(wrapCard("CWMP Protocol Exchanges", t.table), detailCard)
	split.Offset = 0.48
	t.root = split
	return t
}

func (t *inspectorTab) updateCopyLabel(reveal bool) {
	if reveal {
		t.btnCopy.SetText("Copy Raw XML")
	} else {
		t.btnCopy.SetText("Copy Sanitized XML")
	}
}

func (t *inspectorTab) renderSelectedPayload() {
	if t.selected < 0 || t.selected >= len(t.entries) {
		return
	}
	e := t.entries[t.selected]
	payload := e.DisplayPayload(t.ctrl.RevealSensitive())
	pretty := security.PrettyXML([]byte(payload))
	if pretty == "" {
		pretty = "(empty HTTP body)"
	}
	t.xmlView.SetText(pretty)
}

func (t *inspectorTab) refresh(snap app.DashboardSnapshot) {
	if t.chkReveal.Checked != snap.RevealSensitive {
		t.suppressReveal = true
		t.chkReveal.SetChecked(snap.RevealSensitive)
		t.suppressReveal = false
		t.updateCopyLabel(snap.RevealSensitive)
		t.renderSelectedPayload()
	}
	if len(snap.Inspector) != len(t.entries) {
		t.entries = snap.Inspector
		t.table.Refresh()
	}
}

type logsTab struct {
	root fyne.CanvasObject
	ctrl *app.Controller

	allEntries []logging.Entry
	filtered   []logging.Entry
	lastSeq    uint64
	paused     bool

	levelSel  *widget.Select
	moduleSel *widget.Select
	search    *widget.Entry
	btnPause  *widget.Button
	list      *widget.List
}

func newLogsTab(w fyne.Window, ctrl *app.Controller) *logsTab {
	t := &logsTab{
		ctrl: ctrl,
	}

	t.levelSel = widget.NewSelect([]string{"ALL", "DEBUG", "INFO", "WARN", "ERROR"}, func(string) {
		t.applyFilter()
	})
	t.levelSel.SetSelected("ALL")

	t.moduleSel = widget.NewSelect([]string{
		"ALL", logging.ModAPP, logging.ModNETWORK, logging.ModDHCP, logging.ModDNS,
		logging.ModHTTP, logging.ModCWMP, logging.ModSESSION, logging.ModPROVISION,
		logging.ModQUEUE, logging.ModSECURITY,
	}, func(string) {
		t.applyFilter()
	})
	t.moduleSel.SetSelected("ALL")

	t.search = widget.NewEntry()
	t.search.SetPlaceHolder("Search logs...")
	t.search.OnChanged = func(string) {
		t.applyFilter()
	}

	t.btnPause = widget.NewButton("Pause", func() {
		t.paused = !t.paused
		if t.paused {
			t.btnPause.SetText("Resume")
		} else {
			t.btnPause.SetText("Pause")
			t.pullNew()
		}
	})

	btnClear := widget.NewButton("Clear View", func() {
		t.allEntries = nil
		t.filtered = nil
		t.list.Refresh()
	})

	btnExport := widget.NewButton("Export Sanitized Logs", func() {
		dialog.ShowFileSave(func(uc fyne.URIWriteCloser, err error) {
			if err != nil {
				dialog.ShowError(err, w)
				return
			}
			if uc == nil {
				return
			}
			defer uc.Close()
			var sb strings.Builder
			for _, e := range t.filtered {
				sb.WriteString(e.FormatLine())
				sb.WriteByte('\n')
			}
			if _, werr := uc.Write([]byte(sb.String())); werr != nil {
				dialog.ShowError(werr, w)
			}
		}, w)
	})

	t.list = widget.NewList(
		func() int { return len(t.filtered) },
		func() fyne.CanvasObject {
			l := widget.NewLabel("log line")
			l.Truncation = fyne.TextTruncateOff
			return l
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id >= 0 && id < len(t.filtered) {
				obj.(*widget.Label).SetText(t.filtered[id].FormatLine())
			}
		},
	)

	controls := container.NewBorder(
		nil, nil,
		container.NewHBox(widget.NewLabel("Level:"), t.levelSel, widget.NewLabel("Module:"), t.moduleSel),
		container.NewHBox(t.btnPause, btnClear, btnExport),
		t.search,
	)

	t.root = container.NewBorder(controls, nil, nil, nil, wrapCard("Structured Logs (Credentials Redacted)", t.list))
	return t
}

func (t *logsTab) pullNew() {
	entries, latest := t.ctrl.LogManager().Since(t.lastSeq)
	if len(entries) == 0 {
		return
	}
	t.lastSeq = latest
	t.allEntries = append(t.allEntries, entries...)
	if len(t.allEntries) > 5000 {
		t.allEntries = append([]logging.Entry(nil), t.allEntries[len(t.allEntries)-5000:]...)
	}
	t.applyFilter()
}

func (t *logsTab) applyFilter() {
	if t.levelSel == nil || t.moduleSel == nil || t.search == nil || t.list == nil {
		return
	}
	lvl := t.levelSel.Selected
	mod := t.moduleSel.Selected
	q := strings.ToLower(strings.TrimSpace(t.search.Text))

	out := make([]logging.Entry, 0, len(t.allEntries))
	for _, e := range t.allEntries {
		if lvl != "" && lvl != "ALL" && e.Level != lvl {
			continue
		}
		if mod != "" && mod != "ALL" && e.Module != mod {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(e.FormatLine()), q) {
			continue
		}
		out = append(out, e)
	}
	if len(out) > 5000 {
		out = out[len(out)-5000:]
	}
	t.filtered = out
	t.list.Refresh()
}

func (t *logsTab) refresh(app.DashboardSnapshot) {
	if !t.paused {
		t.pullNew()
	}
}
