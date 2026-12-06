package cmd

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/loudmumble/burrow/internal/session"
	"github.com/loudmumble/burrow/internal/web"
)

func sendKey(m tuiModel, msg tea.KeyMsg) tuiModel {
	next, _ := m.handleKey(msg)
	return next.(tuiModel)
}

func typeString(m tuiModel, s string) tuiModel {
	for _, r := range s {
		if r == ' ' {
			m = sendKey(m, tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
		} else {
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		}
	}
	return m
}

// TestTUIAllTextInputViews verifies typing, arrows, Home/End, Delete,
// Backspace (0x7f), Ctrl+H (0x08), bracketed paste, Ctrl+U/K, and non-leakage
// of control/function keys across every TUI text input view.
func TestTUIAllTextInputViews(t *testing.T) {
	type viewCase struct {
		name      string
		setup     func() tuiModel
		getVal    func(tuiModel) string
		skipCtrlA bool // TapInput binds ctrl+a to close
		maxLen    int
	}

	cases := []viewCase{
		{
			name: "AddTunnel_Listen",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewAddTunnel, selected: "s1"}
				m.setInputFields([]string{"Listen Address", "Remote Address", "Direction", "Protocol"}, []string{"", "", "remote", "tcp"})
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[0] },
		},
		{
			name: "AddTunnel_Remote",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewAddTunnel, selected: "s1"}
				m.setInputFields([]string{"Listen Address", "Remote Address", "Direction", "Protocol"}, []string{"", "", "remote", "tcp"})
				m.inputCursor = 1
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[1] },
		},
		{
			name: "AddRoute",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewAddRoute, selected: "s1"}
				m.setInputFields([]string{"CIDR"}, []string{""})
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[0] },
		},
		{
			name: "AddListener_Addr",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewAddListener}
				m.setInputFields([]string{"Transport", "Listen Address", "TLS (y/n)"}, []string{"raw", "", "y"})
				m.inputCursor = 1
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[1] },
		},
		{
			name: "TapInput_CIDR",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewTapInput, selected: "s1"}
				m.setInputFields([]string{"TAP IP/CIDR", "Agent Interface"}, []string{"", ""})
				return m
			},
			getVal:    func(m tuiModel) string { return m.inputValues[0] },
			skipCtrlA: true,
		},
		{
			name: "TapInput_Iface",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewTapInput, selected: "s1"}
				m.setInputFields([]string{"TAP IP/CIDR", "Agent Interface"}, []string{"", ""})
				m.inputCursor = 1
				return m
			},
			getVal:    func(m tuiModel) string { return m.inputValues[1] },
			skipCtrlA: true,
		},
		{
			name: "TunInput",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewTunInput, selected: "s1"}
				m.setInputFields([]string{"Route CIDR"}, []string{""})
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[0] },
		},
		{
			name: "ProfileName",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewProfileName, selected: "s1"}
				m.setInputFields([]string{"Profile Name"}, []string{""})
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[0] },
		},
		{
			name: "ScanInput_CIDR",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewScanInput, selected: "s1"}
				m.setInputFields([]string{"CIDR", "Ports"}, []string{"", ""})
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[0] },
		},
		{
			name: "ScanInput_Ports",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewScanInput, selected: "s1"}
				m.setInputFields([]string{"CIDR", "Ports"}, []string{"", ""})
				m.inputCursor = 1
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[1] },
		},
		{
			name: "LabelInput",
			setup: func() tuiModel {
				return tuiModel{view: tuiViewLabelInput, selected: "s1"}
			},
			getVal: func(m tuiModel) string { return m.labelInput },
			maxLen: 16,
		},
		{
			name: "HostNote",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewHostNote, scanHostNoteIP: "10.0.0.1"}
				m.setInputFields([]string{"Note"}, []string{""})
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[0] },
		},
		{
			name: "Exec",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewExec, selected: "s1"}
				m.setInputFields([]string{"Command"}, []string{""})
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[0] },
		},
		{
			name: "Download",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewDownload, selected: "s1"}
				m.setInputFields([]string{"Remote Path"}, []string{""})
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[0] },
		},
		{
			name: "Upload_Local",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewUpload, selected: "s1"}
				m.setInputFields([]string{"Local Path", "Remote Path"}, []string{"", ""})
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[0] },
		},
		{
			name: "Upload_Remote",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewUpload, selected: "s1"}
				m.setInputFields([]string{"Local Path", "Remote Path"}, []string{"", ""})
				m.inputCursor = 1
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[1] },
		},
		{
			name: "Sleep",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewSleep, selected: "s1"}
				m.setInputFields([]string{"Seconds"}, []string{""})
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[0] },
		},
		{
			name: "Upgrade",
			setup: func() tuiModel {
				m := tuiModel{view: tuiViewUpgrade, selected: "s1"}
				m.setInputFields([]string{"Binary Path"}, []string{""})
				return m
			},
			getVal: func(m tuiModel) string { return m.inputValues[0] },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.setup()

			// 1. Type text with digits, punctuation, and space (avoid 'p' for ScanInput_Ports preset shortcut).
			m = typeString(m, "a1:b2 c3")
			if got := tc.getVal(m); got != "a1:b2 c3" {
				t.Fatalf("after typing: got %q, want %q", got, "a1:b2 c3")
			}

			// 2. Backspace (0x7f) deletes '3', Ctrl+H (0x08) deletes 'c'.
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyBackspace})
			if got := tc.getVal(m); got != "a1:b2 c" {
				t.Fatalf("after KeyBackspace: got %q, want %q", got, "a1:b2 c")
			}
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlH})
			if got := tc.getVal(m); got != "a1:b2 " {
				t.Fatalf("after KeyCtrlH: got %q, want %q", got, "a1:b2 ")
			}

			// 3. Left arrow twice -> between 'b' and '2', insert 'X', then Delete removes '2'.
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyLeft})
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyLeft})
			m = typeString(m, "X")
			if got := tc.getVal(m); got != "a1:bX2 " {
				t.Fatalf("after Left+insert: got %q, want %q", got, "a1:bX2 ")
			}
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyDelete})
			if got := tc.getVal(m); got != "a1:bX " {
				t.Fatalf("after KeyDelete: got %q, want %q", got, "a1:bX ")
			}

			// 4. Home -> Delete removes 'a'; End -> Backspace removes trailing space.
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyHome})
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyDelete})
			if got := tc.getVal(m); got != "1:bX " {
				t.Fatalf("after Home+Delete: got %q, want %q", got, "1:bX ")
			}
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyEnd})
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyBackspace})
			if got := tc.getVal(m); got != "1:bX" {
				t.Fatalf("after End+Backspace: got %q, want %q", got, "1:bX")
			}

			// 5. Ctrl+A / Ctrl+E navigation (unless Ctrl+A is bound to close).
			if !tc.skipCtrlA {
				m = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlA})
				m = typeString(m, "!")
				m = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlE})
				m = typeString(m, "?")
				if got := tc.getVal(m); got != "!1:bX?" {
					t.Fatalf("after Ctrl+A/Ctrl+E: got %q, want %q", got, "!1:bX?")
				}
			}

			// 6. Non-text function/paging keys must NEVER leak literal names into the field.
			before := tc.getVal(m)
			for _, kt := range []tea.KeyType{tea.KeyPgUp, tea.KeyPgDown, tea.KeyF1, tea.KeyF5} {
				m = sendKey(m, tea.KeyMsg{Type: kt})
			}
			if got := tc.getVal(m); got != before {
				t.Fatalf("function/paging keys leaked into field: got %q, want %q", got, before)
			}

			// 7. Bracketed paste must insert raw text without surrounding [ ].
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlU}) // clear before cursor
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlK}) // clear after cursor
			if got := tc.getVal(m); got != "" {
				t.Fatalf("after Ctrl+U/Ctrl+K: got %q, want empty", got)
			}
			m = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("10.0.0.1:443"), Paste: true})
			if got := tc.getVal(m); got != "10.0.0.1:443" {
				t.Fatalf("after bracketed paste: got %q, want %q", got, "10.0.0.1:443")
			}
		})
	}
}

func TestTUIEditInputFieldRuneUTF8(t *testing.T) {
	m := tuiModel{view: tuiViewExec, selected: "s1"}
	m.setInputFields([]string{"Command"}, []string{""})

	// Type multi-byte UTF-8 runes, move left by 1 rune, insert, backspace, delete.
	m = typeString(m, "café")
	if got := m.inputValues[0]; got != "café" {
		t.Fatalf("got %q, want %q", got, "café")
	}
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyLeft})
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyDelete})
	if got := m.inputValues[0]; got != "caf" {
		t.Fatalf("after UTF-8 Left+Delete: got %q, want %q", got, "caf")
	}
	m = typeString(m, "日本")
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlH})
	if got := m.inputValues[0]; got != "caf日" {
		t.Fatalf("after UTF-8 Ctrl+H: got %q, want %q", got, "caf日")
	}
	// Up/Down/Tab in single-field Exec must NOT leak "up"/"down"/"tab".
	for _, kt := range []tea.KeyType{tea.KeyUp, tea.KeyDown, tea.KeyTab} {
		m = sendKey(m, tea.KeyMsg{Type: kt})
	}
	if got := m.inputValues[0]; got != "caf日" {
		t.Fatalf("navigation keys leaked into Exec field: got %q, want %q", got, "caf日")
	}
}

func TestTUIDetailViewBackspaceReturnsToSessions(t *testing.T) {
	for _, keyType := range []tea.KeyType{tea.KeyBackspace, tea.KeyCtrlH} {
		m := tuiModel{
			view:        tuiViewSessionDetail,
			selected:    "sess-3",
			selectedIdx: 2,
			sessions: []web.SessionInfo{
				{ID: "sess-1"},
				{ID: "sess-2"},
				{ID: "sess-3"},
			},
		}
		next, _ := m.handleKey(tea.KeyMsg{Type: keyType})
		got := next.(tuiModel)
		if got.view != tuiViewSessions {
			t.Fatalf("detail view after %v: view = %v, want tuiViewSessions", keyType, got.view)
		}
		if got.cursor != 2 {
			t.Fatalf("detail view after %v: cursor = %d, want 2", keyType, got.cursor)
		}
		if got.lastSelected != nil || got.selectedHostname != "" {
			t.Fatalf("detail exit should clear lastSelected and selectedHostname")
		}
	}

	// If sessions shrunk below selectedIdx, cursor must clamp safely.
	m := tuiModel{
		view:        tuiViewSessionDetail,
		selected:    "sess-3",
		selectedIdx: 5,
		sessions:    []web.SessionInfo{{ID: "sess-1"}},
	}
	next, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	got := next.(tuiModel)
	if got.cursor != 0 {
		t.Fatalf("clamped cursor after detail exit = %d, want 0", got.cursor)
	}
}

func TestTUIParseCSISequence(t *testing.T) {
	cases := []struct {
		name     string
		seq      string
		wantOK   bool
		wantType tea.KeyType
		wantAlt  bool
		wantRune rune
	}{
		{"csi-u backspace", "\x1b[127u", true, tea.KeyBackspace, false, 0},
		{"csi-u backspace mod1", "\x1b[127;1u", true, tea.KeyBackspace, false, 0},
		{"csi-u shift+backspace", "\x1b[127;2u", true, tea.KeyBackspace, false, 0},
		{"csi-u alt+backspace", "\x1b[127;3u", true, tea.KeyBackspace, true, 0},
		{"csi-u ctrl+backspace", "\x1b[127;5u", true, tea.KeyBackspace, true, 0},
		{"csi-u BS 8", "\x1b[8u", true, tea.KeyBackspace, false, 0},
		{"csi-u kitty press", "\x1b[127;1:1u", true, tea.KeyBackspace, false, 0},
		{"csi-u kitty repeat", "\x1b[127;1:2u", true, tea.KeyBackspace, false, 0},
		{"csi-u kitty release ignored", "\x1b[127;1:3u", false, 0, false, 0},
		{"csi-u kitty PUA shift ignored", "\x1b[57441u", false, 0, false, 0},
		{"csi-u kitty PUA ctrl ignored", "\x1b[57442;5u", false, 0, false, 0},
		{"csi-u kitty KP_ENTER", "\x1b[57414u", true, tea.KeyEnter, false, 0},
		{"modifyOtherKeys shift+bs", "\x1b[27;2;127~", true, tea.KeyBackspace, false, 0},
		{"modifyOtherKeys ctrl+bs", "\x1b[27;5;127~", true, tea.KeyBackspace, true, 0},
		{"modifyOtherKeys ctrl+h", "\x1b[27;5;8~", true, tea.KeyBackspace, true, 0},
		{"csi-u enter", "\x1b[13u", true, tea.KeyEnter, false, 0},
		{"csi-u shift+tab", "\x1b[9;2u", true, tea.KeyShiftTab, false, 0},
		{"csi-u esc", "\x1b[27u", true, tea.KeyEsc, false, 0},
		{"csi-u space", "\x1b[32u", true, tea.KeySpace, false, 0},
		{"csi-u ctrl+t", "\x1b[116;5u", true, tea.KeyCtrlT, false, 0},
		{"csi-u rune", "\x1b[97;1u", true, tea.KeyRunes, false, 'a'},
		{"csi-u shifted rune", "\x1b[97:65;2u", true, tea.KeyRunes, false, 'A'},
		{"tilde delete mod1", "\x1b[3;1~", true, tea.KeyDelete, false, 0},
		{"tilde delete ctrl", "\x1b[3;5~", true, tea.KeyDelete, false, 0},
		{"tilde delete release ignored", "\x1b[3;1:3~", false, 0, false, 0},
		{"arrow left mod1", "\x1b[1;1D", true, tea.KeyLeft, false, 0},
		{"arrow right ctrl", "\x1b[1;5C", true, tea.KeyCtrlRight, false, 0},
		{"home mod1", "\x1b[1;1H", true, tea.KeyHome, false, 0},
		{"end mod1", "\x1b[1;1F", true, tea.KeyEnd, false, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseCSISequence([]byte(tc.seq))
			if ok != tc.wantOK {
				t.Fatalf("parseCSISequence(%q) ok = %v, want %v (got %+v)", tc.seq, ok, tc.wantOK, got)
			}
			if !ok {
				return
			}
			if got.Type != tc.wantType {
				t.Fatalf("parseCSISequence(%q) Type = %v, want %v", tc.seq, got.Type, tc.wantType)
			}
			if got.Alt != tc.wantAlt {
				t.Fatalf("parseCSISequence(%q) Alt = %v, want %v", tc.seq, got.Alt, tc.wantAlt)
			}
			if tc.wantRune != 0 && (len(got.Runes) != 1 || got.Runes[0] != tc.wantRune) {
				t.Fatalf("parseCSISequence(%q) Runes = %v, want [%q]", tc.seq, got.Runes, tc.wantRune)
			}
		})
	}
}

func TestTUIWordDeleteAndNav(t *testing.T) {
	m := tuiModel{view: tuiViewTunInput, selected: "s1"}
	m.setInputFields([]string{"Route (CIDR)"}, []string{"192.168.10.0/24"})

	// Alt+Backspace deletes "24"
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyBackspace, Alt: true})
	if got := m.inputValues[0]; got != "192.168.10.0/" {
		t.Fatalf("after Alt+Backspace: %q, want %q", got, "192.168.10.0/")
	}
	// Ctrl+W deletes "0/"
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlW})
	if got := m.inputValues[0]; got != "192.168.10." {
		t.Fatalf("after Ctrl+W: %q, want %q", got, "192.168.10.")
	}
	// Ctrl+Left moves before "10."
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlLeft})
	m = typeString(m, "99")
	if got := m.inputValues[0]; got != "192.168.9910." {
		t.Fatalf("after Ctrl+Left + type: %q, want %q", got, "192.168.9910.")
	}
	// Alt+Left jumps back a word; Alt+rune must NOT insert text.
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyLeft, Alt: true})
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'z'}, Alt: true})
	if got := m.inputValues[0]; got != "192.168.9910." {
		t.Fatalf("Alt+rune leaked into field: got %q", got)
	}
}

func TestTUITruncateAndShortID(t *testing.T) {
	// Zero/negative widths must never panic.
	for _, w := range []int{-10, -1, 0} {
		if got := tuiTruncate("hello world", w); got != "" {
			t.Fatalf("tuiTruncate(w=%d) = %q, want empty", w, got)
		}
	}
	if got := tuiTruncate("hello", 2); got != "he" {
		t.Fatalf("tuiTruncate(w=2) = %q, want %q", got, "he")
	}
	// ANSI sequences must be stripped and not corrupted mid-sequence.
	ansi := "\x1b[31mred text here\x1b[0m"
	if got := tuiTruncate(ansi, 8); got != "red t..." {
		t.Fatalf("tuiTruncate(ansi) = %q, want %q", got, "red t...")
	}
	// Multi-byte UTF-8 must remain valid UTF-8.
	utf8Str := "héllo🌍world"
	trunc := tuiTruncate(utf8Str, 7)
	if !utf8.ValidString(trunc) {
		t.Fatalf("tuiTruncate produced invalid UTF-8: %q", trunc)
	}
	// tuiShortID must never panic on short IDs.
	if got := tuiShortID("abc"); got != "abc" {
		t.Fatalf("tuiShortID(abc) = %q, want abc", got)
	}
	if got := tuiShortID("1234567890"); got != "12345678" {
		t.Fatalf("tuiShortID(1234567890) = %q, want 12345678", got)
	}
}

func TestTUIHorizontalScrollTextBox(t *testing.T) {
	longVal := "/very/long/remote/path/with/many/segments/file_0123456789.bin"
	const boxW = 24
	for _, pos := range []int{0, len(longVal) / 2, len(longVal)} {
		box := renderTextBoxValue(longVal, pos, true, boxW)
		lines := strings.Split(box, "\n")
		if len(lines) != 3 {
			t.Fatalf("pos=%d: expected 3 box lines, got %d", pos, len(lines))
		}
		for i, ln := range lines {
			if w := lipgloss.Width(ln); w != boxW+6 {
				t.Fatalf("pos=%d line %d width = %d, want %d (%q)", pos, i, w, boxW+6, ln)
			}
		}
		if pos == 0 && !strings.Contains(lines[1], "▶") {
			t.Fatalf("pos=0 should show ▶ indicator: %q", lines[1])
		}
		if pos == len(longVal) && !strings.Contains(lines[1], "◀") {
			t.Fatalf("pos=end should show ◀ indicator: %q", lines[1])
		}
	}
}

func TestTUITunnelDirectionToggleAndPairing(t *testing.T) {
	m := tuiModel{
		view:       tuiViewAddTunnel,
		returnView: tuiViewSessionDetail,
		selected:   "sess-1",
		width:      120,
		height:     40,
	}
	m.setInputFields([]string{"Listen Address", "Remote Address", "Direction", "Protocol"}, []string{"", "", "remote", "tcp"})
	m.inputCursor = 2

	// Forward cycle: remote -> local -> relay -> remote
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyRight})
	if m.inputValues[2] != "local" {
		t.Fatalf("after Right: got %q, want local", m.inputValues[2])
	}
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyRight})
	if m.inputValues[2] != "relay" {
		t.Fatalf("after 2nd Right: got %q, want relay", m.inputValues[2])
	}
	m = sendKey(m, tea.KeyMsg{Type: tea.KeySpace})
	if m.inputValues[2] != "remote" {
		t.Fatalf("after Space wrap: got %q, want remote", m.inputValues[2])
	}
	// Backward cycle: remote -> relay -> local
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyLeft})
	if m.inputValues[2] != "relay" {
		t.Fatalf("after Left: got %q, want relay", m.inputValues[2])
	}
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyLeft})
	if m.inputValues[2] != "local" {
		t.Fatalf("after 2nd Left: got %q, want local", m.inputValues[2])
	}

	// Render at wide (120) and narrow (60) without panics or misaligned rows.
	for _, w := range []int{120, 80, 60} {
		m.width = w
		var b strings.Builder
		m.viewForm(&b, "Add Tunnel")
		out := b.String()
		if !strings.Contains(out, "Listen Address") || !strings.Contains(out, "Direction") {
			t.Fatalf("width=%d: missing expected tunnel form labels", w)
		}
	}
}

func TestTUIAddListenerPreservesCustomAddrAndYN(t *testing.T) {
	m := tuiModel{
		view:                    tuiViewAddListener,
		returnView:              tuiViewSessions,
		lastListenerDefaultAddr: "0.0.0.0:443",
	}
	m.setInputFields([]string{"Transport", "Listen Address", "TLS (y/n)"}, []string{"ws", "0.0.0.0:443", "y"})

	// While address is still default, pressing 'n' on Field 2 updates default port to :80.
	m.inputCursor = 2
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if m.inputValues[2] != "n" || m.inputValues[1] != "0.0.0.0:80" {
		t.Fatalf("default TLS toggle: tls=%q addr=%q, want n & 0.0.0.0:80", m.inputValues[2], m.inputValues[1])
	}

	// Once user sets a custom address, toggling TLS with 'y' must preserve it.
	m.inputCursor = 1
	m.inputValues[1] = "10.0.0.5:9999"
	m.inputPos[1] = len(m.inputValues[1])
	m.inputCursor = 2
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if m.inputValues[2] != "y" || m.inputValues[1] != "10.0.0.5:9999" {
		t.Fatalf("custom addr wiped on TLS toggle: tls=%q addr=%q", m.inputValues[2], m.inputValues[1])
	}
}

func TestTUIReturnViewAndViewportScroll(t *testing.T) {
	sessions := make([]web.SessionInfo, 25)
	for i := range sessions {
		sessions[i] = web.SessionInfo{ID: "sess-" + string(rune('a'+i)), Hostname: "host"}
	}
	m := tuiModel{
		view:     tuiViewSessions,
		sessions: sessions,
		width:    80,
		height:   24,
		logs:     newLogRing(50),
	}

	// Navigate down past visibleSessionRows via Update() so scrollOffset persists.
	for i := 0; i < 15; i++ {
		next, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
		m = next.(tuiModel)
	}
	if m.cursor != 15 || m.scrollOffset == 0 {
		t.Fatalf("after scrolling down: cursor=%d scrollOffset=%d (expected scrollOffset > 0)", m.cursor, m.scrollOffset)
	}
	// Navigate back up and verify scrollOffset decreases instead of staying stuck.
	prevOffset := m.scrollOffset
	for i := 0; i < 15; i++ {
		next, _ := m.Update(tea.KeyMsg{Type: tea.KeyUp})
		m = next.(tuiModel)
	}
	if m.cursor != 0 || m.scrollOffset != 0 || m.scrollOffset >= prevOffset {
		t.Fatalf("after scrolling up: cursor=%d scrollOffset=%d (prev %d)", m.cursor, m.scrollOffset, prevOffset)
	}

	// Opening Add Tunnel from Sessions and pressing Esc returns to Sessions (not Detail) and clears selected.
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'t'}})
	if m.view != tuiViewAddTunnel || m.returnView != tuiViewSessions {
		t.Fatalf("opened Add Tunnel from sessions: view=%v returnView=%v", m.view, m.returnView)
	}
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.view != tuiViewSessions || m.selected != "" {
		t.Fatalf("after Esc from Add Tunnel: view=%v selected=%q, want sessions & empty", m.view, m.selected)
	}

	// Opening Help from Sessions and closing returns to Sessions.
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if m.view != tuiViewHelp || m.returnView != tuiViewSessions {
		t.Fatalf("opened Help from sessions: view=%v returnView=%v", m.view, m.returnView)
	}
	m = sendKey(m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.view != tuiViewSessions {
		t.Fatalf("after Esc from Help: view=%v, want sessions", m.view)
	}
}

func TestTUISocksPortPickerStatus80ColAndSparkPadding(t *testing.T) {
	m := tuiModel{
		sessions: []web.SessionInfo{
			{ID: "s1", SocksAddr: "127.0.0.1:1080", RsocksAddr: "0.0.0.0:1080"},
			{ID: "s2", SocksAddr: "127.0.0.1:1081"},
		},
		width:         80,
		height:        24,
		statusMsg:     "Copied: AB:CD:EF:01",
		nextChainPort: 1090,
		logs:          newLogRing(20),
		mgr:           session.NewManager(),
		err:           errors.New("chain bind error"),
		view:          tuiViewSocksChain,
	}

	if p := m.pickFreeSocksPort(false); p != 1082 {
		t.Fatalf("pickFreeSocksPort(false) = %d, want 1082", p)
	}
	if p := m.pickFreeSocksPort(true); p != 1081 {
		t.Fatalf("pickFreeSocksPort(true) = %d, want 1081", p)
	}

	// Status message must appear in View() even at 80 cols, and viewSocksChain must render m.err.
	rendered := m.View()
	if !strings.Contains(rendered, "Copied: AB:CD:EF:01") {
		t.Fatalf("statusMsg missing at 80 cols:\n%s", rendered)
	}
	if !strings.Contains(rendered, "chain bind error") {
		t.Fatalf("viewSocksChain missing m.err:\n%s", rendered)
	}

	// tuiChainStartedMsg increments nextChainPort only on success.
	next, _ := m.Update(tuiActionErrMsg{err: errors.New("fail")})
	m = next.(tuiModel)
	if m.nextChainPort != 1090 {
		t.Fatalf("nextChainPort incremented on error: %d", m.nextChainPort)
	}
	next, _ = m.Update(tuiChainStartedMsg{listenAddr: "127.0.0.1:1090", count: 2})
	m = next.(tuiModel)
	if m.nextChainPort != 1091 {
		t.Fatalf("nextChainPort not incremented on success: %d", m.nextChainPort)
	}

	// sparkData.render must pad to exact visual rune width (not byte count).
	var sp sparkData
	sp.push(10)
	sp.push(20)
	if w := lipgloss.Width(sp.render(8)); w != 8 {
		t.Fatalf("sparkData.render(8) visual width = %d, want 8", w)
	}

	// viewDetail must show [DISCONNECTED] when falling back to lastSelected,
	// and active R+SOCKS when only reverse SOCKS5 is active.
	m.view = tuiViewSessionDetail
	m.selected = "dead-sess"
	m.lastSelected = &web.SessionInfo{
		ID:         "dead-sess",
		Hostname:   "web01",
		RsocksAddr: "0.0.0.0:1080",
	}
	detailOut := m.View()
	if !strings.Contains(detailOut, "[DISCONNECTED]") {
		t.Fatalf("expected [DISCONNECTED] indicator in detail view")
	}
	if !strings.Contains(detailOut, "active") {
		t.Fatalf("expected active R+SOCKS indicator when RsocksAddr is set")
	}
}


