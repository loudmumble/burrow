package cmd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/loudmumble/burrow/internal/discovery"
	"github.com/loudmumble/burrow/internal/session"
	"github.com/loudmumble/burrow/internal/transport"
	"github.com/loudmumble/burrow/internal/tun"
	"github.com/loudmumble/burrow/internal/web"
)

// ── Styles ──────────────────────────────────────────────────────────────────

var (
	// Primary palette
	stAccent   = lipgloss.NewStyle().Foreground(lipgloss.Color("205")) // pink
	stGreen    = lipgloss.NewStyle().Foreground(lipgloss.Color("46"))
	stYellow   = lipgloss.NewStyle().Foreground(lipgloss.Color("226"))
	stRed      = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	stDim      = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	stDimmer   = lipgloss.NewStyle().Foreground(lipgloss.Color("237"))
	stWhite    = lipgloss.NewStyle().Foreground(lipgloss.Color("255"))
	stBold     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	stCyan     = lipgloss.NewStyle().Foreground(lipgloss.Color("86"))
	stHeader   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("244"))
	stError    = lipgloss.NewStyle().Foreground(lipgloss.Color("196")).Bold(true)
	stConfirm  = lipgloss.NewStyle().Foreground(lipgloss.Color("226")).Bold(true)
	stFieldCtr = lipgloss.NewStyle().Foreground(lipgloss.Color("244")).Italic(true)
	stFormBdr  = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))

	// Panel borders
	stPanel = lipgloss.NewStyle().
		BorderStyle(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("240"))

	// Status bar
	stStatusBar = lipgloss.NewStyle().
			Background(lipgloss.Color("236")).
			Foreground(lipgloss.Color("252")).
			Padding(0, 1)

	// Selected row
	stSelRow = lipgloss.NewStyle().
			Background(lipgloss.Color("236")).
			Bold(true).
			Foreground(lipgloss.Color("86"))

	// Active tab
	stActiveTab = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205")).Underline(true)
	stInactTab  = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
)

// ── View Modes ──────────────────────────────────────────────────────────────

type tuiViewMode int

const (
	tuiViewSessions tuiViewMode = iota
	tuiViewSessionDetail
	tuiViewAddTunnel
	tuiViewAddRoute
	tuiViewConfirmDelete
	tuiViewExec
	tuiViewDownload
	tuiViewUpload
	tuiViewHelp
	tuiViewExecHistory
	tuiViewConfirmKill
	tuiViewLabelInput
	tuiViewProfileMenu
	tuiViewProfileName
	tuiViewTapInput
	tuiViewTunInput
	tuiViewScanInput
	tuiViewScanResults
	tuiViewHostNote
	tuiViewTopology
	tuiViewSocksChain
	tuiViewSocksChainSelect
	tuiViewSleep
	tuiViewUpgrade
	tuiViewAddListener
)

// ── Scan Presets ────────────────────────────────────────────────────────────

type scanPreset struct {
	Name  string
	Ports string
}

var scanPresets = []scanPreset{
	{"Web (80,443,8080,8443)", "80,443,8080,8443"},
	{"Windows (SMB,RDP,WinRM)", "135,139,445,3389,5985,5986"},
	{"Linux (SSH,DNS,HTTP)", "22,53,80,443"},
	{"Database (MSSQL,MySQL,Postgres)", "1433,3306,5432,6379"},
	{"Full Top 100", "1-100"},
	{"Full Top 1000", "1-1000"},
}

type tuiDetailTab int

const (
	tuiTabTunnels tuiDetailTab = iota
	tuiTabListeners
	tuiTabRoutes
)

// ── Log Ring Buffer ─────────────────────────────────────────────────────────

type logEntry struct {
	ts   time.Time
	text string
}

type logRing struct {
	mu      sync.Mutex
	entries []logEntry
	maxSize int
}

func newLogRing(size int) *logRing {
	return &logRing{entries: make([]logEntry, 0, size), maxSize: size}
}

func (r *logRing) add(text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.entries) >= r.maxSize {
		r.entries = r.entries[1:]
	}
	r.entries = append(r.entries, logEntry{ts: time.Now(), text: text})
}

func (r *logRing) all() []logEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := make([]logEntry, len(r.entries))
	copy(cp, r.entries)
	return cp
}

// ── Rate Tracker (Feature 8: EMA smoothing) ─────────────────────────────────

type rateSnapshot struct {
	prevIn, prevOut int64
	rateIn, rateOut float64 // EMA-smoothed bytes per second
}

// ── Sparkline Data (Feature 10) ─────────────────────────────────────────────

type sparkData struct {
	samples [30]float64
	idx     int
	count   int
}

func (s *sparkData) push(val float64) {
	s.samples[s.idx] = val
	s.idx = (s.idx + 1) % 30
	if s.count < 30 {
		s.count++
	}
}

func (s *sparkData) render(width int) string {
	if s.count == 0 {
		return strings.Repeat(" ", width)
	}
	blocks := []rune("▁▂▃▄▅▆▇█")
	// Find max for scaling
	maxVal := 0.0
	for i := 0; i < s.count; i++ {
		idx := (s.idx - s.count + i + 30) % 30
		if s.samples[idx] > maxVal {
			maxVal = s.samples[idx]
		}
	}
	if maxVal == 0 {
		maxVal = 1
	}

	// Take last 'width' samples
	start := 0
	if s.count > width {
		start = s.count - width
	}
	var sb strings.Builder
	written := 0
	for i := start; i < s.count; i++ {
		idx := (s.idx - s.count + i + 30) % 30
		level := int(s.samples[idx] / maxVal * 7)
		if level > 7 {
			level = 7
		}
		if level < 0 {
			level = 0
		}
		sb.WriteRune(blocks[level])
		written++
	}
	// Pad to width in runes (not UTF-8 bytes)
	for written < width {
		sb.WriteByte(' ')
		written++
	}
	return sb.String()
}

// ── Exec History (Feature 4) ────────────────────────────────────────────────

type execEntry struct {
	ts      time.Time
	command string
	output  string
	err     string
}

// ── Profile Entry (Feature 12) ──────────────────────────────────────────────

type profileEntry struct {
	Direction  string `json:"direction"`
	ListenAddr string `json:"listen_addr"`
	RemoteAddr string `json:"remote_addr"`
	Protocol   string `json:"protocol"`
}

// ── Messages ────────────────────────────────────────────────────────────────

type tuiTickMsg time.Time
type tuiActionDoneMsg string
type tuiChainStartedMsg struct {
	listenAddr string
	count      int
}
type tuiActionErrMsg struct{ err error }
type tuiExecResultMsg struct {
	output  string
	err     error
	command string
}
type tuiDownloadResultMsg struct {
	fileName string
	size     int64
	err      error
}
type tuiUploadResultMsg struct {
	size int64
	err  error
}
type tuiSleepResultMsg struct {
	sessionID string
	seconds   int
	err       error
}
type tuiUpgradeResultMsg struct {
	sessionID string
	size      int
	err       error
}
type tuiEventMsg struct{ event web.Event }

// ── Model ───────────────────────────────────────────────────────────────────

type tuiModel struct {
	mgr         *session.Manager
	listenerMgr web.ListenerProvider

	sessions     []web.SessionInfo
	lastSelected *web.SessionInfo
	tunnels      []web.TunnelInfo
	routes       []web.RouteInfo

	cursor                  int
	scrollOffset            int // Feature 1: viewport scrolling
	view                    tuiViewMode
	returnView              tuiViewMode // originating view to restore on modal/form close
	selected                string      // selected session ID
	selectedIdx             int
	selectedHostname        string // last known hostname of selected session (for reconnect recovery)
	err                     error
	errExpiry               time.Time
	width                   int
	height                  int
	detailTab               tuiDetailTab
	inputFields             []string
	inputCursor             int
	inputValues             []string
	inputPos                []int  // cursor position within each input field
	lastListenerDefaultAddr string // tracks default listen addr in Add Listener form
	statusMsg               string
	statusExpiry            time.Time // Feature 9: auto-clear
	confirmType             string
	confirmID               string
	confirmDetail           string

	// HUD state
	rates        map[string]*rateSnapshot // session ID -> rate
	sparks       map[string]*sparkData    // Feature 10: session ID -> sparkline
	logs         *logRing
	startTime    time.Time
	spinner      spinner.Model
	spinning     bool              // whether a spinner-worthy operation is in progress
	tickCount    int               // used for rate interval calculation
	prevSessions map[string]string // session ID -> hostname from previous tick (for disconnect/reconnect logging)

	// Feature 4: exec history
	execHistory []execEntry
	execScroll  int

	// Feature 12: profiles
	profiles    map[string][]profileEntry
	profileList []string // sorted profile names for display
	profileIdx  int

	// Feature 6: label input
	labelInput string
	labelPos   int

	serverFingerprint string
	serverLogBuf      *tuiLogCapture

	// Scan state
	scanTargets    []*discovery.Target
	scanRunning    bool
	scanCancel     context.CancelFunc
	scanHostNoteIP string // IP being annotated

	scanPresetIdx  int
	logScroll      int // 0 = newest; N = scroll back N lines
	topologyScroll int

	socksChainSessions []string
	socksChainSelected int
	nextChainPort      int

	helpPage     int       // 0-indexed; 3 pages
	lastTickTime time.Time // wall time of previous tick, for accurate rate interval
}

// ── Init ────────────────────────────────────────────────────────────────────

func (m tuiModel) Init() tea.Cmd {
	return tea.Batch(
		tuiTickCmd(),
		m.spinner.Tick,
	)
}

func tuiTickCmd() tea.Cmd {
	return tea.Tick(500*time.Millisecond, func(t time.Time) tea.Msg {
		return tuiTickMsg(t)
	})
}

// setInputFields initializes the form input state. Cursor positions default
// to end-of-field so the user can start typing immediately, or use arrows
// to navigate within pre-filled values.
func (m *tuiModel) setInputFields(fields, values []string) {
	m.inputFields = fields
	m.inputValues = values
	m.inputCursor = 0
	m.inputPos = make([]int, len(values))
	for i, v := range values {
		m.inputPos[i] = len(v) // cursor at end
	}
}

// editTextValue applies a single Bubble Tea key message to a text buffer and
// byte-offset cursor position. Handles Backspace (0x7f and 0x08/Ctrl+H),
// Delete, Left/Right arrows, Home/End (Ctrl+A/Ctrl+E), Ctrl+U/Ctrl+K,
// Space, normal typing, and bracketed paste without leaking control key names
// or corrupting multi-byte UTF-8 runes. If maxLen > 0, caps total rune count.
func editTextValue(val *string, pos *int, msg tea.KeyMsg, allowUnicode bool, maxLen int) bool {
	v := *val
	p := *pos
	if p < 0 {
		p = 0
	}
	if p > len(v) {
		p = len(v)
	}

	deleteBefore := func() {
		if p > 0 {
			_, size := utf8.DecodeLastRuneInString(v[:p])
			*val = v[:p-size] + v[p:]
			*pos = p - size
		}
	}

	isWordSep := func(r rune) bool {
		return r == ' ' || r == '\t' || r == '/' || r == '\\' || r == ':' || r == '.' || r == ',' || r == '-' || r == '_'
	}

	prevWordPos := func() int {
		np := p
		for np > 0 {
			r, size := utf8.DecodeLastRuneInString(v[:np])
			if !isWordSep(r) {
				break
			}
			np -= size
		}
		for np > 0 {
			r, size := utf8.DecodeLastRuneInString(v[:np])
			if isWordSep(r) {
				break
			}
			np -= size
		}
		return np
	}

	nextWordPos := func() int {
		np := p
		for np < len(v) {
			r, size := utf8.DecodeRuneInString(v[np:])
			if !isWordSep(r) {
				break
			}
			np += size
		}
		for np < len(v) {
			r, size := utf8.DecodeRuneInString(v[np:])
			if isWordSep(r) {
				break
			}
			np += size
		}
		return np
	}

	switch msg.Type {
	case tea.KeyLeft, tea.KeyShiftLeft:
		if msg.Alt {
			*pos = prevWordPos()
		} else if p > 0 {
			_, size := utf8.DecodeLastRuneInString(v[:p])
			*pos = p - size
		}
	case tea.KeyRight, tea.KeyShiftRight:
		if msg.Alt {
			*pos = nextWordPos()
		} else if p < len(v) {
			_, size := utf8.DecodeRuneInString(v[p:])
			*pos = p + size
		}
	case tea.KeyCtrlLeft:
		*pos = prevWordPos()
	case tea.KeyCtrlRight:
		*pos = nextWordPos()
	case tea.KeyHome, tea.KeyCtrlA, tea.KeyShiftHome, tea.KeyCtrlHome:
		*pos = 0
	case tea.KeyEnd, tea.KeyCtrlE, tea.KeyShiftEnd, tea.KeyCtrlEnd:
		*pos = len(v)
	case tea.KeyDelete:
		if p < len(v) {
			_, size := utf8.DecodeRuneInString(v[p:])
			*val = v[:p] + v[p+size:]
			*pos = p
		}
	case tea.KeyBackspace, tea.KeyCtrlH:
		if msg.Alt {
			np := prevWordPos()
			*val = v[:np] + v[p:]
			*pos = np
		} else {
			deleteBefore()
		}
	case tea.KeyCtrlW:
		np := prevWordPos()
		*val = v[:np] + v[p:]
		*pos = np
	case tea.KeyCtrlU:
		*val = v[p:]
		*pos = 0
	case tea.KeyCtrlK:
		*val = v[:p]
		*pos = p
	case tea.KeySpace:
		if msg.Alt {
			return false
		}
		if maxLen <= 0 || utf8.RuneCountInString(v) < maxLen {
			*val = v[:p] + " " + v[p:]
			*pos = p + 1
		}
	case tea.KeyRunes:
		if len(msg.Runes) == 1 && (msg.Runes[0] == 0x7f || msg.Runes[0] == 0x08) {
			if msg.Alt {
				np := prevWordPos()
				*val = v[:np] + v[p:]
				*pos = np
			} else {
				deleteBefore()
			}
			return true
		}
		if msg.Alt {
			return false
		}
		inserted := false
		for _, r := range msg.Runes {
			if allowUnicode {
				if r < 32 || r == 127 {
					continue
				}
			} else {
				if r < 32 || r > 126 {
					continue
				}
			}
			if maxLen > 0 && utf8.RuneCountInString(v) >= maxLen {
				break
			}
			s := string(r)
			v = v[:p] + s + v[p:]
			p += len(s)
			inserted = true
		}
		*val = v
		*pos = p
		return inserted
	default:
		return false
	}
	return true
}

// parseUnknownCSIMsg translates Bubble Tea v1's unexported unknownCSISequenceMsg
// (emitted for CSI u / Kitty keyboard protocol, xterm modifyOtherKeys, and
// extended modified arrow/delete sequences) into a standard tea.KeyMsg.
func parseUnknownCSIMsg(msg tea.Msg) (tea.KeyMsg, bool) {
	if msg == nil {
		return tea.KeyMsg{}, false
	}
	rv := reflect.ValueOf(msg)
	if rv.Kind() != reflect.Slice || rv.Type().Elem().Kind() != reflect.Uint8 {
		return tea.KeyMsg{}, false
	}
	if rv.Type().Name() != "unknownCSISequenceMsg" {
		return tea.KeyMsg{}, false
	}
	return parseCSISequence(rv.Bytes())
}

// parseCSISequence decodes CSI u (\x1b[...u), xterm modifyOtherKeys
// (\x1b[27;mod;code~), and modified tilde/arrow CSI sequences into tea.KeyMsg.
func parseCSISequence(b []byte) (tea.KeyMsg, bool) {
	if len(b) < 3 || b[0] != 0x1b || b[1] != '[' {
		return tea.KeyMsg{}, false
	}
	final := b[len(b)-1]
	params := string(b[2 : len(b)-1])

	parseSubInt := func(s string) (int, int) {
		first, second, hasSecond := strings.Cut(s, ":")
		a, _ := strconv.Atoi(first)
		bVal := 0
		if hasSecond {
			// If there is a third sub-param (code:shifted:base), take second only.
			sec, _, _ := strings.Cut(second, ":")
			bVal, _ = strconv.Atoi(sec)
		}
		return a, bVal
	}

	mapCodepoint := func(cp, shiftedCP, mod int) (tea.KeyMsg, bool) {
		if mod < 1 {
			mod = 1
		}
		bits := mod - 1
		shift := bits&1 != 0
		alt := bits&2 != 0
		ctrl := bits&4 != 0

		switch cp {
		case 127, 8:
			return tea.KeyMsg{Type: tea.KeyBackspace, Alt: alt || ctrl}, true
		case 13, 57414: // Enter / Kitty KP_ENTER
			return tea.KeyMsg{Type: tea.KeyEnter, Alt: alt}, true
		case 9:
			if shift {
				return tea.KeyMsg{Type: tea.KeyShiftTab, Alt: alt}, true
			}
			return tea.KeyMsg{Type: tea.KeyTab, Alt: alt}, true
		case 27:
			return tea.KeyMsg{Type: tea.KeyEsc, Alt: alt}, true
		case 32:
			return tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}, Alt: alt}, true
		}

		// Filter Unicode Private Use Area codepoints used by Kitty for standalone
		// modifier/functional keys (e.g. Shift=57441, Ctrl=57442, CapsLock=57358).
		if cp >= 0xE000 && cp <= 0xF8FF {
			return tea.KeyMsg{}, false
		}

		if ctrl {
			lower := cp
			if lower >= 'A' && lower <= 'Z' {
				lower += 'a' - 'A'
			}
			if lower >= 'a' && lower <= 'z' {
				return tea.KeyMsg{Type: tea.KeyType(lower - 'a' + 1), Alt: alt}, true
			}
			return tea.KeyMsg{}, false
		}

		if shift && shiftedCP >= 32 && shiftedCP <= utf8.MaxRune && !(shiftedCP >= 0xE000 && shiftedCP <= 0xF8FF) {
			cp = shiftedCP
		}
		if cp >= 32 && cp <= utf8.MaxRune && utf8.ValidRune(rune(cp)) {
			return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{rune(cp)}, Alt: alt}, true
		}
		return tea.KeyMsg{}, false
	}

	parts := strings.Split(params, ";")
	switch final {
	case 'u':
		// CSI u / Kitty keyboard protocol: code[:shifted[:base]][;mod[:event]]u
		cp, shifted := parseSubInt(parts[0])
		mod := 1
		if len(parts) >= 2 && parts[1] != "" {
			var event int
			mod, event = parseSubInt(parts[1])
			if event == 3 {
				// Ignore Kitty key-release events.
				return tea.KeyMsg{}, false
			}
		}
		return mapCodepoint(cp, shifted, mod)

	case '~':
		// xterm modifyOtherKeys: \x1b[27;mod;code~
		if len(parts) == 3 && parts[0] == "27" {
			mod, event := parseSubInt(parts[1])
			if event == 3 {
				return tea.KeyMsg{}, false
			}
			cp, _ := parseSubInt(parts[2])
			return mapCodepoint(cp, 0, mod)
		}
		// Tilde functional keys: \x1b[num[;mod[:event]]~
		num, _ := parseSubInt(parts[0])
		mod := 1
		if len(parts) >= 2 && parts[1] != "" {
			var event int
			mod, event = parseSubInt(parts[1])
			if event == 3 {
				return tea.KeyMsg{}, false
			}
		}
		alt := mod > 1 && ((mod-1)&2 != 0)
		switch num {
		case 3:
			return tea.KeyMsg{Type: tea.KeyDelete, Alt: alt}, true
		case 1, 7:
			return tea.KeyMsg{Type: tea.KeyHome, Alt: alt}, true
		case 4, 8:
			return tea.KeyMsg{Type: tea.KeyEnd, Alt: alt}, true
		case 2:
			return tea.KeyMsg{Type: tea.KeyInsert, Alt: alt}, true
		case 5:
			return tea.KeyMsg{Type: tea.KeyPgUp, Alt: alt}, true
		case 6:
			return tea.KeyMsg{Type: tea.KeyPgDown, Alt: alt}, true
		}

	case 'A', 'B', 'C', 'D', 'H', 'F', 'Z':
		// Extended arrow/Home/End/ShiftTab (e.g. \x1b[1;1D or Kitty event types \x1b[1;1:1D)
		mod := 1
		if len(parts) >= 2 && parts[1] != "" {
			var event int
			mod, event = parseSubInt(parts[1])
			if event == 3 {
				return tea.KeyMsg{}, false
			}
		}
		bits := 0
		if mod > 1 {
			bits = mod - 1
		}
		alt := bits&2 != 0
		ctrl := bits&4 != 0
		switch final {
		case 'A':
			return tea.KeyMsg{Type: tea.KeyUp, Alt: alt}, true
		case 'B':
			return tea.KeyMsg{Type: tea.KeyDown, Alt: alt}, true
		case 'C':
			if ctrl {
				return tea.KeyMsg{Type: tea.KeyCtrlRight, Alt: alt}, true
			}
			return tea.KeyMsg{Type: tea.KeyRight, Alt: alt}, true
		case 'D':
			if ctrl {
				return tea.KeyMsg{Type: tea.KeyCtrlLeft, Alt: alt}, true
			}
			return tea.KeyMsg{Type: tea.KeyLeft, Alt: alt}, true
		case 'H':
			return tea.KeyMsg{Type: tea.KeyHome, Alt: alt}, true
		case 'F':
			return tea.KeyMsg{Type: tea.KeyEnd, Alt: alt}, true
		case 'Z':
			return tea.KeyMsg{Type: tea.KeyShiftTab, Alt: alt}, true
		}
	}
	return tea.KeyMsg{}, false
}

// editInputField handles arrow-key navigation and ASCII editing (including
// Backspace/Ctrl+H, Delete, Home/End, and paste) for the input field at idx.
func (m *tuiModel) editInputField(idx int, msg tea.KeyMsg) bool {
	if idx < 0 || idx >= len(m.inputValues) {
		return false
	}
	for len(m.inputPos) <= idx {
		m.inputPos = append(m.inputPos, len(m.inputValues[len(m.inputPos)]))
	}
	return editTextValue(&m.inputValues[idx], &m.inputPos[idx], msg, false, 0)
}

// editInputFieldRune handles arrow-key navigation and Unicode rune-aware
// editing (including Backspace/Ctrl+H, Delete, Home/End, and paste) for idx.
func (m *tuiModel) editInputFieldRune(idx int, msg tea.KeyMsg) bool {
	if idx < 0 || idx >= len(m.inputValues) {
		return false
	}
	for len(m.inputPos) <= idx {
		m.inputPos = append(m.inputPos, len(m.inputValues[len(m.inputPos)]))
	}
	return editTextValue(&m.inputValues[idx], &m.inputPos[idx], msg, true, 0)
}

// ── Update ──────────────────────────────────────────────────────────────────

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = min(msg.Width, 200)
		m.height = min(msg.Height, 60)
		m.syncScrollForView()
		return m, nil

	case tea.KeyMsg:
		next, cmd := m.handleKey(msg)
		if nm, ok := next.(tuiModel); ok {
			nm.syncScrollForView()
			return nm, cmd
		}
		return next, cmd

	case tuiTickMsg:
		m.clearExpiredError()
		m.clearExpiredStatus() // Feature 9
		if m.serverLogBuf != nil {
			for _, entry := range m.serverLogBuf.drain() {
				m.logs.add(entry)
			}
		}
		now := time.Time(msg)
		m.refreshData()
		if !m.lastTickTime.IsZero() {
			m.updateRates(now.Sub(m.lastTickTime).Seconds())
		}
		m.lastTickTime = now
		return m, tuiTickCmd()

	case tuiActionDoneMsg:
		m.statusMsg = string(msg)
		m.statusExpiry = time.Now().Add(5 * time.Second)
		m.err = nil
		m.errExpiry = time.Time{}
		m.spinning = false
		m.logs.add(string(msg))
		m.refreshData()
		return m, nil

	case tuiChainStartedMsg:
		m.nextChainPort++
		done := fmt.Sprintf("Chained SOCKS5 started on %s through %d sessions", msg.listenAddr, msg.count)
		m.statusMsg = done
		m.statusExpiry = time.Now().Add(5 * time.Second)
		m.err = nil
		m.errExpiry = time.Time{}
		m.spinning = false
		m.logs.add(done)
		m.refreshData()
		return m, nil

	case tuiActionErrMsg:
		m.err = msg.err
		m.errExpiry = time.Now().Add(10 * time.Second)
		m.statusMsg = ""
		m.spinning = false
		m.logs.add("ERROR: " + msg.err.Error())
		return m, nil

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case tuiExecResultMsg:
		m.spinning = false
		// Feature 4: store in exec history
		entry := execEntry{
			ts:      time.Now(),
			command: msg.command,
		}
		if msg.output != "" {
			entry.output = msg.output
			for _, line := range strings.Split(msg.output, "\n") {
				line = strings.TrimRight(line, "\r")
				if line != "" {
					m.logs.add("  " + stripANSI(line))
				}
			}
		}
		if msg.err != nil {
			entry.err = msg.err.Error()
			m.logs.add("exec error: " + msg.err.Error())
			m.err = msg.err
			m.errExpiry = time.Now().Add(10 * time.Second)
		} else if msg.output == "" {
			m.statusMsg = "Command executed (no output)"
			m.statusExpiry = time.Now().Add(5 * time.Second)
			m.logs.add("exec: (no output)")
		} else {
			m.statusMsg = fmt.Sprintf("Exec done (%d bytes)", len(msg.output))
			m.statusExpiry = time.Now().Add(5 * time.Second)
		}
		// Store in ring buffer (max 50)
		if len(m.execHistory) >= 50 {
			m.execHistory = m.execHistory[1:]
		}
		m.execHistory = append(m.execHistory, entry)
		m.refreshData()
		return m, nil

	case tuiDownloadResultMsg:
		m.spinning = false
		if msg.err != nil {
			m.logs.add("download error: " + msg.err.Error())
			m.err = msg.err
			m.errExpiry = time.Now().Add(10 * time.Second)
		} else {
			m.statusMsg = fmt.Sprintf("Downloaded %s (%s)", msg.fileName, tuiFormatBytes(msg.size))
			m.statusExpiry = time.Now().Add(5 * time.Second)
			m.logs.add(fmt.Sprintf("download: %s (%s)", msg.fileName, tuiFormatBytes(msg.size)))
		}
		m.refreshData()
		return m, nil

	case tuiUploadResultMsg:
		m.spinning = false
		if msg.err != nil {
			m.logs.add("upload error: " + msg.err.Error())
			m.err = msg.err
			m.errExpiry = time.Now().Add(10 * time.Second)
		} else {
			m.statusMsg = fmt.Sprintf("Uploaded (%s)", tuiFormatBytes(msg.size))
			m.statusExpiry = time.Now().Add(5 * time.Second)
			m.logs.add(fmt.Sprintf("upload: %s written", tuiFormatBytes(msg.size)))
		}
		m.refreshData()
		return m, nil

	case tuiSleepResultMsg:
		m.spinning = false
		sid := msg.sessionID
		if sid == "" {
			sid = m.selected
		}
		if msg.err != nil {
			m.logs.add("sleep error: " + msg.err.Error())
			m.err = msg.err
			m.errExpiry = time.Now().Add(10 * time.Second)
		} else {
			m.statusMsg = fmt.Sprintf("Sleep %ds sent to %s", msg.seconds, tuiTruncate(sid, 12))
			m.statusExpiry = time.Now().Add(5 * time.Second)
			m.logs.add(fmt.Sprintf("sleep: %ds sent to %s", msg.seconds, tuiTruncate(sid, 12)))
		}
		m.refreshData()
		return m, nil

	case tuiUpgradeResultMsg:
		m.spinning = false
		sid := msg.sessionID
		if sid == "" {
			sid = m.selected
		}
		if msg.err != nil {
			m.logs.add("upgrade error: " + msg.err.Error())
			m.err = msg.err
			m.errExpiry = time.Now().Add(10 * time.Second)
		} else {
			m.statusMsg = fmt.Sprintf("Upgrade sent (%s)", tuiFormatBytes(int64(msg.size)))
			m.statusExpiry = time.Now().Add(5 * time.Second)
			m.logs.add(fmt.Sprintf("upgrade: %s sent to %s", tuiFormatBytes(int64(msg.size)), tuiTruncate(sid, 12)))
		}
		m.refreshData()
		return m, nil

	case tuiScanDoneMsg:
		m.scanRunning = false
		m.spinning = false
		if msg.err != nil {
			if errors.Is(msg.err, context.Canceled) {
				m.logs.add("scan canceled")
			} else {
				m.err = msg.err
				m.errExpiry = time.Now().Add(10 * time.Second)
				m.logs.add("scan error: " + msg.err.Error())
			}
		} else {
			m.scanTargets = msg.targets
			count := len(msg.targets)
			suggestions := m.mgr.SuggestRoutes(m.selected)
			if len(suggestions) > 0 {
				m.statusMsg = fmt.Sprintf("Scan complete — %d hosts found. Routes suggested: %s", count, strings.Join(suggestions, ", "))
			} else {
				m.statusMsg = fmt.Sprintf("Scan complete — %d hosts found", count)
			}
			m.statusExpiry = time.Now().Add(8 * time.Second)
			m.logs.add(fmt.Sprintf("scan: %d hosts discovered", count))
		}
		m.syncScrollForView()
		return m, nil

	case tuiEventMsg:
		// Feature 2: instant refresh on EventBus events
		m.refreshData()
		return m, nil

	default:
		if keyMsg, ok := parseUnknownCSIMsg(msg); ok {
			next, cmd := m.handleKey(keyMsg)
			if nm, ok := next.(tuiModel); ok {
				nm.syncScrollForView()
				return nm, cmd
			}
			return next, cmd
		}
	}

	return m, nil
}

func (m *tuiModel) refreshData() {
	prevIDs := m.prevSessions

	m.sessions = m.mgr.ListSessions()
	sort.SliceStable(m.sessions, func(i, j int) bool {
		ti, _ := time.Parse(time.RFC3339, m.sessions[i].CreatedAt)
		tj, _ := time.Parse(time.RFC3339, m.sessions[j].CreatedAt)
		if ti.Equal(tj) {
			return m.sessions[i].ID < m.sessions[j].ID
		}
		return ti.Before(tj)
	})

	curIDs := make(map[string]string, len(m.sessions))
	for _, s := range m.sessions {
		curIDs[s.ID] = s.Hostname
	}

	if prevIDs != nil {
		ts := time.Now().Format("15:04:05")
		for id, hostname := range prevIDs {
			if _, ok := curIDs[id]; !ok {
				m.logs.add(fmt.Sprintf("[%s] Session %s disconnected (%s)", ts, tuiShortID(id), hostname))
			}
		}
		for id, hostname := range curIDs {
			if _, ok := prevIDs[id]; !ok {
				reconnect := false
				for _, prevHost := range prevIDs {
					if prevHost == hostname {
						reconnect = true
						break
					}
				}
				if reconnect {
					m.logs.add(fmt.Sprintf("[%s] Session %s reconnected (%s)", ts, tuiShortID(id), hostname))
				} else {
					m.logs.add(fmt.Sprintf("[%s] Session %s connected (%s)", ts, tuiShortID(id), hostname))
				}
			}
		}
	}

	if m.view == tuiViewSessions {
		if len(m.sessions) == 0 {
			m.cursor = 0
		} else if m.cursor >= len(m.sessions) {
			m.cursor = len(m.sessions) - 1
		}
	}

	// Reconnect recovery: if selected session disappeared (agent reconnected
	// with a new ID), re-select by hostname across detail view and all session subforms.
	if m.selected != "" {
		found := false
		for i, s := range m.sessions {
			if s.ID == m.selected {
				m.selectedIdx = i
				found = true
				break
			}
		}
		if !found && m.selectedHostname != "" {
			for i, s := range m.sessions {
				if s.Hostname == m.selectedHostname {
					m.selected = s.ID
					m.selectedIdx = i
					found = true
					break
				}
			}
		}
	}

	// Track hostname for reconnection recovery and cache last-known session data.
	if m.selected != "" {
		for _, s := range m.sessions {
			if s.ID == m.selected {
				m.selectedHostname = s.Hostname
				cached := s
				m.lastSelected = &cached
				break
			}
		}
	}

	if m.view == tuiViewSessionDetail && m.selected != "" {
		m.tunnels = m.mgr.GetTunnels(m.selected)
		sort.SliceStable(m.tunnels, func(i, j int) bool {
			return m.tunnels[i].ID < m.tunnels[j].ID
		})
		m.routes = m.mgr.GetRoutes(m.selected)
		sort.SliceStable(m.routes, func(i, j int) bool {
			return m.routes[i].CIDR < m.routes[j].CIDR
		})
		if m.detailTab == tuiTabTunnels {
			if len(m.tunnels) == 0 {
				m.cursor = 0
			} else if m.cursor >= len(m.tunnels) {
				m.cursor = len(m.tunnels) - 1
			}
		}
		if m.detailTab == tuiTabRoutes {
			if len(m.routes) == 0 {
				m.cursor = 0
			} else if m.cursor >= len(m.routes) {
				m.cursor = len(m.routes) - 1
			}
		}
		if m.detailTab == tuiTabListeners && m.listenerMgr != nil {
			ls := m.listenerMgr.ListListeners()
			if len(ls) == 0 {
				m.cursor = 0
			} else if m.cursor >= len(ls) {
				m.cursor = len(ls) - 1
			}
		}
	}

	if m.view == tuiViewSocksChainSelect {
		if len(m.sessions) == 0 {
			m.cursor = 0
		} else if m.cursor >= len(m.sessions) {
			m.cursor = len(m.sessions) - 1
		}
	}

	m.prevSessions = curIDs
	m.syncScrollForView()
}

// updateRates recalculates per-session byte rates using the actual elapsed time
// since the previous tick. Called only from the tick handler so the interval is
// always accurate; non-tick refreshData calls do not update rates.
func (m *tuiModel) updateRates(interval float64) {
	if interval <= 0 {
		return
	}
	const emaAlpha = 0.5
	for _, s := range m.sessions {
		r, ok := m.rates[s.ID]
		if !ok {
			r = &rateSnapshot{}
			m.rates[s.ID] = r
		}
		deltaIn := s.BytesIn - r.prevIn
		deltaOut := s.BytesOut - r.prevOut
		if deltaIn < 0 {
			deltaIn = 0
		}
		if deltaOut < 0 {
			deltaOut = 0
		}
		instantIn := float64(deltaIn) / interval
		instantOut := float64(deltaOut) / interval
		if r.prevIn == 0 && r.prevOut == 0 {
			r.rateIn = instantIn
			r.rateOut = instantOut
		} else {
			r.rateIn = (1-emaAlpha)*r.rateIn + emaAlpha*instantIn
			r.rateOut = (1-emaAlpha)*r.rateOut + emaAlpha*instantOut
		}
		r.prevIn = s.BytesIn
		r.prevOut = s.BytesOut

		sp, ok := m.sparks[s.ID]
		if !ok {
			sp = &sparkData{}
			m.sparks[s.ID] = sp
		}
		sp.push(r.rateIn + r.rateOut)
	}
	for id := range m.rates {
		found := false
		for _, s := range m.sessions {
			if s.ID == id {
				found = true
				break
			}
		}
		if !found {
			delete(m.rates, id)
			delete(m.sparks, id)
		}
	}
}

func (m *tuiModel) clearExpiredError() {
	if m.err != nil && !m.errExpiry.IsZero() && time.Now().After(m.errExpiry) {
		m.err = nil
		m.errExpiry = time.Time{}
	}
}

// Feature 9: auto-clear status message
func (m *tuiModel) clearExpiredStatus() {
	if m.statusMsg != "" && !m.statusExpiry.IsZero() && time.Now().After(m.statusExpiry) {
		// Don't auto-clear persistent warnings (start with "!")
		if !strings.HasPrefix(m.statusMsg, "!") {
			m.statusMsg = ""
			m.statusExpiry = time.Time{}
		}
	}
}

// ── Visible Rows Calculation (Feature 1) ────────────────────────────────────

// visibleSessionRows returns how many session rows fit in the terminal
// considering banner (3) + header (2) + log panel (5) + help bar (1) + status bar (2) + error/status (1)
func (m tuiModel) visibleSessionRows() int {
	overhead := 16 // banner(3) + err(1) + hdr(2) + log(6) + status_msg(1) + help(2) + status_bar(2)
	rows := m.height - overhead
	if rows < 3 {
		rows = 3
	}
	return rows
}

// visibleDetailRows for tunnels/routes list in detail view
func (m tuiModel) visibleDetailRows() int {
	overhead := 20 // compact_banner(1) + nl(1) + info(4) + nl(1) + tabs(2) + hdr(1) + err/status(2) + log(5) + help(2) + status_bar(1)
	rows := m.height - overhead
	if rows < 3 {
		rows = 3
	}
	return rows
}

func (m tuiModel) visibleModalRows() int {
	rows := m.height - 12
	if rows < 3 {
		rows = 3
	}
	return rows
}

// ensureCursorVisible adjusts scrollOffset so cursor is always in the visible window
func (m *tuiModel) ensureCursorVisible(totalItems, visRows int) {
	if m.cursor < 0 {
		m.cursor = 0
	}
	if totalItems > 0 && m.cursor >= totalItems {
		m.cursor = totalItems - 1
	}
	if m.cursor < m.scrollOffset {
		m.scrollOffset = m.cursor
	}
	if m.cursor >= m.scrollOffset+visRows {
		m.scrollOffset = m.cursor - visRows + 1
	}
	if m.scrollOffset < 0 {
		m.scrollOffset = 0
	}
	maxOffset := totalItems - visRows
	if maxOffset < 0 {
		maxOffset = 0
	}
	if m.scrollOffset > maxOffset {
		m.scrollOffset = maxOffset
	}
}

// syncScrollForView keeps m.scrollOffset synchronized with m.cursor inside Update()
// so View() stays pure read-only and never discards scroll mutations.
func (m *tuiModel) syncScrollForView() {
	switch m.view {
	case tuiViewSessions:
		m.ensureCursorVisible(len(m.sessions), m.visibleSessionRows())
	case tuiViewSessionDetail:
		vis := m.visibleDetailRows()
		switch m.detailTab {
		case tuiTabTunnels:
			m.ensureCursorVisible(len(m.tunnels), vis)
		case tuiTabRoutes:
			m.ensureCursorVisible(len(m.routes), vis)
		case tuiTabListeners:
			if m.listenerMgr != nil {
				m.ensureCursorVisible(len(m.listenerMgr.ListListeners()), vis)
			}
		}
	case tuiViewExecHistory:
		if len(m.execHistory) == 0 {
			m.cursor = 0
			m.scrollOffset = 0
		} else {
			m.ensureCursorVisible(len(m.execHistory), m.visibleModalRows())
		}
	case tuiViewScanResults:
		m.ensureCursorVisible(len(m.scanTargets), m.visibleModalRows())
	case tuiViewProfileMenu:
		if len(m.profileList) == 0 {
			m.profileIdx = 0
			m.scrollOffset = 0
		} else {
			if m.profileIdx < 0 {
				m.profileIdx = 0
			}
			if m.profileIdx >= len(m.profileList) {
				m.profileIdx = len(m.profileList) - 1
			}
			saved := m.cursor
			m.cursor = m.profileIdx
			m.ensureCursorVisible(len(m.profileList), m.visibleModalRows())
			m.cursor = saved
		}
	case tuiViewSocksChain:
		m.ensureCursorVisible(len(m.socksChainSessions), m.visibleModalRows())
	case tuiViewSocksChainSelect:
		m.ensureCursorVisible(len(m.sessions), m.visibleModalRows())
	}
}

// ── Key Handlers ────────────────────────────────────────────────────────────

func (m tuiModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "ctrl+c" {
		return m, tea.Quit
	}
	switch m.view {
	case tuiViewSessions:
		return m.handleSessionsKey(msg)
	case tuiViewSessionDetail:
		return m.handleDetailKey(msg)
	case tuiViewTapInput:
		return m.handleTapInputKey(msg)
	case tuiViewTunInput:
		return m.handleTunInputKey(msg)
	case tuiViewAddTunnel:
		return m.handleFormKey(msg, true)
	case tuiViewAddRoute:
		return m.handleFormKey(msg, false)
	case tuiViewConfirmDelete:
		return m.handleConfirmKey(msg)
	case tuiViewExec:
		return m.handleExecKey(msg)
	case tuiViewDownload:
		return m.handleDownloadKey(msg)
	case tuiViewUpload:
		return m.handleUploadKey(msg)
	case tuiViewHelp:
		return m.handleHelpKey(msg)
	case tuiViewExecHistory:
		return m.handleExecHistoryKey(msg)
	case tuiViewConfirmKill:
		return m.handleConfirmKillKey(msg)
	case tuiViewLabelInput:
		return m.handleLabelInputKey(msg)
	case tuiViewProfileMenu:
		return m.handleProfileMenuKey(msg)
	case tuiViewProfileName:
		return m.handleProfileNameKey(msg)
	case tuiViewScanInput:
		return m.handleScanInputKey(msg)
	case tuiViewScanResults:
		return m.handleScanResultsKey(msg)
	case tuiViewHostNote:
		return m.handleHostNoteKey(msg)
	case tuiViewTopology:
		switch msg.String() {
		case "esc", "q", "T":
			m.topologyScroll = 0
			m.view = m.returnView
		case "down", "j":
			m.topologyScroll++
		case "up", "k":
			if m.topologyScroll > 0 {
				m.topologyScroll--
			}
		case "g":
			m.topologyScroll = 0
		}
		return m, nil
	case tuiViewSocksChain:
		return m.handleSocksChainKey(msg)
	case tuiViewSocksChainSelect:
		return m.handleSocksChainSelectKey(msg)
	case tuiViewSleep:
		return m.handleSleepKey(msg)
	case tuiViewUpgrade:
		return m.handleUpgradeKey(msg)
	case tuiViewAddListener:
		return m.handleAddListenerKey(msg)
	}
	return m, nil
}

func (m tuiModel) maxLogScroll() int {
	n := len(m.logs.all())
	if n <= 4 {
		return 0
	}
	return n - 4
}

// pickFreeSocksPort picks the first unused port in [1080, 1199] across active
// sessions (for server-side SOCKS5 or agent-side Reverse SOCKS5) to avoid
// collisions after session disconnects/index shifts.
func (m tuiModel) pickFreeSocksPort(reverse bool) int {
	used := make(map[int]bool)
	for _, s := range m.sessions {
		addr := s.SocksAddr
		if reverse {
			addr = s.RsocksAddr
		}
		if addr == "" {
			continue
		}
		if _, portStr, err := net.SplitHostPort(addr); err == nil {
			if p, err := strconv.Atoi(portStr); err == nil {
				used[p] = true
			}
		}
	}
	for p := 1080; p < 1200; p++ {
		if !used[p] {
			return p
		}
	}
	return 1080 + (m.selectedIdx % 20)
}

func (m *tuiModel) restoreReturnView() {
	target := m.returnView
	m.view = target
	if target == tuiViewSessions {
		m.selected = ""
		m.lastSelected = nil
		m.selectedHostname = ""
		m.tunnels = nil
		m.routes = nil
		if len(m.sessions) == 0 {
			m.cursor = 0
		} else if m.selectedIdx >= 0 && m.selectedIdx < len(m.sessions) {
			m.cursor = m.selectedIdx
		} else if m.cursor >= len(m.sessions) {
			m.cursor = len(m.sessions) - 1
		}
		m.scrollOffset = 0
	} else {
		m.cursor = 0
		m.scrollOffset = 0
	}
}

func (m tuiModel) handleSessionsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+q":
		return m, tea.Quit
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < len(m.sessions)-1 {
			m.cursor++
		}
	case "enter":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.view = tuiViewSessionDetail
			m.cursor = 0
			m.scrollOffset = 0
			m.detailTab = tuiTabTunnels
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
			m.refreshData()
		}
	case "ctrl+t":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			s := m.sessions[m.cursor]
			if s.TunActive {
				m.statusMsg = fmt.Sprintf("Stopping TUN on %s...", tuiTruncate(s.ID, 12))
				m.spinning = true
				return m, m.doToggleTUN(s.ID, true)
			}
			m.selected = s.ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.view = tuiViewTunInput
			m.setInputFields([]string{"Route (CIDR)"}, suggestTUNDefaults(s.IPs))
			return m, nil
		}
	case "ctrl+a":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			s := m.sessions[m.cursor]
			if m.mgr.IsTapActive(s.ID) {
				m.statusMsg = fmt.Sprintf("Stopping TAP on %s...", tuiTruncate(s.ID, 12))
				m.spinning = true
				return m, m.doToggleTAP(s.ID, true)
			}
			m.selected = s.ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.view = tuiViewTapInput
			m.setInputFields([]string{"TAP IP (CIDR)", "Agent Interface (blank=auto)"}, []string{suggestTAPDefaults(s.IPs), ""})
			return m, nil
		}
	case "ctrl+s":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			s := m.sessions[m.cursor]
			if s.SocksAddr != "" {
				m.statusMsg = "Stopping SOCKS5..."
				m.spinning = true
				return m, m.doToggleSOCKS5(s.ID, true, 0)
			}
			port := m.pickFreeSocksPort(false)
			m.statusMsg = fmt.Sprintf("Starting SOCKS5 on 127.0.0.1:%d...", port)
			m.spinning = true
			return m, m.doToggleSOCKS5(s.ID, false, port)
		}
	case "ctrl+r":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			s := m.sessions[m.cursor]
			if s.RsocksAddr != "" {
				m.statusMsg = fmt.Sprintf("Stopping reverse SOCKS5 on %s...", tuiTruncate(s.ID, 12))
				m.spinning = true
				return m, m.doToggleReverseSOCKS5(s.ID, true, 0)
			}
			port := m.pickFreeSocksPort(true)
			m.statusMsg = fmt.Sprintf("Starting reverse SOCKS5 on agent 127.0.0.1:%d...", port)
			m.spinning = true
			return m, m.doToggleReverseSOCKS5(s.ID, false, port)
		}
	case "end":
		if len(m.sessions) > 0 {
			m.cursor = len(m.sessions) - 1
		}
	case "home":
		m.cursor = 0
		m.scrollOffset = 0
	case "G":
		if m.logScroll > 0 {
			m.logScroll--
		}
	case "g":
		if maxScroll := m.maxLogScroll(); m.logScroll < maxScroll {
			m.logScroll++
		}
	case "?":
		m.returnView = tuiViewSessions
		m.view = tuiViewHelp

	// t/r: add tunnel/route for hovered session
	case "t":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.view = tuiViewAddTunnel
			m.setInputFields([]string{"Listen Address", "Remote Address", "Direction", "Protocol"}, []string{"", "", "remote", "tcp"})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}
	case "r":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.view = tuiViewAddRoute
			m.setInputFields([]string{"CIDR (e.g. 10.0.0.0/24)"}, []string{""})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}

	// ctrl+k: kill agent (permanent) for hovered session
	case "ctrl+k":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.view = tuiViewConfirmKill
		}

	// w/p: download/upload for hovered session
	case "w":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.view = tuiViewDownload
			m.setInputFields([]string{"Remote Path"}, []string{""})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}
	case "p":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.view = tuiViewUpload
			m.setInputFields([]string{"Local Path", "Remote Path"}, []string{"", ""})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}

	// x: exec for hovered session
	case "x":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.view = tuiViewExec
			m.setInputFields([]string{"Command"}, []string{""})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}

	// n/N: scan/scan-results for hovered session
	case "n":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.view = tuiViewScanInput
			m.scanPresetIdx = 0
			m.setInputFields([]string{"CIDR (e.g. 10.0.0.0/24)", "Ports (default: top 20)"}, []string{"", scanPresets[0].Ports})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}
	case "N":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.scanTargets = m.mgr.GetScanResults(m.selected)
			m.cursor = 0
			m.scrollOffset = 0
			m.view = tuiViewScanResults
		}

	// P: tunnel profiles for hovered session
	case "P":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			if m.mgr != nil {
				m.tunnels = m.mgr.GetTunnels(m.selected)
			}
			m.profileList = m.sortedProfileNames()
			m.profileIdx = 0
			m.scrollOffset = 0
			m.view = tuiViewProfileMenu
		}

	// y: copy session ID
	case "y":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			sid := m.sessions[m.cursor].ID
			m.oscCopy(sid)
			m.statusMsg = fmt.Sprintf("Copied session: %s", tuiTruncate(sid, 12))
			m.statusExpiry = time.Now().Add(3 * time.Second)
		}

	// F: copy server fingerprint
	case "F":
		if m.serverFingerprint != "" {
			short := tuiShortFingerprint(m.serverFingerprint, 4)
			m.oscCopy(short)
			m.statusMsg = fmt.Sprintf("Copied: %s", short)
			m.statusExpiry = time.Now().Add(3 * time.Second)
		}

	// l: add transport listener
	case "l":
		m.returnView = tuiViewSessions
		m.view = tuiViewAddListener
		t := tuiDefaultTransport()
		tls := tuiDefaultTLS(m.listenerMgr)
		defAddr := tuiListenerDefaultAddr(t, tls == "y")
		m.lastListenerDefaultAddr = defAddr
		m.setInputFields([]string{"Transport", "Listen Address", "TLS (y/n)"}, []string{t, defAddr, tls})
		m.statusMsg = ""
		m.err = nil
		m.errExpiry = time.Time{}

	// L: set session label (shift+L)
	case "L":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.labelInput = m.mgr.GetLabel(m.selected)
			m.labelPos = len(m.labelInput)
			m.view = tuiViewLabelInput
		}

	// Feature 13: engagement export
	case "E":
		return m, m.doExport()

	// Network topology map
	case "T":
		m.returnView = tuiViewSessions
		m.topologyScroll = 0
		m.view = tuiViewTopology

	// S/U: sleep/upgrade (kept functional, not shown in primary bar)
	case "S":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.view = tuiViewSleep
			m.setInputFields([]string{"Seconds"}, []string{"30"})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}
	case "U":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			m.selected = m.sessions[m.cursor].ID
			m.selectedIdx = m.cursor
			m.returnView = tuiViewSessions
			m.view = tuiViewUpgrade
			m.setInputFields([]string{"Binary path"}, []string{""})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}
	}
	return m, nil
}

func (m tuiModel) handleDetailKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+q":
		return m, tea.Quit
	case "T":
		m.returnView = tuiViewSessionDetail
		m.topologyScroll = 0
		m.view = tuiViewTopology
		return m, nil
	case "q", "esc", "backspace", "ctrl+h":
		m.view = tuiViewSessions
		if len(m.sessions) == 0 {
			m.cursor = 0
		} else if m.selectedIdx >= 0 && m.selectedIdx < len(m.sessions) {
			m.cursor = m.selectedIdx
		} else {
			m.cursor = len(m.sessions) - 1
		}
		m.scrollOffset = 0
		m.selected = ""
		m.lastSelected = nil
		m.selectedHostname = ""
		m.tunnels = nil
		m.routes = nil
		m.statusMsg = ""
		m.err = nil
		m.errExpiry = time.Time{}
	case "tab":
		switch m.detailTab {
		case tuiTabTunnels:
			m.detailTab = tuiTabListeners
		case tuiTabListeners:
			m.detailTab = tuiTabRoutes
		default:
			m.detailTab = tuiTabTunnels
		}
		m.cursor = 0
		m.scrollOffset = 0
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		maxIdx := m.detailLen() - 1
		if m.cursor < maxIdx {
			m.cursor++
		}
	case "end":
		maxIdx := m.detailLen() - 1
		if maxIdx >= 0 {
			m.cursor = maxIdx
		}
	case "home":
		m.cursor = 0
		m.scrollOffset = 0
	case "G":
		if m.logScroll > 0 {
			m.logScroll--
		}
	case "g":
		if maxScroll := m.maxLogScroll(); m.logScroll < maxScroll {
			m.logScroll++
		}
	case "?":
		m.returnView = tuiViewSessionDetail
		m.view = tuiViewHelp
	case "t":
		m.returnView = tuiViewSessionDetail
		m.view = tuiViewAddTunnel
		m.setInputFields([]string{"Listen Address", "Remote Address", "Direction", "Protocol"}, []string{"", "", "remote", "tcp"})
		m.statusMsg = ""
		m.err = nil
		m.errExpiry = time.Time{}
	case "r":
		m.returnView = tuiViewSessionDetail
		m.view = tuiViewAddRoute
		m.setInputFields([]string{"CIDR (e.g. 10.0.0.0/24)"}, []string{""})
		m.statusMsg = ""
		m.err = nil
		m.errExpiry = time.Time{}
	case "l":
		m.returnView = tuiViewSessionDetail
		m.view = tuiViewAddListener
		t := tuiDefaultTransport()
		tls := tuiDefaultTLS(m.listenerMgr)
		defAddr := tuiListenerDefaultAddr(t, tls == "y")
		m.lastListenerDefaultAddr = defAddr
		m.setInputFields([]string{"Transport", "Listen Address", "TLS (y/n)"}, []string{t, defAddr, tls})
		m.statusMsg = ""
		m.err = nil
		m.errExpiry = time.Time{}
	case "ctrl+d":
		return m.handleDelete()
	case "u":
		if m.detailTab == tuiTabTunnels && m.cursor < len(m.tunnels) {
			t := m.tunnels[m.cursor]
			if t.Pending {
				m.statusMsg = "Tunnel is pending — waiting for agent"
				m.statusExpiry = time.Now().Add(3 * time.Second)
			} else if !t.Active {
				m.statusMsg = fmt.Sprintf("Starting tunnel %s...", tuiTruncate(t.ID, 12))
				m.spinning = true
				return m, m.doStartTunnel(m.selected, t.ID)
			} else {
				m.statusMsg = "Tunnel already active"
				m.statusExpiry = time.Now().Add(3 * time.Second)
			}
		}
	case "ctrl+n":
		if m.detailTab == tuiTabTunnels && m.cursor < len(m.tunnels) {
			t := m.tunnels[m.cursor]
			if t.Active || t.Pending {
				m.statusMsg = fmt.Sprintf("Stopping tunnel %s...", tuiTruncate(t.ID, 12))
				m.spinning = true
				return m, m.doStopTunnel(m.selected, t.ID)
			}
			m.statusMsg = "Tunnel already stopped"
			m.statusExpiry = time.Now().Add(3 * time.Second)
		}
	case "ctrl+s":
		if m.selected != "" {
			if m.mgr.IsSOCKS5Active(m.selected) {
				m.statusMsg = "Stopping SOCKS5..."
				m.spinning = true
				return m, m.doToggleSOCKS5(m.selected, true, 0)
			}
			port := m.pickFreeSocksPort(false)
			m.statusMsg = fmt.Sprintf("Starting SOCKS5 on 127.0.0.1:%d...", port)
			m.spinning = true
			return m, m.doToggleSOCKS5(m.selected, false, port)
		}
	case "ctrl+r":
		if m.selected != "" {
			if m.mgr.IsReverseSOCKS5Active(m.selected) {
				m.statusMsg = "Stopping reverse SOCKS5..."
				m.spinning = true
				return m, m.doToggleReverseSOCKS5(m.selected, true, 0)
			}
			port := m.pickFreeSocksPort(true)
			m.statusMsg = fmt.Sprintf("Starting reverse SOCKS5 on agent 127.0.0.1:%d...", port)
			m.spinning = true
			return m, m.doToggleReverseSOCKS5(m.selected, false, port)
		}
	case "ctrl+t":
		if m.selected != "" {
			var active bool
			var ips []string
			for _, s := range m.sessions {
				if s.ID == m.selected {
					active = s.TunActive
					ips = s.IPs
					break
				}
			}
			if active {
				m.statusMsg = fmt.Sprintf("Stopping TUN on %s...", tuiTruncate(m.selected, 12))
				m.spinning = true
				return m, m.doToggleTUN(m.selected, true)
			}
			m.returnView = tuiViewSessionDetail
			m.view = tuiViewTunInput
			m.setInputFields([]string{"Route (CIDR)"}, suggestTUNDefaults(ips))
			return m, nil
		}
	case "ctrl+a":
		if m.selected != "" {
			active := m.mgr.IsTapActive(m.selected)
			if active {
				m.statusMsg = fmt.Sprintf("Stopping TAP on %s...", tuiTruncate(m.selected, 12))
				m.spinning = true
				return m, m.doToggleTAP(m.selected, true)
			}
			var ips []string
			for _, s := range m.sessions {
				if s.ID == m.selected {
					ips = s.IPs
					break
				}
			}
			m.returnView = tuiViewSessionDetail
			m.view = tuiViewTapInput
			m.setInputFields([]string{"TAP IP (CIDR)", "Agent Interface (blank=auto)"}, []string{suggestTAPDefaults(ips), ""})
			return m, nil
		}
	case "x":
		if m.selected != "" {
			m.returnView = tuiViewSessionDetail
			m.view = tuiViewExec
			m.setInputFields([]string{"Command"}, []string{""})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}
	case "w":
		if m.selected != "" {
			m.returnView = tuiViewSessionDetail
			m.view = tuiViewDownload
			m.setInputFields([]string{"Remote Path"}, []string{""})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}
	case "p":
		if m.selected != "" {
			m.returnView = tuiViewSessionDetail
			m.view = tuiViewUpload
			m.setInputFields([]string{"Local Path", "Remote Path"}, []string{"", ""})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}

	// y: copy session ID
	case "y":
		if m.selected != "" {
			m.oscCopy(m.selected)
			m.statusMsg = fmt.Sprintf("Copied session: %s", tuiTruncate(m.selected, 12))
			m.statusExpiry = time.Now().Add(3 * time.Second)
		}

	// Shift+Y: copy tunnel/route data to clipboard
	case "Y":
		if m.detailTab == tuiTabTunnels && m.cursor < len(m.tunnels) {
			t := m.tunnels[m.cursor]
			data := fmt.Sprintf("%s %s %s\xe2\x86\x92%s", t.Direction, t.Protocol, t.ListenAddr, t.RemoteAddr)
			m.oscCopy(data)
			m.statusMsg = fmt.Sprintf("Copied: %s", tuiTruncate(data, 30))
			m.statusExpiry = time.Now().Add(3 * time.Second)
		} else if m.detailTab == tuiTabRoutes && m.cursor < len(m.routes) {
			r := m.routes[m.cursor]
			m.oscCopy(r.CIDR)
			m.statusMsg = fmt.Sprintf("Copied: %s", r.CIDR)
			m.statusExpiry = time.Now().Add(3 * time.Second)
		}
	// Shift+F: copy 4-byte server fingerprint
	case "F":
		if m.serverFingerprint != "" {
			short := tuiShortFingerprint(m.serverFingerprint, 4)
			m.oscCopy(short)
			m.statusMsg = fmt.Sprintf("Copied: %s", short)
			m.statusExpiry = time.Now().Add(3 * time.Second)
		}

	// Feature 4: exec history
	case "o":
		m.returnView = tuiViewSessionDetail
		m.view = tuiViewExecHistory
		m.execScroll = 0
		m.scrollOffset = 0
		if len(m.execHistory) > 0 {
			m.cursor = len(m.execHistory) - 1
		} else {
			m.cursor = 0
		}

	// ctrl+k: permanently kill agent (MsgDie + teardown, no reconnect)
	case "ctrl+k":
		if m.selected != "" {
			m.returnView = tuiViewSessionDetail
			m.view = tuiViewConfirmKill
		}

	// Sleep agent
	case "S":
		if m.selected != "" {
			m.returnView = tuiViewSessionDetail
			m.view = tuiViewSleep
			m.setInputFields([]string{"Seconds"}, []string{"30"})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}

	// Upgrade agent
	case "U":
		if m.selected != "" {
			m.returnView = tuiViewSessionDetail
			m.view = tuiViewUpgrade
			m.setInputFields([]string{"Binary path"}, []string{""})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}

	// Feature 12: tunnel profiles
	case "P":
		if m.selected != "" {
			m.returnView = tuiViewSessionDetail
			m.profileList = m.sortedProfileNames()
			m.profileIdx = 0
			m.scrollOffset = 0
			m.view = tuiViewProfileMenu
		}

	// Network scan
	case "n":
		if m.selected != "" {
			m.returnView = tuiViewSessionDetail
			m.view = tuiViewScanInput
			m.scanPresetIdx = 0
			m.setInputFields([]string{"CIDR (e.g. 10.0.0.0/24)", "Ports (default: top 20)"}, []string{"", scanPresets[0].Ports})
			m.statusMsg = ""
			m.err = nil
			m.errExpiry = time.Time{}
		}
	// View scan results
	case "N":
		if m.selected != "" {
			m.returnView = tuiViewSessionDetail
			m.scanTargets = m.mgr.GetScanResults(m.selected)
			m.cursor = 0
			m.scrollOffset = 0
			m.view = tuiViewScanResults
		}
	case "C":
		if m.selected != "" {
			m.returnView = tuiViewSessionDetail
			m.view = tuiViewSocksChain
			m.socksChainSessions = nil
			m.socksChainSelected = 0
			m.cursor = 0
			m.scrollOffset = 0
		}
	}
	return m, nil
}

func (m tuiModel) detailLen() int {
	switch m.detailTab {
	case tuiTabTunnels:
		return len(m.tunnels)
	case tuiTabListeners:
		if m.listenerMgr == nil {
			return 0
		}
		return len(m.listenerMgr.ListListeners())
	default:
		return len(m.routes)
	}
}

// execOutputHeight returns how many output lines fit in the exec history view.
func (m tuiModel) execOutputHeight() int {
	visRows := min(m.height-14, len(m.execHistory))
	if visRows < 2 {
		visRows = 2
	}
	usedLines := 11 + visRows
	if len(m.execHistory) <= visRows {
		usedLines--
	}
	h := m.height - usedLines
	if h < 5 {
		h = 5
	}
	return h
}

func (m tuiModel) handleDelete() (tea.Model, tea.Cmd) {
	if m.detailTab == tuiTabTunnels && m.cursor < len(m.tunnels) {
		t := m.tunnels[m.cursor]
		m.confirmType = "tunnel"
		m.confirmID = t.ID
		m.confirmDetail = fmt.Sprintf("%s %s → %s (session %s)", t.Direction, t.ListenAddr, t.RemoteAddr, tuiTruncate(m.selected, 12))
		m.view = tuiViewConfirmDelete
		return m, nil
	}
	if m.detailTab == tuiTabListeners && m.listenerMgr != nil {
		listeners := m.listenerMgr.ListListeners()
		if m.cursor < len(listeners) {
			l := listeners[m.cursor]
			m.confirmType = "listener"
			m.confirmID = l.ID
			m.confirmDetail = fmt.Sprintf("%s @ %s", l.Transport, l.Addr)
			m.view = tuiViewConfirmDelete
			return m, nil
		}
	}
	if m.detailTab == tuiTabRoutes && m.cursor < len(m.routes) {
		r := m.routes[m.cursor]
		m.confirmType = "route"
		m.confirmID = r.CIDR
		m.confirmDetail = fmt.Sprintf("%s (session %s)", r.CIDR, tuiTruncate(m.selected, 12))
		m.view = tuiViewConfirmDelete
		return m, nil
	}
	return m, nil
}

func (m tuiModel) handleConfirmKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "y", "Y":
		m.view = tuiViewSessionDetail
		m.statusMsg = ""
		if m.confirmType == "tunnel" {
			return m, m.doRemoveTunnel(m.selected, m.confirmID)
		}
		if m.confirmType == "listener" {
			return m, m.doRemoveListener(m.confirmID)
		}
		return m, m.doRemoveRoute(m.selected, m.confirmID)
	case "n", "N", "esc":
		m.view = tuiViewSessionDetail
		m.confirmType = ""
		m.confirmID = ""
		m.confirmDetail = ""
	}
	return m, nil
}

// Feature 5: Kill confirm
func (m tuiModel) handleConfirmKillKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "y", "Y":
		targetID := m.selected
		m.view = tuiViewSessions
		m.selected = ""
		m.lastSelected = nil
		m.selectedHostname = ""
		m.tunnels = nil
		m.routes = nil
		if len(m.sessions) == 0 {
			m.cursor = 0
		} else if m.cursor >= len(m.sessions) {
			m.cursor = len(m.sessions) - 1
		}
		m.spinning = true
		m.statusMsg = "Stopping agent..."
		return m, m.doKillAgent(targetID)
	case "n", "N", "esc":
		m.restoreReturnView()
	}
	return m, nil
}

// Feature 4: exec history keys
func (m tuiModel) handleExecHistoryKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "q":
		m.view = tuiViewSessionDetail
		m.cursor = 0
		m.scrollOffset = 0
		m.execScroll = 0
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
			m.execScroll = 0
		}
	case "down", "j":
		if m.cursor < len(m.execHistory)-1 {
			m.cursor++
			m.execScroll = 0
		}
	case "g", "home":
		m.cursor = 0
		m.execScroll = 0
	case "G", "end":
		if len(m.execHistory) > 0 {
			m.cursor = len(m.execHistory) - 1
			m.execScroll = 0
		}
	case "pgdown", "ctrl+d":
		if m.cursor < len(m.execHistory) {
			e := m.execHistory[m.cursor]
			outLines := len(strings.Split(e.output, "\n"))
			pageSize := m.execOutputHeight()
			step := max(1, pageSize-2) // overlap 2 lines so nothing is missed
			m.execScroll += step
			if m.execScroll > outLines-pageSize {
				m.execScroll = max(0, outLines-pageSize)
			}
		}
	case "pgup", "ctrl+u":
		pageSize := m.execOutputHeight()
		step := max(1, pageSize-2)
		m.execScroll -= step
		if m.execScroll < 0 {
			m.execScroll = 0
		}
	}
	return m, nil
}

// Feature 6: label input keys
func (m tuiModel) handleLabelInputKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		m.view = tuiViewSessions
		m.selected = ""
		m.labelInput = ""
	case "enter":
		m.mgr.SetLabel(m.selected, m.labelInput)
		if m.labelInput != "" {
			m.statusMsg = fmt.Sprintf("Label set: %s", m.labelInput)
		} else {
			m.statusMsg = "Label cleared"
		}
		m.statusExpiry = time.Now().Add(3 * time.Second)
		m.view = tuiViewSessions
		m.selected = ""
		m.labelInput = ""
		m.refreshData()
	default:
		editTextValue(&m.labelInput, &m.labelPos, msg, false, 16)
	}
	return m, nil
}

// Feature 12: profile menu keys
func (m tuiModel) handleProfileMenuKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "q":
		m.restoreReturnView()
	case "s":
		// Save current tunnels as profile
		m.view = tuiViewProfileName
		m.setInputFields([]string{"Profile Name"}, []string{""})
	case "up", "k":
		if m.profileIdx > 0 {
			m.profileIdx--
		}
	case "down", "j":
		if m.profileIdx < len(m.profileList)-1 {
			m.profileIdx++
		}
	case "d":
		if len(m.profileList) > 0 && m.profileIdx < len(m.profileList) {
			name := m.profileList[m.profileIdx]
			delete(m.profiles, name)
			if err := m.saveProfiles(); err != nil {
				m.err = fmt.Errorf("delete profile: %w", err)
				m.errExpiry = time.Now().Add(10 * time.Second)
			} else {
				m.statusMsg = fmt.Sprintf("Profile '%s' deleted", name)
				m.statusExpiry = time.Now().Add(5 * time.Second)
			}
			m.profileList = m.sortedProfileNames()
			if m.profileIdx >= len(m.profileList) && m.profileIdx > 0 {
				m.profileIdx--
			}
		}
	case "enter":
		// Load selected profile
		if len(m.profileList) > 0 && m.profileIdx < len(m.profileList) {
			name := m.profileList[m.profileIdx]
			entries := m.profiles[name]
			targetID := m.selected
			m.restoreReturnView()
			m.spinning = true
			m.statusMsg = fmt.Sprintf("Loading profile: %s (%d tunnels)...", name, len(entries))
			return m, m.doLoadProfile(targetID, entries)
		}
	}
	return m, nil
}

// Feature 12: profile name input
func (m tuiModel) handleProfileNameKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		m.view = tuiViewProfileMenu
	case "enter":
		name := strings.TrimSpace(m.inputValues[0])
		if name == "" {
			m.err = fmt.Errorf("profile name is required")
			m.errExpiry = time.Now().Add(5 * time.Second)
			return m, nil
		}
		// Save current tunnels as profile
		var entries []profileEntry
		for _, t := range m.tunnels {
			entries = append(entries, profileEntry{
				Direction:  t.Direction,
				ListenAddr: t.ListenAddr,
				RemoteAddr: t.RemoteAddr,
				Protocol:   t.Protocol,
			})
		}
		if m.profiles == nil {
			m.profiles = make(map[string][]profileEntry)
		}
		m.profiles[name] = entries
		if err := m.saveProfiles(); err != nil {
			m.err = fmt.Errorf("save profile: %w", err)
			m.errExpiry = time.Now().Add(10 * time.Second)
		} else {
			m.statusMsg = fmt.Sprintf("Profile '%s' saved (%d tunnels)", name, len(entries))
			m.statusExpiry = time.Now().Add(5 * time.Second)
		}
		m.restoreReturnView()
	default:
		m.editInputField(0, msg)
	}
	return m, nil
}

// --- Scan handlers ---

type tuiScanDoneMsg struct {
	targets []*discovery.Target
	err     error
}

type tuiScanFoundMsg struct {
	target *discovery.Target
}

func (m tuiModel) handleScanInputKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		m.restoreReturnView()
		m.err = nil
		m.errExpiry = time.Time{}
		return m, nil
	case "enter":
		cidr := strings.TrimSpace(m.inputValues[0])
		if cidr == "" {
			m.err = fmt.Errorf("CIDR is required")
			m.errExpiry = time.Now().Add(5 * time.Second)
			return m, nil
		}
		ports := strings.TrimSpace(m.inputValues[1])
		m.view = tuiViewScanResults
		m.scanTargets = nil
		m.scanRunning = true
		m.spinning = true
		m.cursor = 0
		m.scrollOffset = 0
		m.statusMsg = fmt.Sprintf("Scanning %s...", cidr)
		return m, m.doScan(m.selected, cidr, ports)
	case "tab", "down":
		m.inputCursor = (m.inputCursor + 1) % len(m.inputFields)
		return m, nil
	case "shift+tab", "up":
		m.inputCursor--
		if m.inputCursor < 0 {
			m.inputCursor = len(m.inputFields) - 1
		}
		return m, nil
	case "p":
		if m.inputCursor == 1 {
			m.scanPresetIdx = (m.scanPresetIdx + 1) % len(scanPresets)
			m.inputValues[1] = scanPresets[m.scanPresetIdx].Ports
			if len(m.inputPos) > 1 {
				m.inputPos[1] = len(m.inputValues[1])
			}
			return m, nil
		}
		m.editInputField(m.inputCursor, msg)
		return m, nil
	default:
		m.editInputField(m.inputCursor, msg)
	}
	return m, nil
}

func (m *tuiModel) doScan(sessionID, cidr, ports string) tea.Cmd {
	mgr := m.mgr
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	m.scanCancel = cancel
	return func() tea.Msg {
		defer cancel()
		targets, err := mgr.ScanSubnet(ctx, sessionID, cidr, ports, nil)
		return tuiScanDoneMsg{targets: targets, err: err}
	}
}

func (m tuiModel) handleScanResultsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc", "q":
		if m.scanCancel != nil {
			m.scanCancel()
			m.scanCancel = nil
		}
		m.scanRunning = false
		m.spinning = false
		m.restoreReturnView()
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < len(m.scanTargets)-1 {
			m.cursor++
		}
	case "a": // add route for selected host's /24
		if m.cursor < len(m.scanTargets) {
			t := m.scanTargets[m.cursor]
			suggestions := m.mgr.SuggestRoutes(m.selected)
			if len(suggestions) > 0 {
				parts := strings.Split(t.IP, ".")
				if len(parts) == 4 {
					cidr := parts[0] + "." + parts[1] + "." + parts[2] + ".0/24"
					m.spinning = true
					m.statusMsg = fmt.Sprintf("Adding route %s...", cidr)
					return m, m.doAddRoute(m.selected, cidr)
				}
			}
		}
	case "m": // add note to selected host
		if m.cursor < len(m.scanTargets) {
			t := m.scanTargets[m.cursor]
			m.scanHostNoteIP = t.IP
			existing := m.mgr.GetHostNote(t.IP)
			m.view = tuiViewHostNote
			m.setInputFields([]string{"Note for " + t.IP}, []string{existing})
		}
	case "E": // export results
		if len(m.scanTargets) > 0 {
			return m, m.doExportScan(m.selected, m.scanTargets)
		}
	case "c": // clear results
		m.mgr.ClearScanResults(m.selected)
		m.scanTargets = nil
		m.cursor = 0
		m.scrollOffset = 0
		m.statusMsg = "Scan results cleared"
		m.statusExpiry = time.Now().Add(3 * time.Second)
	}
	return m, nil
}

func (m tuiModel) handleHostNoteKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		m.view = tuiViewScanResults
	case "enter":
		note := strings.TrimSpace(m.inputValues[0])
		m.mgr.SetHostNote(m.scanHostNoteIP, note)
		if note != "" {
			m.statusMsg = fmt.Sprintf("Note saved for %s", m.scanHostNoteIP)
		} else {
			m.statusMsg = fmt.Sprintf("Note cleared for %s", m.scanHostNoteIP)
		}
		m.statusExpiry = time.Now().Add(3 * time.Second)
		m.view = tuiViewScanResults
	default:
		m.editInputFieldRune(0, msg)
	}
	return m, nil
}

func (m tuiModel) handleSocksChainKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "q":
		m.cursor = 0
		m.scrollOffset = 0
		m.socksChainSelected = 0
		m.restoreReturnView()
	case "s":
		m.view = tuiViewSocksChainSelect
		m.socksChainSelected = 0
		m.cursor = 0
		m.scrollOffset = 0
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if len(m.socksChainSessions) > 0 && m.cursor < len(m.socksChainSessions)-1 {
			m.cursor++
		}
	case "enter":
		if len(m.socksChainSessions) > 0 {
			m.spinning = true
			m.statusMsg = fmt.Sprintf("Starting chained SOCKS5 through %d sessions...", len(m.socksChainSessions))
			return m, m.doStartSocksChain(m.socksChainSessions)
		}
	case "d":
		if len(m.socksChainSessions) > 0 && m.cursor < len(m.socksChainSessions) {
			m.socksChainSessions = append(m.socksChainSessions[:m.cursor], m.socksChainSessions[m.cursor+1:]...)
			if m.cursor >= len(m.socksChainSessions) && m.cursor > 0 {
				m.cursor--
			}
		}
	}
	return m, nil
}

func (m tuiModel) handleSocksChainSelectKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "q":
		m.view = tuiViewSocksChain
		m.cursor = 0
		m.scrollOffset = 0
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < len(m.sessions)-1 {
			m.cursor++
		}
	case "enter":
		if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
			sid := m.sessions[m.cursor].ID
			found := false
			for _, id := range m.socksChainSessions {
				if id == sid {
					found = true
					break
				}
			}
			if !found {
				m.socksChainSessions = append(m.socksChainSessions, sid)
			}
			m.view = tuiViewSocksChain
			m.cursor = 0
			m.scrollOffset = 0
		}
	case "g", "home":
		m.cursor = 0
	case "G", "end":
		if len(m.sessions) > 0 {
			m.cursor = len(m.sessions) - 1
		}
	}
	return m, nil
}

func (m *tuiModel) doStartSocksChain(sessionIDs []string) tea.Cmd {
	mgr := m.mgr
	port := m.nextChainPort
	ids := append([]string(nil), sessionIDs...)
	listenAddr := fmt.Sprintf("127.0.0.1:%d", port)
	return func() tea.Msg {
		if err := mgr.StartSOCKS5Chained(ids, listenAddr); err != nil {
			return tuiActionErrMsg{err}
		}
		return tuiChainStartedMsg{listenAddr: listenAddr, count: len(ids)}
	}
}

func (m *tuiModel) doExportScan(sessionID string, targets []*discovery.Target) tea.Cmd {
	return func() tea.Msg {
		type exportTarget struct {
			IP        string   `json:"ip"`
			Ports     []int    `json:"ports"`
			Services  []string `json:"services"`
			Pivotable bool     `json:"pivotable"`
		}
		var data []exportTarget
		for _, t := range targets {
			data = append(data, exportTarget{
				IP:        t.IP,
				Ports:     t.OpenPorts,
				Services:  t.Services,
				Pivotable: t.Pivotable,
			})
		}
		js, err := json.MarshalIndent(data, "", "  ")
		if err != nil {
			return tuiActionErrMsg{fmt.Errorf("marshal scan: %w", err)}
		}
		fname := fmt.Sprintf("scan_%s_%s.json", tuiShortID(sessionID), time.Now().Format("20060102_150405"))
		if err := os.WriteFile(fname, js, 0644); err != nil {
			return tuiActionErrMsg{fmt.Errorf("write scan: %w", err)}
		}
		return tuiActionDoneMsg(fmt.Sprintf("Exported %d hosts to %s", len(data), fname))
	}
}

func (m tuiModel) handleFormKey(msg tea.KeyMsg, isTunnel bool) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		m.restoreReturnView()
		m.err = nil
		m.errExpiry = time.Time{}
		return m, nil
	case "tab", "down":
		m.inputCursor = (m.inputCursor + 1) % len(m.inputFields)
		return m, nil
	case "shift+tab", "up":
		m.inputCursor--
		if m.inputCursor < 0 {
			m.inputCursor = len(m.inputFields) - 1
		}
		return m, nil
	case "enter":
		if isTunnel {
			return m.submitTunnel()
		}
		return m.submitRoute()
	}

	// Toggle fields: Direction (2) and Protocol (3)
	if isTunnel && (m.inputCursor == 2 || m.inputCursor == 3) {
		if key == " " || key == "left" || key == "right" {
			if m.inputCursor == 2 {
				dirs := []string{"remote", "local", "relay"}
				idx := 0
				for i, d := range dirs {
					if d == m.inputValues[2] {
						idx = i
						break
					}
				}
				if key == "left" {
					idx = (idx - 1 + len(dirs)) % len(dirs)
				} else {
					idx = (idx + 1) % len(dirs)
				}
				m.inputValues[2] = dirs[idx]
			} else {
				if m.inputValues[3] == "tcp" {
					m.inputValues[3] = "udp"
				} else {
					m.inputValues[3] = "tcp"
				}
			}
		}
		return m, nil
	}

	// Text input with cursor navigation.
	m.editInputField(m.inputCursor, msg)
	return m, nil
}

func (m tuiModel) submitTunnel() (tea.Model, tea.Cmd) {
	listen := strings.TrimSpace(m.inputValues[0])
	remote := strings.TrimSpace(m.inputValues[1])
	direction := strings.TrimSpace(m.inputValues[2])
	proto := strings.TrimSpace(m.inputValues[3])
	if direction == "" || listen == "" {
		m.err = fmt.Errorf("direction and listen address are required")
		m.errExpiry = time.Now().Add(10 * time.Second)
		return m, nil
	}
	if direction != "relay" && remote == "" {
		m.err = fmt.Errorf("direction, listen address, and remote address are required")
		m.errExpiry = time.Now().Add(10 * time.Second)
		return m, nil
	}
	if proto == "" {
		proto = "tcp"
	}
	targetID := m.selected
	m.restoreReturnView()
	if m.view == tuiViewSessionDetail {
		m.detailTab = tuiTabTunnels
	}
	m.spinning = true
	return m, m.doAddTunnel(targetID, direction, listen, remote, proto)
}

func (m tuiModel) submitRoute() (tea.Model, tea.Cmd) {
	cidr := strings.TrimSpace(m.inputValues[0])
	if cidr == "" {
		m.err = fmt.Errorf("CIDR is required")
		m.errExpiry = time.Now().Add(10 * time.Second)
		return m, nil
	}
	targetID := m.selected
	m.restoreReturnView()
	if m.view == tuiViewSessionDetail {
		m.detailTab = tuiTabRoutes
	}
	m.spinning = true
	return m, m.doAddRoute(targetID, cidr)
}

// ── Tea Commands (in-process, no HTTP) ──────────────────────────────────────

func (m *tuiModel) doAddTunnel(sessionID, direction, listen, remote, proto string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		info, err := mgr.AddTunnel(sessionID, direction, listen, remote, proto)
		if err != nil {
			return tuiActionErrMsg{err}
		}
		return tuiActionDoneMsg(fmt.Sprintf("Tunnel %s created (%s)", tuiTruncate(info.ID, 12), direction))
	}
}

func (m *tuiModel) doRemoveTunnel(sessionID, tunnelID string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		if err := mgr.RemoveTunnel(sessionID, tunnelID); err != nil {
			return tuiActionErrMsg{err}
		}
		return tuiActionDoneMsg(fmt.Sprintf("Tunnel %s removed", tuiTruncate(tunnelID, 12)))
	}
}

func (m *tuiModel) doStopTunnel(sessionID, tunnelID string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		if err := mgr.StopTunnel(sessionID, tunnelID); err != nil {
			return tuiActionErrMsg{err}
		}
		return tuiActionDoneMsg(fmt.Sprintf("Tunnel %s stopped", tuiTruncate(tunnelID, 12)))
	}
}

func (m *tuiModel) doStartTunnel(sessionID, tunnelID string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		if err := mgr.StartTunnel(sessionID, tunnelID); err != nil {
			return tuiActionErrMsg{err}
		}
		return tuiActionDoneMsg(fmt.Sprintf("Tunnel %s started", tuiTruncate(tunnelID, 12)))
	}
}

func (m *tuiModel) doAddRoute(sessionID, cidr string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		if _, err := mgr.AddRoute(sessionID, cidr); err != nil {
			return tuiActionErrMsg{err}
		}
		return tuiActionDoneMsg(fmt.Sprintf("Route %s added", cidr))
	}
}

func (m *tuiModel) doRemoveRoute(sessionID, cidr string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		if err := mgr.RemoveRoute(sessionID, cidr); err != nil {
			return tuiActionErrMsg{err}
		}
		return tuiActionDoneMsg(fmt.Sprintf("Route %s removed", cidr))
	}
}

func (m *tuiModel) doAddListener(transportName, addr string, useTLS bool) tea.Cmd {
	lm := m.listenerMgr
	return func() tea.Msg {
		if lm == nil {
			return tuiActionErrMsg{fmt.Errorf("listener manager not available")}
		}
		info, err := lm.AddListener(transportName, addr, useTLS, false)
		if err != nil {
			return tuiActionErrMsg{err}
		}
		tag := ""
		if info.MTLS {
			tag = " [mTLS]"
		} else if info.TLS {
			tag = " [TLS]"
		}
		return tuiActionDoneMsg(fmt.Sprintf("Listener %s @ %s%s", info.Transport, info.Addr, tag))
	}
}

func (m *tuiModel) doRemoveListener(id string) tea.Cmd {
	lm := m.listenerMgr
	return func() tea.Msg {
		if lm == nil {
			return tuiActionErrMsg{fmt.Errorf("listener manager not available")}
		}
		if err := lm.RemoveListener(id); err != nil {
			return tuiActionErrMsg{err}
		}
		return tuiActionDoneMsg("Listener removed")
	}
}

// tuiSortedTransports returns listenable transport names in sorted order.
func tuiSortedTransports() []string {
	names := make([]string, 0, len(transport.Registry))
	for k := range transport.Registry {
		if k == "doh" || k == "stdio" {
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// tuiDefaultTransport returns the first sorted transport name, or "raw".
func tuiDefaultTransport() string {
	names := tuiSortedTransports()
	if len(names) == 0 {
		return "raw"
	}
	return names[0]
}

// tuiDefaultTLS returns "y" if the server already has a TLS listener, else "n".
func tuiDefaultTLS(lm web.ListenerProvider) string {
	if lm == nil {
		return "n"
	}
	for _, l := range lm.ListListeners() {
		if l.TLS {
			return "y"
		}
	}
	return "n"
}

// tuiListenerDefaultAddr returns the pre-populated host:port listen address for
// the given transport and TLS setting (without URL schemes so net.Listen works).
func tuiListenerDefaultAddr(transportName string, useTLS bool) string {
	switch transportName {
	case "ws", "http":
		if useTLS {
			return "0.0.0.0:443"
		}
		return "0.0.0.0:80"
	case "dns":
		return "0.0.0.0:53"
	case "icmp":
		return "0.0.0.0"
	default: // raw, grpc, quic
		return "0.0.0.0:11601"
	}
}

func (m *tuiModel) maybeUpdateListenerDefaultAddr() {
	nextDef := tuiListenerDefaultAddr(m.inputValues[0], m.inputValues[2] == "y")
	cur := strings.TrimSpace(m.inputValues[1])
	if cur == "" || cur == m.lastListenerDefaultAddr {
		m.inputValues[1] = nextDef
		if len(m.inputPos) > 1 {
			m.inputPos[1] = len(nextDef)
		}
	}
	m.lastListenerDefaultAddr = nextDef
}

func (m tuiModel) handleAddListenerKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		m.restoreReturnView()
		m.err = nil
		m.errExpiry = time.Time{}
		return m, nil
	case "tab", "down":
		m.inputCursor = (m.inputCursor + 1) % len(m.inputFields)
		return m, nil
	case "shift+tab", "up":
		m.inputCursor--
		if m.inputCursor < 0 {
			m.inputCursor = len(m.inputFields) - 1
		}
		return m, nil
	case "enter":
		return m.submitAddListener()
	}
	// Field 0: Transport — cycle with space/left/right; update address only if default
	if m.inputCursor == 0 && (key == " " || key == "left" || key == "right") {
		names := tuiSortedTransports()
		if len(names) > 0 {
			cur := m.inputValues[0]
			idx := 0
			for i, n := range names {
				if n == cur {
					idx = i
					break
				}
			}
			if key == "left" {
				idx = (idx - 1 + len(names)) % len(names)
			} else {
				idx = (idx + 1) % len(names)
			}
			m.inputValues[0] = names[idx]
			switch names[idx] {
			case "dns", "icmp":
				m.inputValues[2] = "n"
			case "quic":
				m.inputValues[2] = "y"
			}
			m.maybeUpdateListenerDefaultAddr()
		}
		return m, nil
	}
	// Field 2: TLS — toggle with space/left/right or direct y/n; preserve custom address
	if m.inputCursor == 2 {
		switch strings.ToLower(key) {
		case " ", "left", "right":
			if m.inputValues[2] == "y" {
				m.inputValues[2] = "n"
			} else {
				m.inputValues[2] = "y"
			}
			m.maybeUpdateListenerDefaultAddr()
		case "y":
			m.inputValues[2] = "y"
			m.maybeUpdateListenerDefaultAddr()
		case "n":
			m.inputValues[2] = "n"
			m.maybeUpdateListenerDefaultAddr()
		}
		return m, nil
	}
	// Field 1 only accepts text input
	if m.inputCursor == 1 {
		m.editInputField(1, msg)
	}
	return m, nil
}

func (m tuiModel) submitAddListener() (tea.Model, tea.Cmd) {
	transportName := strings.TrimSpace(m.inputValues[0])
	addr := strings.TrimSpace(m.inputValues[1])
	useTLS := strings.ToLower(m.inputValues[2]) == "y"

	if transportName == "" {
		m.err = fmt.Errorf("transport is required")
		m.errExpiry = time.Now().Add(10 * time.Second)
		return m, nil
	}
	if addr == "" {
		m.err = fmt.Errorf("listen address is required")
		m.errExpiry = time.Now().Add(10 * time.Second)
		return m, nil
	}
	m.restoreReturnView()
	m.spinning = true
	return m, m.doAddListener(transportName, addr, useTLS)
}

func (m tuiModel) viewAddListener(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render("  Add Listener"))
	b.WriteString(stFieldCtr.Render(fmt.Sprintf("  (Field %d/%d)", m.inputCursor+1, len(m.inputFields))))
	b.WriteString("\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	if m.err != nil {
		b.WriteString(stError.Render("  ✗ "+m.err.Error()) + "\n\n")
	}

	boxW := min(m.width-8, 50)
	if boxW < 20 {
		boxW = 20
	}

	// Field 0: Transport (cycle toggle)
	names := tuiSortedTransports()
	label0 := "Transport:"
	if m.inputCursor == 0 {
		b.WriteString(stCyan.Bold(true).Render("▸ ") + stCyan.Bold(true).Render(label0) + "\n")
	} else {
		b.WriteString("  " + stDim.Render(label0) + "\n")
	}
	b.WriteString(m.renderToggleBox(0, names, boxW) + "\n\n")

	// Field 1: Address (text input)
	m.renderFormField(b, 1, "Listen Address", m.inputValues[1], false, boxW)
	b.WriteString("\n")

	// Field 2: TLS (toggle)
	label2 := "TLS (y/n):"
	if m.inputCursor == 2 {
		b.WriteString(stCyan.Bold(true).Render("▸ ") + stCyan.Bold(true).Render(label2) + "\n")
	} else {
		b.WriteString("  " + stDim.Render(label2) + "\n")
	}
	b.WriteString(m.renderToggleBox(2, []string{"y", "n"}, boxW) + "\n\n")

	b.WriteString(renderHelpBar([]string{
		"enter submit", "tab/↓ next", "shift+tab/↑ prev", "space/←/→ cycle", "esc cancel",
	}))
}

func (m *tuiModel) doToggleTUN(sessionID string, active bool) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		if active {
			if err := mgr.StopTun(sessionID); err != nil {
				return tuiActionErrMsg{err}
			}
			return tuiActionDoneMsg("TUN stopped")
		}
		if err := mgr.StartTun(sessionID); err != nil {
			return tuiActionErrMsg{err}
		}
		return tuiActionDoneMsg("TUN started — add routes with 'r'")
	}
}

func (m *tuiModel) doToggleTAP(sessionID string, active bool) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		if active {
			if err := mgr.StopTap(sessionID); err != nil {
				return tuiActionErrMsg{err}
			}
			return tuiActionDoneMsg("TAP stopped")
		}
		return tuiActionErrMsg{fmt.Errorf("use ^A to start TAP (opens config form)")}
	}
}

func (m *tuiModel) doStartTAP(sessionID, cidr, agentIface string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		if err := mgr.StartTap(sessionID, cidr, agentIface, nil); err != nil {
			return tuiActionErrMsg{err}
		}
		addr := mgr.TapAddr()
		return tuiActionDoneMsg("TAP started — " + tun.DefaultTAPName + " assigned " + addr + " (route auto-configured)")
	}
}

func (m tuiModel) handleTapInputKey(msg tea.KeyMsg) (tuiModel, tea.Cmd) {
	switch msg.String() {
	case "enter":
		cidr := strings.TrimSpace(m.inputValues[0])
		if cidr == "" {
			m.err = fmt.Errorf("TAP IP is required (e.g. 10.10.10.200/24)")
			m.errExpiry = time.Now().Add(5 * time.Second)
			return m, nil
		}
		agentIface := ""
		if len(m.inputValues) > 1 {
			agentIface = strings.TrimSpace(m.inputValues[1])
		}
		targetID := m.selected
		m.restoreReturnView()
		m.statusMsg = "Starting TAP..."
		m.spinning = true
		return m, m.doStartTAP(targetID, cidr, agentIface)
	case "esc", "ctrl+a":
		m.restoreReturnView()
		m.err = nil
		m.errExpiry = time.Time{}
		return m, nil
	case "tab", "down":
		m.inputCursor = (m.inputCursor + 1) % len(m.inputFields)
		return m, nil
	case "shift+tab", "up":
		m.inputCursor = (m.inputCursor + len(m.inputFields) - 1) % len(m.inputFields)
		return m, nil
	default:
		m.editInputField(m.inputCursor, msg)
		return m, nil
	}
}

func (m tuiModel) handleTunInputKey(msg tea.KeyMsg) (tuiModel, tea.Cmd) {
	switch msg.String() {
	case "enter":
		route := strings.TrimSpace(m.inputValues[0])
		targetID := m.selected
		m.restoreReturnView()
		m.statusMsg = "Starting TUN..."
		m.spinning = true
		return m, m.doStartTUN(targetID, route)
	case "esc":
		m.restoreReturnView()
		m.err = nil
		m.errExpiry = time.Time{}
		return m, nil
	default:
		m.editInputField(m.inputCursor, msg)
		return m, nil
	}
}

func (m *tuiModel) doStartTUN(sessionID, route string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		if err := mgr.StartTun(sessionID); err != nil {
			return tuiActionErrMsg{err}
		}
		msg := "TUN started"
		if route != "" {
			if _, err := mgr.AddRoute(sessionID, route); err != nil {
				msg += " (route " + route + " failed: " + err.Error() + ")"
			} else {
				msg += " + route " + route
			}
		}
		return tuiActionDoneMsg(msg)
	}
}

// suggestTUNDefaults returns pre-filled [route] based on the agent's IPs.
func suggestTUNDefaults(agentIPs []string) []string {
	for _, ipStr := range agentIPs {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		ip4 := ip.To4()
		if ip4 == nil || ip4[0] == 127 || (ip4[0] == 169 && ip4[1] == 254) {
			continue
		}
		return []string{fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])}
	}
	return []string{""}
}

// suggestTAPDefaults returns a pre-filled CIDR for the operator-side TAP interface
// based on the agent's detected IPs (e.g. "10.10.10.200/24").
func suggestTAPDefaults(agentIPs []string) string {
	for _, ipStr := range agentIPs {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		ip4 := ip.To4()
		if ip4 == nil || ip4[0] == 127 || (ip4[0] == 169 && ip4[1] == 254) {
			continue
		}
		return fmt.Sprintf("%d.%d.%d.200/24", ip4[0], ip4[1], ip4[2])
	}
	return ""
}

func (m *tuiModel) doToggleSOCKS5(sessionID string, active bool, port int) tea.Cmd {
	mgr := m.mgr
	if port <= 0 {
		port = m.pickFreeSocksPort(false)
	}
	return func() tea.Msg {
		if active {
			if err := mgr.StopSOCKS5(sessionID); err != nil {
				return tuiActionErrMsg{err}
			}
			return tuiActionDoneMsg("SOCKS5 stopped")
		}
		listenAddr := fmt.Sprintf("127.0.0.1:%d", port)
		if err := mgr.StartSOCKS5(sessionID, listenAddr); err != nil {
			return tuiActionErrMsg{err}
		}
		addr := mgr.SOCKS5Addr(sessionID)
		return tuiActionDoneMsg(fmt.Sprintf("SOCKS5 started on %s", addr))
	}
}

func (m *tuiModel) doToggleReverseSOCKS5(sessionID string, active bool, port int) tea.Cmd {
	mgr := m.mgr
	if port <= 0 {
		port = m.pickFreeSocksPort(true)
	}
	return func() tea.Msg {
		if active {
			if err := mgr.SendSOCKS5Stop(sessionID); err != nil {
				return tuiActionErrMsg{err}
			}
			return tuiActionDoneMsg("Reverse SOCKS5 stopped")
		}
		listenAddr := fmt.Sprintf("127.0.0.1:%d", port)
		if err := mgr.SendSOCKS5Start(sessionID, listenAddr); err != nil {
			return tuiActionErrMsg{err}
		}
		return tuiActionDoneMsg(fmt.Sprintf("Reverse SOCKS5 requested on agent at %s", listenAddr))
	}
}

// kill agent permanently (MsgDie + teardown, no reconnect)
func (m *tuiModel) doKillAgent(sessionID string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		if err := mgr.KillAgent(sessionID); err != nil {
			return tuiActionErrMsg{err}
		}
		return tuiActionDoneMsg("DIE signal sent — agent will terminate permanently (no reconnect)")
	}
}

// Feature 12: load profile tunnels
func (m *tuiModel) doLoadProfile(sessionID string, entries []profileEntry) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		count := 0
		var errs []string
		for _, e := range entries {
			_, err := mgr.AddTunnel(sessionID, e.Direction, e.ListenAddr, e.RemoteAddr, e.Protocol)
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", e.ListenAddr, err))
				continue
			}
			count++
		}
		if len(errs) > 0 {
			return tuiActionErrMsg{fmt.Errorf("loaded %d/%d tunnels; errors: %s", count, count+len(errs), strings.Join(errs, "; "))}
		}
		return tuiActionDoneMsg(fmt.Sprintf("Loaded %d tunnels from profile", count))
	}
}

// Feature 13: engagement export
func (m *tuiModel) doExport() tea.Cmd {
	sessions := m.sessions
	execHist := make([]execEntry, len(m.execHistory))
	copy(execHist, m.execHistory)
	fp := m.serverFingerprint
	start := m.startTime
	return func() tea.Msg {
		now := time.Now()
		fname := fmt.Sprintf("burrow-export-%s.json", now.Format("20060102-150405"))
		uptime := now.Sub(start)
		uptimeStr := fmt.Sprintf("%dh %dm", int(uptime.Hours()), int(uptime.Minutes())%60)

		type exportExec struct {
			Timestamp string `json:"timestamp"`
			Command   string `json:"command"`
			Output    string `json:"output,omitempty"`
			Error     string `json:"error,omitempty"`
		}

		var execs []exportExec
		for _, e := range execHist {
			execs = append(execs, exportExec{
				Timestamp: e.ts.Format(time.RFC3339),
				Command:   e.command,
				Output:    e.output,
				Error:     e.err,
			})
		}

		export := struct {
			ExportedAt        string            `json:"exported_at"`
			ServerUptime      string            `json:"server_uptime"`
			ServerFingerprint string            `json:"server_fingerprint,omitempty"`
			Sessions          []web.SessionInfo `json:"sessions"`
			ExecHistory       []exportExec      `json:"exec_history,omitempty"`
		}{
			ExportedAt:        now.Format(time.RFC3339),
			ServerUptime:      uptimeStr,
			ServerFingerprint: fp,
			Sessions:          sessions,
			ExecHistory:       execs,
		}

		data, err := json.MarshalIndent(export, "", "  ")
		if err != nil {
			return tuiActionErrMsg{fmt.Errorf("marshal export: %w", err)}
		}
		if err := os.WriteFile(fname, data, 0644); err != nil {
			return tuiActionErrMsg{fmt.Errorf("write export: %w", err)}
		}
		return tuiActionDoneMsg(fmt.Sprintf("Exported to %s", fname))
	}
}

func (m tuiModel) handleExecKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		m.restoreReturnView()
		m.err = nil
		m.errExpiry = time.Time{}
		return m, nil
	case "enter":
		command := strings.TrimSpace(m.inputValues[0])
		if command == "" {
			m.err = fmt.Errorf("command is required")
			m.errExpiry = time.Now().Add(5 * time.Second)
			return m, nil
		}
		if _, ok := m.mgr.GetSession(m.selected); !ok {
			m.err = fmt.Errorf("session disconnected")
			m.errExpiry = time.Now().Add(5 * time.Second)
			m.view = tuiViewSessions
			return m, nil
		}
		targetID := m.selected
		m.restoreReturnView()
		m.spinning = true
		m.statusMsg = fmt.Sprintf("Executing: %s", tuiTruncate(command, 40))
		return m, m.doExecCommand(targetID, command)
	default:
		m.editInputFieldRune(0, msg)
	}
	return m, nil
}

func (m *tuiModel) doExecCommand(sessionID, command string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		output, err := mgr.ExecCommand(sessionID, command)
		return tuiExecResultMsg{output: output, err: err, command: command}
	}
}

func (m tuiModel) viewExecForm(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render("  Execute Command"))
	b.WriteString("\n")
	b.WriteString(stDim.Render(fmt.Sprintf("  Session: %s", m.selected)) + "\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	if m.err != nil {
		b.WriteString(stError.Render("  ✗ "+m.err.Error()) + "\n\n")
	}

	boxW := min(m.width-8, 60)
	if boxW < 20 {
		boxW = 20
	}

	b.WriteString(stCyan.Bold(true).Render("▸ ") + stCyan.Bold(true).Render("Command:") + "\n")
	b.WriteString(m.renderTextBox(0, m.inputValues[0], boxW) + "\n")

	b.WriteString("\n")
	b.WriteString(stDim.Render("  Examples: whoami, net stop lanmanserver /y, dir C:\\") + "\n")

	b.WriteString("\n")
	b.WriteString(renderHelpBarWidth([]string{"enter execute", "esc cancel"}, m.width))
}

func (m tuiModel) handleDownloadKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		m.restoreReturnView()
		m.err = nil
		m.errExpiry = time.Time{}
		return m, nil
	case "enter":
		remotePath := strings.TrimSpace(m.inputValues[0])
		remotePath = strings.ReplaceAll(remotePath, "\\ ", " ") // unescape backslash-space
		if remotePath == "" {
			m.err = fmt.Errorf("remote path is required")
			m.errExpiry = time.Now().Add(5 * time.Second)
			return m, nil
		}
		if _, ok := m.mgr.GetSession(m.selected); !ok {
			m.err = fmt.Errorf("session disconnected")
			m.errExpiry = time.Now().Add(5 * time.Second)
			m.view = tuiViewSessions
			return m, nil
		}
		targetID := m.selected
		m.restoreReturnView()
		m.spinning = true
		m.statusMsg = fmt.Sprintf("Downloading: %s", tuiTruncate(remotePath, 40))
		return m, m.doDownloadFile(targetID, remotePath)
	default:
		m.editInputFieldRune(0, msg)
	}
	return m, nil
}

func (m tuiModel) handleUploadKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		m.restoreReturnView()
		m.err = nil
		m.errExpiry = time.Time{}
		return m, nil
	case "tab", "down":
		m.inputCursor = (m.inputCursor + 1) % len(m.inputFields)
		return m, nil
	case "shift+tab", "up":
		m.inputCursor--
		if m.inputCursor < 0 {
			m.inputCursor = len(m.inputFields) - 1
		}
		return m, nil
	case "enter":
		localPath := strings.ReplaceAll(strings.TrimSpace(m.inputValues[0]), "\\ ", " ")
		remotePath := strings.ReplaceAll(strings.TrimSpace(m.inputValues[1]), "\\ ", " ")
		if localPath == "" || remotePath == "" {
			m.err = fmt.Errorf("both local path and remote path are required")
			m.errExpiry = time.Now().Add(5 * time.Second)
			return m, nil
		}
		if _, ok := m.mgr.GetSession(m.selected); !ok {
			m.err = fmt.Errorf("session disconnected")
			m.errExpiry = time.Now().Add(5 * time.Second)
			m.view = tuiViewSessions
			return m, nil
		}
		targetID := m.selected
		m.restoreReturnView()
		m.spinning = true
		m.statusMsg = fmt.Sprintf("Uploading: %s", tuiTruncate(localPath, 40))
		return m, m.doUploadFile(targetID, localPath, remotePath)
	default:
		m.editInputFieldRune(m.inputCursor, msg)
	}
	return m, nil
}

func (m *tuiModel) doDownloadFile(sessionID, remotePath string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		resp, err := mgr.DownloadFile(sessionID, remotePath)
		if err != nil {
			return tuiDownloadResultMsg{err: err}
		}
		if resp.Error != "" {
			return tuiDownloadResultMsg{err: fmt.Errorf("agent download error: %s", resp.Error)}
		}
		// Sanitize filename to prevent path traversal from a malicious/compromised agent.
		fileName := filepath.Base(resp.FileName)
		if resp.FileName == "" || fileName == "." || fileName == ".." || fileName == string(filepath.Separator) {
			fileName = filepath.Base(remotePath)
		}
		if fileName == "" || fileName == "." || fileName == ".." || fileName == string(filepath.Separator) {
			return tuiDownloadResultMsg{err: fmt.Errorf("invalid download filename")}
		}
		if writeErr := os.WriteFile(fileName, resp.Data, 0600); writeErr != nil {
			return tuiDownloadResultMsg{err: writeErr}
		}
		return tuiDownloadResultMsg{fileName: fileName, size: resp.Size}
	}
}

func (m *tuiModel) doUploadFile(sessionID, localPath, remotePath string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		data, err := os.ReadFile(localPath)
		if err != nil {
			return tuiUploadResultMsg{err: err}
		}
		resp, err := mgr.UploadFile(sessionID, remotePath, data)
		if err != nil {
			return tuiUploadResultMsg{err: err}
		}
		return tuiUploadResultMsg{size: resp.Size}
	}
}

func (m tuiModel) handleSleepKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		m.restoreReturnView()
		m.err = nil
		m.errExpiry = time.Time{}
		return m, nil
	case "enter":
		secondsStr := strings.TrimSpace(m.inputValues[0])
		seconds, err := strconv.Atoi(secondsStr)
		if err != nil || seconds <= 0 {
			m.err = fmt.Errorf("seconds must be a positive integer")
			m.errExpiry = time.Now().Add(5 * time.Second)
			return m, nil
		}
		if _, ok := m.mgr.GetSession(m.selected); !ok {
			m.err = fmt.Errorf("session disconnected")
			m.errExpiry = time.Now().Add(5 * time.Second)
			m.view = tuiViewSessions
			return m, nil
		}
		targetID := m.selected
		m.restoreReturnView()
		m.statusMsg = fmt.Sprintf("Sending sleep %ds to %s...", seconds, tuiTruncate(targetID, 12))
		m.spinning = true
		return m, m.doSleepAgent(targetID, seconds)
	default:
		m.editInputFieldRune(0, msg)
	}
	return m, nil
}

func (m tuiModel) handleUpgradeKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		m.restoreReturnView()
		m.err = nil
		m.errExpiry = time.Time{}
		return m, nil
	case "tab", "down":
		m.inputCursor = (m.inputCursor + 1) % len(m.inputFields)
		return m, nil
	case "shift+tab", "up":
		m.inputCursor--
		if m.inputCursor < 0 {
			m.inputCursor = len(m.inputFields) - 1
		}
		return m, nil
	case "enter":
		binaryPath := strings.ReplaceAll(strings.TrimSpace(m.inputValues[0]), "\\ ", " ")
		if binaryPath == "" {
			m.err = fmt.Errorf("binary path is required")
			m.errExpiry = time.Now().Add(5 * time.Second)
			return m, nil
		}
		if _, ok := m.mgr.GetSession(m.selected); !ok {
			m.err = fmt.Errorf("session disconnected")
			m.errExpiry = time.Now().Add(5 * time.Second)
			m.view = tuiViewSessions
			return m, nil
		}
		targetID := m.selected
		m.restoreReturnView()
		m.statusMsg = fmt.Sprintf("Upgrading %s...", tuiTruncate(targetID, 12))
		m.spinning = true
		return m, m.doUpgradeAgent(targetID, binaryPath)
	default:
		m.editInputFieldRune(m.inputCursor, msg)
	}
	return m, nil
}

func (m *tuiModel) doSleepAgent(sessionID string, seconds int) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		err := mgr.SleepAgent(sessionID, time.Duration(seconds)*time.Second)
		return tuiSleepResultMsg{sessionID: sessionID, seconds: seconds, err: err}
	}
}

func (m *tuiModel) doUpgradeAgent(sessionID, binaryPath string) tea.Cmd {
	mgr := m.mgr
	return func() tea.Msg {
		data, err := os.ReadFile(binaryPath)
		if err != nil {
			return tuiUpgradeResultMsg{sessionID: sessionID, err: err}
		}
		err = mgr.UpgradeAgent(sessionID, data, nil)
		return tuiUpgradeResultMsg{sessionID: sessionID, size: len(data), err: err}
	}
}

func (m tuiModel) viewDownloadForm(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render("  Download File"))
	b.WriteString("\n")
	b.WriteString(stDim.Render(fmt.Sprintf("  Session: %s", m.selected)) + "\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	if m.err != nil {
		b.WriteString(stError.Render("  ✗ "+m.err.Error()) + "\n\n")
	}

	boxW := min(m.width-8, 60)
	if boxW < 20 {
		boxW = 20
	}

	b.WriteString(stCyan.Bold(true).Render("▸ ") + stCyan.Bold(true).Render("Remote Path:") + "\n")
	b.WriteString(m.renderTextBox(0, m.inputValues[0], boxW) + "\n")

	b.WriteString("\n")
	b.WriteString(stDim.Render("  File will be saved to server's current directory") + "\n")

	b.WriteString("\n")
	b.WriteString(renderHelpBarWidth([]string{"enter download", "esc cancel"}, m.width))
}

func (m tuiModel) viewUploadForm(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render("  Upload File"))
	b.WriteString(stFieldCtr.Render(fmt.Sprintf("  (Field %d/%d)", m.inputCursor+1, len(m.inputFields))))
	b.WriteString("\n")
	b.WriteString(stDim.Render(fmt.Sprintf("  Session: %s", m.selected)) + "\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	if m.err != nil {
		b.WriteString(stError.Render("  ✗ "+m.err.Error()) + "\n\n")
	}

	boxW := min(m.width-8, 60)
	if boxW < 20 {
		boxW = 20
	}

	for i, field := range m.inputFields {
		label := field + ":"
		value := m.inputValues[i]
		focused := i == m.inputCursor

		if focused {
			b.WriteString(stCyan.Bold(true).Render("▸ ") + stCyan.Bold(true).Render(label) + "\n")
		} else {
			b.WriteString("  " + stDim.Render(label) + "\n")
		}
		b.WriteString(m.renderTextBox(i, value, boxW) + "\n\n")
	}

	b.WriteString(renderHelpBarWidth([]string{"enter upload", "tab/↓ next", "shift+tab/↑ prev", "esc cancel"}, m.width))
}

// ── View ────────────────────────────────────────────────────────────────────

func (m tuiModel) View() string {
	if m.width == 0 {
		return "Loading..."
	}
	var b strings.Builder
	switch m.view {
	case tuiViewSessions:
		m.viewSessions(&b)
	case tuiViewSessionDetail:
		m.viewDetail(&b)
	case tuiViewTapInput:
		m.viewForm(&b, "Start TAP")
	case tuiViewTunInput:
		m.viewForm(&b, "Start TUN")
	case tuiViewAddTunnel:
		m.viewForm(&b, "Add Tunnel")
	case tuiViewAddRoute:
		m.viewForm(&b, "Add Route")
	case tuiViewConfirmDelete:
		m.viewConfirm(&b)
	case tuiViewExec:
		m.viewExecForm(&b)
	case tuiViewDownload:
		m.viewDownloadForm(&b)
	case tuiViewUpload:
		m.viewUploadForm(&b)
	case tuiViewHelp:
		m.viewHelpOverlay(&b)
	case tuiViewExecHistory:
		m.viewExecHistory(&b)
	case tuiViewConfirmKill:
		m.viewConfirmKill(&b)
	case tuiViewLabelInput:
		m.viewLabelInput(&b)
	case tuiViewProfileMenu:
		m.viewProfileMenu(&b)
	case tuiViewProfileName:
		m.viewProfileNameForm(&b)
	case tuiViewScanInput:
		m.viewForm(&b, "Network Scan")
	case tuiViewScanResults:
		m.viewScanResults(&b)
	case tuiViewHostNote:
		m.viewForm(&b, "Host Note")
	case tuiViewTopology:
		m.viewTopology(&b)
	case tuiViewSocksChain:
		m.viewSocksChain(&b)
	case tuiViewSocksChainSelect:
		m.viewSocksChainSelect(&b)
	case tuiViewSleep:
		m.viewForm(&b, "Sleep Agent")
	case tuiViewUpgrade:
		m.viewForm(&b, "Upgrade Agent")
	case tuiViewAddListener:
		m.viewAddListener(&b)
	}

	// Dedicated status notification line (visible even on 80-col terminals)
	if m.statusMsg != "" {
		maxW := max(m.width-4, 10)
		b.WriteString("\n" + stCyan.Render("  ● "+tuiTruncate(m.statusMsg, maxW)))
	}

	// Status bar at bottom
	b.WriteString("\n" + m.renderStatusBar())

	return b.String()
}

// ── Banner ──────────────────────────────────────────────────────────────────

func (m tuiModel) renderBanner(b *strings.Builder) {
	title := stAccent.Bold(true).Render("  ╔══╗ ╦ ╦ ╦═╗ ╦═╗ ╔══╗ ╦   ╦")
	title2 := stAccent.Bold(true).Render("  ╠══╣ ║ ║ ╠╦╝ ╠╦╝ ║  ║ ║ ╦ ║")
	title3 := stAccent.Bold(true).Render("  ╚══╝ ╚═╝ ╩╚═ ╩╚═ ╚══╝ ╚═╝═╝")
	fpStr := stDim.Render("(no TLS)")
	if m.serverFingerprint != "" {
		fpStr = stCyan.Render(tuiShortFingerprint(m.serverFingerprint, 4))
	}
	b.WriteString(title + "\n")
	b.WriteString(title2 + "\n")
	b.WriteString(title3 + "  " + stDim.Render(version) + stDim.Render(" │ ") + fpStr + "\n")
}

func (m tuiModel) renderCompactBanner(b *strings.Builder) {
	fpStr := stDim.Render("(no TLS)")
	if m.serverFingerprint != "" {
		fpStr = stCyan.Render(tuiShortFingerprint(m.serverFingerprint, 4))
	}
	b.WriteString(stAccent.Bold(true).Render("  BURROW "+version) + stDim.Render(" │ ") + fpStr + "\n")
}

// ── Status Bar ──────────────────────────────────────────────────────────────

func (m tuiModel) renderStatusBar() string {
	uptime := time.Since(m.startTime)
	uptimeStr := fmt.Sprintf("%02d:%02d:%02d", int(uptime.Hours()), int(uptime.Minutes())%60, int(uptime.Seconds())%60)

	activeCount := 0
	var totalIn, totalOut int64
	socksCount := 0
	rsocksCount := 0
	tunCount := 0
	tapCount := 0

	for _, s := range m.sessions {
		if s.Active {
			activeCount++
		}
		totalIn += s.BytesIn
		totalOut += s.BytesOut
		if s.TunActive {
			tunCount++
		}
		if s.TapActive {
			tapCount++
		}
		if s.SocksAddr != "" {
			socksCount++
		}
		if s.RsocksAddr != "" {
			rsocksCount++
		}
	}

	sep := stDim.Render(" │ ")

	tunStr := stDim.Render("--")
	if tunCount > 0 {
		tunStr = stGreen.Render("active")
	}
	tapStr := stDim.Render("--")
	if tapCount > 0 {
		tapStr = stGreen.Render("active")
	}
	// R+SOCKS indicator: each segment styled independently.
	rPart := stDim.Render("R")
	if rsocksCount > 0 {
		rPart = stWhite.Render("R")
	}
	plusPart := stDim.Render("+")
	if rsocksCount > 0 && socksCount > 0 {
		plusPart = stWhite.Render("+")
	}
	socksPart := stDim.Render("SOCKS")
	if socksCount > 0 || rsocksCount > 0 {
		socksPart = stWhite.Render("SOCKS")
	}
	socksColon := stDim.Render(": ")
	socksVal := stDim.Render("--")
	if socksCount > 0 || rsocksCount > 0 {
		socksVal = stGreen.Render("active")
	}
	spinStr := ""
	if m.spinning {
		spinStr = " " + m.spinner.View()
	}

	bar := " " + stAccent.Render("burrow") + sep + stDim.Render(uptimeStr) +
		sep + fmt.Sprintf("%d agents", activeCount) +
		sep + "TUN: " + tunStr +
		sep + "TAP: " + tapStr +
		sep + rPart + plusPart + socksPart + socksColon + socksVal +
		sep + stGreen.Render("▲"+tuiFormatBytes(totalOut)) + " " + stCyan.Render("▼"+tuiFormatBytes(totalIn)) +
		spinStr

	barWidth := m.width - 4
	if barWidth < 20 {
		barWidth = max(m.width, 10)
	}

	return stStatusBar.Width(barWidth).Render(bar)
}

// ── Session List View ───────────────────────────────────────────────────────

func (m tuiModel) viewSessions(b *strings.Builder) {
	m.renderBanner(b)

	if m.err != nil {
		b.WriteString(stError.Render("  ✗ "+m.err.Error()) + "\n\n")
	}

	if len(m.sessions) == 0 {
		b.WriteString(stDim.Render("  No sessions. Waiting for agents to connect...") + "\n")
	} else {
		narrow := m.width > 0 && m.width < 96
		if narrow {
			hdr := fmt.Sprintf("  %-7s %-9s %-15s %-4s %-5s %s %6s %6s %-7s",
				"ID", "HOST", "IPs", "FLAG", "T/R", "H", "▲OUT", "▼IN", "UP")
			b.WriteString(stHeader.Render(tuiTruncate(hdr, max(m.width-1, 10))) + "\n")
		} else {
			hdr := fmt.Sprintf("  %-7s %-9s %-15s  %-4s %-5s %s   %-6s %6s %6s %-8s %-7s %-12s",
				"ID", "HOST", "IPs", "FLAG", "T/R", "H", "RTT", "▲OUT", "▼IN", "DATA", "UP", "LABEL")
			b.WriteString(stHeader.Render(tuiTruncate(hdr, max(m.width-1, 10))) + "\n")
		}
		b.WriteString(renderSep(m.width) + "\n")

		visRows := m.visibleSessionRows()
		startIdx := m.scrollOffset
		if startIdx < 0 {
			startIdx = 0
		}
		if startIdx >= len(m.sessions) {
			startIdx = max(0, len(m.sessions)-1)
		}
		endIdx := startIdx + visRows
		if endIdx > len(m.sessions) {
			endIdx = len(m.sessions)
		}

		for i := startIdx; i < endIdx; i++ {
			s := m.sessions[i]
			ips := tuiTruncate(strings.Join(s.IPs, ","), 15)

			// FLAGS: TUN(T/·) + TAP(A/·) + SOCKS(S/·) + RSOCKS(E/·)
			var flagT, flagA, flagS, flagE string
			if s.TunActive {
				flagT = stGreen.Render("T")
			} else {
				flagT = stDim.Render("·")
			}
			if s.TapActive {
				flagA = stGreen.Render("A")
			} else {
				flagA = stDim.Render("·")
			}
			if s.SocksAddr != "" {
				flagS = stGreen.Render("S")
			} else {
				flagS = stDim.Render("·")
			}
			if s.RsocksAddr != "" {
				flagE = stGreen.Render("E")
			} else {
				flagE = stDim.Render("·")
			}
			flags := flagT + flagA + flagS + flagE

			trCounts := fmt.Sprintf("%dT%dR", s.Tunnels, s.Routes)
			trCountsStyled := stDim.Render(fmt.Sprintf("%-5s", trCounts))
			healthDot := m.healthDot(s)

			bwOutRaw := tuiFormatBytes(s.BytesOut)
			bwInRaw := tuiFormatBytes(s.BytesIn)
			bwOut := strings.Repeat(" ", max(0, 6-len(bwOutRaw))) + tuiColorBytes(s.BytesOut)
			bwIn := strings.Repeat(" ", max(0, 6-len(bwInRaw))) + tuiColorBytes(s.BytesIn)
			uptime := tuiTruncate(tuiFormatUptime(s.CreatedAt), 7)

			var line string
			if narrow {
				line = fmt.Sprintf("  %-7s %-9s %-15s ", tuiTruncate(s.ID, 7), tuiTruncate(s.Hostname, 9), ips)
				line += flags + " " + trCountsStyled + " " + healthDot + " " + bwOut + " " + bwIn + " " + fmt.Sprintf("%-7s", uptime)
			} else {
				rttCell := stDim.Render("      ")
				if s.RTTMicros > 0 {
					rttMs := float64(s.RTTMicros) / 1000.0
					if rttMs >= 1 {
						rttCell = stCyan.Render(fmt.Sprintf("%4.0fms", rttMs))
					} else {
						rttCell = stCyan.Render(fmt.Sprintf("%4.1fms", rttMs))
					}
				}
				label := m.mgr.GetLabel(s.ID)
				labelStyled := ""
				if label != "" {
					labelStyled = stCyan.Render(tuiTruncate(label, 12))
				} else {
					labelStyled = strings.Repeat(" ", 12)
				}
				sp := m.sparks[s.ID]
				sparkStr := stDimmer.Render("        ")
				if sp != nil && sp.count > 0 {
					sparkStr = stCyan.Render(sp.render(8))
				}
				line = fmt.Sprintf("  %-7s %-9s %-15s", tuiTruncate(s.ID, 7), tuiTruncate(s.Hostname, 9), ips)
				line += "  " + flags + " " + trCountsStyled + " " + healthDot + "   " + rttCell + " " + bwOut + " " + bwIn + " " + sparkStr + " " + fmt.Sprintf("%-7s", uptime) + " " + labelStyled
			}

			if i == m.cursor {
				highlighted := stSelRow.Width(m.width).Render("▸ " + line[2:])
				b.WriteString(highlighted + "\n")
			} else {
				b.WriteString(line + "\n")
			}
		}

		// Feature 1: scroll indicator
		if len(m.sessions) > visRows {
			b.WriteString(stDim.Render(fmt.Sprintf("  (%d/%d)", m.cursor+1, len(m.sessions))))
			if endIdx < len(m.sessions) {
				b.WriteString(stDim.Render(" ▼ more"))
			}
			b.WriteString("\n")
		}
	}

	// Log panel
	b.WriteString("\n")
	m.renderLogPanel(b)

	b.WriteString("\n")
	b.WriteString(renderHelpBarWidth([]string{"↑/↓ up/dwn", "^T TUN", "^A TAP", "^S SK5", "^R R.SK5", "^K kill", "t/l/r +tun/+lis/+rte", "^Q quit"}, m.width))
	b.WriteString("\n")
	b.WriteString(renderHelpBarWidth([]string{"g/G log ↑/↓", "w/p dl/upl", "F cpy FP", "T topo", "n/N scan", "x exec", "U upgrade", "L label", "? help"}, m.width))
}

// ── Session Detail View ─────────────────────────────────────────────────────

func (m tuiModel) viewDetail(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	var sess *web.SessionInfo
	disconnected := false
	for i := range m.sessions {
		if m.sessions[i].ID == m.selected {
			sess = &m.sessions[i]
			break
		}
	}
	// Fall back to last-known data during reconnect — clearly mark disconnected.
	if sess == nil && m.lastSelected != nil {
		sess = m.lastSelected
		disconnected = true
	}

	if sess != nil {
		healthDot := m.healthDot(*sess)
		if disconnected {
			healthDot = stRed.Render("●")
		}
		sep := stDim.Render(" │ ")

		label := m.mgr.GetLabel(sess.ID)
		labelStr := ""
		if label != "" {
			labelStr = sep + stCyan.Render(label)
		}

		pidStr := ""
		if sess.PID > 0 {
			pidStr = sep + stDim.Render("PID:") + " " + fmt.Sprintf("%d", sess.PID)
		}

		ipsStr := strings.Join(sess.IPs, ", ")

		transportStr := stDim.Render("--")
		if sess.Transport != "" {
			transportStr = stCyan.Render(sess.Transport)
		}

		disconnTag := ""
		if disconnected {
			disconnTag = " " + stError.Render("[DISCONNECTED]")
		}

		b.WriteString("  " + healthDot + disconnTag + " " + tuiTruncate(sess.ID, 12) +
			sep + tuiTruncate(sess.Hostname, 14) +
			sep + tuiTruncate(sess.OS, 8) +
			sep + ipsStr +
			pidStr + sep + stDim.Render("Transport:") + " " + transportStr + labelStr + "\n")

		tunStr := stDim.Render("TUN --")
		if sess.TunActive {
			tunStr = stGreen.Bold(true).Render("TUN ▲")
		}
		tapStr := stDim.Render("TAP --")
		if sess.TapActive {
			tapAddr := m.mgr.TapAddr()
			if tapAddr != "" {
				tapStr = stGreen.Bold(true).Render("TAP " + tapAddr)
			} else {
				tapStr = stGreen.Bold(true).Render("TAP ▲")
			}
		}
		detailR := stDim.Render("R")
		if sess.RsocksAddr != "" {
			detailR = stBold.Render("R")
		}
		detailPlus := stDim.Render("+")
		if sess.RsocksAddr != "" && sess.SocksAddr != "" {
			detailPlus = stBold.Render("+")
		}
		detailSocksLabel := stDim.Render("SOCKS ")
		detailSocksVal := stDim.Render("--")
		if sess.SocksAddr != "" || sess.RsocksAddr != "" {
			detailSocksLabel = stBold.Render("SOCKS ")
			detailSocksVal = stGreen.Bold(true).Render("active")
		}

		rate := m.rates[sess.ID]
		rateStr := stDim.Render("--")
		if rate != nil && (rate.rateIn > 0 || rate.rateOut > 0) {
			rateStr = stCyan.Render(tuiFormatRate(rate.rateOut + rate.rateIn))
		}
		rttStr := stDim.Render("--")
		if sess.RTTMicros > 0 {
			rttMs := float64(sess.RTTMicros) / 1000.0
			if rttMs >= 1 {
				rttStr = stCyan.Render(fmt.Sprintf("%.0fms", rttMs))
			} else {
				rttStr = stCyan.Render(fmt.Sprintf("%.1fms", rttMs))
			}
		}

		b.WriteString("  " + tunStr + sep + tapStr + sep + detailR + detailPlus + detailSocksLabel + detailSocksVal +
			sep + stDim.Render("▲") + " " + tuiColorBytes(sess.BytesOut) + " " + stDim.Render("▼") + " " + tuiColorBytes(sess.BytesIn) +
			sep + stDim.Render("Rate:") + " " + rateStr +
			sep + stDim.Render("RTT:") + " " + rttStr +
			sep + stDim.Render("Up:") + " " + tuiFormatUptime(sess.CreatedAt) + "\n")
	} else {
		b.WriteString(stDim.Render("  Session data not available") + "\n")
	}

	b.WriteString("\n")

	// Tabs
	renderTab := func(label string, tab tuiDetailTab) string {
		if m.detailTab == tab {
			return stActiveTab.Render(" " + label + " ")
		}
		return stInactTab.Render(" " + label + " ")
	}
	b.WriteString("  " + renderTab("Tunnels", tuiTabTunnels) + "  " + renderTab("Listeners", tuiTabListeners) + "  " + renderTab("Routes", tuiTabRoutes) + "\n")
	b.WriteString(renderSep(m.width) + "\n")

	switch m.detailTab {
	case tuiTabTunnels:
		m.viewTunnels(b)
	case tuiTabListeners:
		m.viewListeners(b)
	default:
		m.viewRoutes(b)
	}

	if m.err != nil {
		b.WriteString("\n" + stError.Render("  ✗ "+m.err.Error()))
	}

	// Log panel
	b.WriteString("\n")
	m.renderLogPanel(b)

	b.WriteString("\n")
	b.WriteString(renderHelpBarWidth([]string{"↑/↓ up/dwn", "^T TUN", "^A TAP", "^S SK5", "^R R.SK5", "^K kill", "t/l/r +tun/+lis/+rte", "^Q quit"}, m.width))
	b.WriteString("\n")
	b.WriteString(renderHelpBarWidth([]string{"g/G log ↑/↓", "w/p dl/upl", "C chain", "T topo", "n/N scan", "x exec", "o hist", "P prof", "? help"}, m.width))
}

func (m tuiModel) viewTunnels(b *strings.Builder) {
	if len(m.tunnels) == 0 {
		b.WriteString(stDim.Render("  (no tunnels)") + "\n")
		return
	}

	hdr := fmt.Sprintf("  %-10s %-1s %-18s %-18s %-3s  %6s    %6s  %-6s",
		"ID", "D", "LISTEN", "REMOTE", "PRT", "▲OUT", "▼IN", "STATUS")
	b.WriteString(stHeader.Render(tuiTruncate(hdr, max(m.width-1, 10))) + "\n")

	visRows := m.visibleDetailRows()
	startIdx := max(0, min(m.scrollOffset, max(0, len(m.tunnels)-1)))
	endIdx := min(startIdx+visRows, len(m.tunnels))

	for i := startIdx; i < endIdx; i++ {
		t := m.tunnels[i]
		statusStr := stRed.Render("dead  ")
		if t.Pending {
			statusStr = stYellow.Render("pend… ")
		} else if t.Active {
			statusStr = stGreen.Render("active")
		} else if t.Error != "" {
			statusStr = stRed.Render("error ")
		}

		cols := fmt.Sprintf("%-10s %-1s %-18s %-18s %-3s",
			tuiTruncate(t.ID, 10),
			tuiDirIndicator(t.Direction),
			tuiTruncate(t.ListenAddr, 18),
			tuiTruncate(t.RemoteAddr, 18),
			t.Protocol)

		outStr := tuiColorBytes(t.BytesOut)
		inStr := tuiColorBytes(t.BytesIn)
		outPad := strings.Repeat(" ", max(0, 6-lipgloss.Width(outStr)))
		inPad := strings.Repeat(" ", max(0, 6-lipgloss.Width(inStr)))

		bwStr := "  " + outPad + outStr + "    " + inPad + inStr

		errSuffix := ""
		if t.Error != "" {
			errSuffix = " " + stError.Render(tuiTruncate(t.Error, 15))
		}

		if i == m.cursor {
			b.WriteString(stSelRow.Width(m.width).Render("▸ "+cols+bwStr+"  "+lipgloss.NewStyle().Render(statusStr)+errSuffix) + "\n")
		} else {
			b.WriteString("  " + cols + bwStr + "  " + statusStr + errSuffix + "\n")
		}
	}

	if len(m.tunnels) > visRows {
		b.WriteString(stDim.Render(fmt.Sprintf("  (%d/%d)", m.cursor+1, len(m.tunnels))) + "\n")
	}
}

func (m tuiModel) viewRoutes(b *strings.Builder) {
	if len(m.routes) == 0 {
		b.WriteString(stDim.Render("  (no routes)") + "\n")
		return
	}

	hdr := fmt.Sprintf("  %-30s %-7s", "CIDR", "STATUS")
	b.WriteString(stHeader.Render(hdr) + "\n")

	visRows := m.visibleDetailRows()
	startIdx := max(0, min(m.scrollOffset, max(0, len(m.routes)-1)))
	endIdx := min(startIdx+visRows, len(m.routes))

	for i := startIdx; i < endIdx; i++ {
		r := m.routes[i]
		statusStr := stRed.Render("dead  ")
		if r.Active {
			statusStr = stGreen.Render("active")
		}

		if i == m.cursor {
			b.WriteString(stSelRow.Width(m.width).Render(fmt.Sprintf("▸ %-30s %s", r.CIDR, statusStr)) + "\n")
		} else {
			b.WriteString(fmt.Sprintf("  %-30s %s", r.CIDR, statusStr) + "\n")
		}
	}

	if len(m.routes) > visRows {
		b.WriteString(stDim.Render(fmt.Sprintf("  (%d/%d)", m.cursor+1, len(m.routes))) + "\n")
	}
}

func (m tuiModel) viewListeners(b *strings.Builder) {
	if m.listenerMgr == nil {
		b.WriteString(stDim.Render("  (listener manager not available)") + "\n")
		return
	}
	listeners := m.listenerMgr.ListListeners()
	if len(listeners) == 0 {
		b.WriteString(stDim.Render("  (no listeners)") + "\n")
		return
	}

	hdr := fmt.Sprintf("  %-10s %-9s %-22s %-7s %-12s", "ID", "TRANSPORT", "ADDR", "TLS", "UP")
	b.WriteString(stHeader.Render(tuiTruncate(hdr, max(m.width-1, 10))) + "\n")

	visRows := m.visibleDetailRows()
	startIdx := max(0, min(m.scrollOffset, max(0, len(listeners)-1)))
	endIdx := min(startIdx+visRows, len(listeners))

	for i := startIdx; i < endIdx; i++ {
		l := listeners[i]
		tlsStr := stDim.Render("plain  ")
		if l.MTLS {
			tlsStr = stGreen.Bold(true).Render("[mTLS] ")
		} else if l.TLS {
			tlsStr = stGreen.Render("[TLS]  ")
		}
		createdStr := ""
		if t, err := time.Parse(time.RFC3339, l.CreatedAt); err == nil {
			createdStr = tuiFormatUptime(t.Format(time.RFC3339))
		}
		row := fmt.Sprintf("%-10s %-9s %-22s %s %-12s",
			tuiTruncate(l.ID, 10),
			tuiTruncate(l.Transport, 9),
			tuiTruncate(l.Addr, 22),
			tlsStr,
			createdStr,
		)
		if i == m.cursor {
			b.WriteString(stSelRow.Width(m.width).Render("▸ "+row) + "\n")
		} else {
			b.WriteString("  " + row + "\n")
		}
	}

	if len(listeners) > visRows {
		b.WriteString(stDim.Render(fmt.Sprintf("  (%d/%d)", m.cursor+1, len(listeners))) + "\n")
	}
}

// ── Confirm Delete ──────────────────────────────────────────────────────────

func (m tuiModel) viewConfirm(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")

	boxW := min(m.width-4, 50)
	if boxW < 30 {
		boxW = 30
	}

	content := strings.Join([]string{
		"",
		stConfirm.Render(fmt.Sprintf("  Delete %s?", m.confirmType)),
		"  " + m.confirmDetail,
		"",
		stDim.Render("  Press y to confirm, n or esc to cancel"),
		"",
	}, "\n")

	panel := stPanel.Width(boxW).Render(content)
	b.WriteString(panel + "\n\n")
	b.WriteString(renderHelpBar([]string{"y confirm", "n cancel", "esc cancel"}))
}

// Feature 5: kill confirm view
func (m tuiModel) viewConfirmKill(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")

	boxW := min(m.width-4, 60)
	if boxW < 30 {
		boxW = 30
	}

	content := strings.Join([]string{
		"",
		stError.Render("  KILL AGENT — PERMANENT TERMINATION"),
		"",
		stConfirm.Render("  Send MsgDie — agent exits and will NOT reconnect."),
		stConfirm.Render("  All tunnels, routes, SOCKS5, and TUN will be torn down."),
		"",
		stDim.Render(fmt.Sprintf("  Target: %s", tuiTruncate(m.selected, 20))),
		"",
		stDim.Render("  Press y to confirm, n or esc to cancel"),
		"",
	}, "\n")

	panel := stPanel.Width(boxW).Render(content)
	b.WriteString(panel + "\n\n")
	b.WriteString(renderHelpBar([]string{"y KILL", "n cancel", "esc cancel"}))
}

// Feature 4: exec history view
func (m tuiModel) viewExecHistory(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render("  Exec Output History") + "\n")
	b.WriteString(renderSep(m.width) + "\n")

	if len(m.execHistory) == 0 {
		b.WriteString(stDim.Render("  (no exec history)") + "\n")
	} else {
		visRows := min(m.height-14, len(m.execHistory))
		if visRows < 2 {
			visRows = 2
		}
		startIdx := max(0, min(m.scrollOffset, max(0, len(m.execHistory)-1)))
		endIdx := min(startIdx+visRows, len(m.execHistory))
		for i := startIdx; i < endIdx; i++ {
			e := m.execHistory[i]
			ts := e.ts.Format("15:04:05")
			cmd := tuiTruncate(e.command, max(m.width-18, 10))
			status := stGreen.Render("ok")
			if e.err != "" {
				status = stRed.Render("err")
			}
			line := fmt.Sprintf("  %s %s %s", ts, status, cmd)
			if i == m.cursor {
				b.WriteString(stSelRow.Width(m.width).Render("▸ "+line[2:]) + "\n")
			} else {
				b.WriteString(line + "\n")
			}
		}
		if len(m.execHistory) > visRows {
			b.WriteString(stDim.Render(fmt.Sprintf("  (%d/%d)", m.cursor+1, len(m.execHistory))) + "\n")
		}

		if m.cursor >= 0 && m.cursor < len(m.execHistory) {
			e := m.execHistory[m.cursor]
			b.WriteString("\n")
			b.WriteString(stDim.Render("  ── output ─────") + "\n")
			outLines := strings.Split(e.output, "\n")
			usedLines := 11 + visRows
			if len(m.execHistory) <= visRows {
				usedLines--
			}
			maxOut := m.height - usedLines
			if maxOut < 5 {
				maxOut = 5
			}
			scroll := m.execScroll
			if scroll > len(outLines)-maxOut {
				scroll = max(0, len(outLines)-maxOut)
			}
			endOut := min(scroll+maxOut, len(outLines))
			for _, line := range outLines[scroll:endOut] {
				line = strings.TrimRight(line, "\r")
				b.WriteString(stDim.Render("  ") + tuiTruncate(line, max(m.width-4, 10)) + "\n")
			}
			if scroll > 0 || endOut < len(outLines) {
				b.WriteString(stDim.Render(fmt.Sprintf("  ── lines %d-%d of %d ──", scroll+1, endOut, len(outLines))) + "\n")
			}
			if e.err != "" {
				b.WriteString(stError.Render("  err: "+tuiTruncate(e.err, max(m.width-8, 10))) + "\n")
			}
		}
	}

	b.WriteString("\n")
	b.WriteString(renderHelpBarWidth([]string{"↑/k up", "↓/j down", "PgUp/^U scroll up", "PgDn/^D scroll down", "esc back"}, m.width))
}

// Feature 6: label input view
func (m tuiModel) viewLabelInput(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render("  Set Session Label") + "\n")
	b.WriteString(stDim.Render(fmt.Sprintf("  Session: %s", tuiTruncate(m.selected, 20))) + "\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	boxW := min(m.width-8, 40)
	if boxW < 20 {
		boxW = 20
	}

	b.WriteString(stCyan.Bold(true).Render("▸ ") + stCyan.Bold(true).Render("Label (max 16 chars):") + "\n")
	b.WriteString(renderTextBoxValue(m.labelInput, m.labelPos, true, boxW) + "\n")

	b.WriteString("\n")
	b.WriteString(stDim.Render("  Empty to clear label") + "\n\n")
	b.WriteString(renderHelpBarWidth([]string{"enter save", "esc cancel"}, m.width))
}

// Feature 12: profile menu view
func (m tuiModel) viewProfileMenu(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render("  Tunnel Profiles") + "\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	if m.err != nil {
		b.WriteString(stError.Render("  ✗ "+m.err.Error()) + "\n\n")
	}

	b.WriteString("  " + stCyan.Render("s") + stDim.Render(" Save current tunnels as profile") + "\n\n")

	if len(m.profileList) == 0 {
		b.WriteString(stDim.Render("  (no saved profiles)") + "\n")
	} else {
		b.WriteString(stHeader.Render("  Saved profiles (enter to load):") + "\n")
		visRows := m.visibleModalRows()
		startIdx := max(0, min(m.scrollOffset, max(0, len(m.profileList)-1)))
		endIdx := min(startIdx+visRows, len(m.profileList))
		for i := startIdx; i < endIdx; i++ {
			name := m.profileList[i]
			entries := m.profiles[name]
			info := fmt.Sprintf("  %-20s %d tunnels", tuiTruncate(name, 20), len(entries))
			if i == m.profileIdx {
				b.WriteString(stSelRow.Width(m.width).Render("▸ "+info[2:]) + "\n")
			} else {
				b.WriteString(info + "\n")
			}
		}
		if len(m.profileList) > visRows {
			b.WriteString(stDim.Render(fmt.Sprintf("  (%d/%d)", m.profileIdx+1, len(m.profileList))) + "\n")
		}
	}

	b.WriteString("\n")
	b.WriteString(renderHelpBarWidth([]string{"s save", "enter load", "d delete", "↑/k ↓/j navigate", "esc back"}, m.width))
}

// Feature 12: profile name input view
func (m tuiModel) viewProfileNameForm(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render("  Save Tunnel Profile") + "\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	if m.err != nil {
		b.WriteString(stError.Render("  ✗ "+m.err.Error()) + "\n\n")
	}

	boxW := min(m.width-8, 40)
	if boxW < 20 {
		boxW = 20
	}

	b.WriteString(stCyan.Bold(true).Render("▸ ") + stCyan.Bold(true).Render("Profile Name:") + "\n")
	b.WriteString(m.renderTextBox(0, m.inputValues[0], boxW) + "\n")

	b.WriteString("\n")
	b.WriteString(stDim.Render(fmt.Sprintf("  Will save %d tunnels", len(m.tunnels))) + "\n\n")
	b.WriteString(renderHelpBarWidth([]string{"enter save", "esc cancel"}, m.width))
}

// ── Topology View ──────────────────────────────────────────────────────────

func (m tuiModel) viewTopology(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render("  Network Topology") + "\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	topo := m.mgr.BuildTopology()
	lines := strings.Split(strings.TrimRight(topo, "\n"), "\n")
	visRows := max(m.height-10, 5)
	scroll := m.topologyScroll
	maxScroll := max(0, len(lines)-visRows)
	if scroll > maxScroll {
		scroll = maxScroll
	}
	if scroll < 0 {
		scroll = 0
	}
	endIdx := min(scroll+visRows, len(lines))
	for _, line := range lines[scroll:endIdx] {
		b.WriteString(tuiTruncate(line, max(m.width-1, 10)) + "\n")
	}
	if len(lines) > visRows {
		b.WriteString(stDim.Render(fmt.Sprintf("  ── lines %d-%d of %d ──", scroll+1, endIdx, len(lines))) + "\n")
	}
	b.WriteString("\n")
	b.WriteString(renderHelpBarWidth([]string{"↑/↓ scroll", "g top", "esc back"}, m.width))
}

func (m tuiModel) viewSocksChain(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render("  SOCKS5 Chain") + "\n")
	b.WriteString(stDim.Render(fmt.Sprintf("  Session: %s", tuiTruncate(m.selected, 20))) + "\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	if m.err != nil {
		b.WriteString(stError.Render("  ✗ "+m.err.Error()) + "\n\n")
	}

	if len(m.socksChainSessions) == 0 {
		b.WriteString(stDim.Render("  No sessions in chain. Press 's' to add.") + "\n\n")
	} else {
		b.WriteString(stHeader.Render("  Chain order (traffic flows top → bottom):") + "\n\n")
		visRows := m.visibleModalRows()
		startIdx := max(0, min(m.scrollOffset, max(0, len(m.socksChainSessions)-1)))
		endIdx := min(startIdx+visRows, len(m.socksChainSessions))
		for i := startIdx; i < endIdx; i++ {
			sid := m.socksChainSessions[i]
			hostname := ""
			for _, s := range m.sessions {
				if s.ID == sid {
					hostname = s.Hostname
					break
				}
			}
			line := fmt.Sprintf("%d. %s%s", i+1, tuiTruncate(sid, 12),
				func() string {
					if hostname != "" {
						return " (" + tuiTruncate(hostname, 10) + ")"
					}
					return ""
				}())
			if i == m.cursor {
				b.WriteString(stSelRow.Width(m.width).Render("▸ "+line) + "\n")
			} else {
				b.WriteString("  " + line + "\n")
			}
		}
		if len(m.socksChainSessions) > visRows {
			b.WriteString(stDim.Render(fmt.Sprintf("  (%d/%d)", m.cursor+1, len(m.socksChainSessions))) + "\n")
		}
		b.WriteString("\n")
		b.WriteString(stDim.Render(fmt.Sprintf("  → SOCKS5 proxy: 127.0.0.1:%d", m.nextChainPort)) + "\n")
	}

	b.WriteString("\n")
	b.WriteString(renderHelpBarWidth([]string{"s add", "d remove", "↑/↓ navigate", "enter start", "esc back"}, m.width))
}

func (m tuiModel) viewSocksChainSelect(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render("  Select Session for Chain") + "\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	if len(m.sessions) == 0 {
		b.WriteString(stDim.Render("  No sessions available.") + "\n")
	} else {
		visRows := m.visibleModalRows()
		startIdx := max(0, min(m.scrollOffset, max(0, len(m.sessions)-1)))
		endIdx := min(startIdx+visRows, len(m.sessions))

		for i := startIdx; i < endIdx; i++ {
			s := m.sessions[i]
			inChain := false
			for _, id := range m.socksChainSessions {
				if id == s.ID {
					inChain = true
					break
				}
			}
			body := fmt.Sprintf("%-10s  %-14s", tuiTruncate(s.Hostname, 10), tuiTruncate(strings.Join(s.IPs, ","), 14))
			if i == m.cursor {
				prefix := "▸ "
				if inChain {
					prefix = "▸ ✓ "
				}
				b.WriteString(stSelRow.Width(m.width).Render(prefix+body) + "\n")
			} else {
				marker := "  "
				if inChain {
					marker = stGreen.Render("✓ ")
				}
				b.WriteString(marker + body + "\n")
			}
		}
		if len(m.sessions) > visRows {
			b.WriteString(stDim.Render(fmt.Sprintf("  (%d/%d)", m.cursor+1, len(m.sessions))) + "\n")
		}
	}

	b.WriteString("\n")
	b.WriteString(renderHelpBarWidth([]string{"enter add to chain", "g/G top/end", "esc back"}, m.width))
}

// ── Scan Results View ──────────────────────────────────────────────────────

func (m tuiModel) viewScanResults(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	title := "  Scan Results"
	if m.scanRunning {
		title += " " + stYellow.Render("(scanning...)")
	}
	b.WriteString(stAccent.Bold(true).Render(title) + "\n")
	b.WriteString(stDim.Render(fmt.Sprintf("  Session: %s", tuiTruncate(m.selected, 20))) + "\n")
	b.WriteString(renderSep(m.width) + "\n")

	if m.err != nil {
		b.WriteString(stError.Render("  ✗ "+m.err.Error()) + "\n")
	}

	if len(m.scanTargets) == 0 {
		if m.scanRunning {
			b.WriteString(stDim.Render("  Waiting for results...") + "\n")
		} else {
			b.WriteString(stDim.Render("  (no hosts discovered)") + "\n")
		}
	} else {
		// Enforce a true terminal line budget (each host takes 1 + len(ServiceDetails) lines).
		lineBudget := max(m.height-14, 5)
		startIdx := max(0, min(m.scrollOffset, max(0, len(m.scanTargets)-1)))
		// Ensure cursor target itself is inside [startIdx, endIdx).
		if m.cursor < startIdx {
			startIdx = m.cursor
		}
		linesUsed := 0
		rendered := 0
		for i := startIdx; i < len(m.scanTargets); i++ {
			t := m.scanTargets[i]
			cost := 1 + len(t.ServiceDetails)
			if rendered > 0 && linesUsed+cost > lineBudget {
				// If cursor hasn't been reached yet, advance startIdx forward instead.
				if i <= m.cursor {
					startIdx = m.cursor
					break
				}
				break
			}
			linesUsed += cost
			rendered++
		}

		linesUsed = 0
		rendered = 0
		for i := startIdx; i < len(m.scanTargets); i++ {
			t := m.scanTargets[i]
			cost := 1 + len(t.ServiceDetails)
			if rendered > 0 && linesUsed+cost > lineBudget {
				break
			}
			pivotMark := ""
			if t.Pivotable {
				pivotMark = " " + stGreen.Render("[PIVOT]")
			}
			note := m.mgr.GetHostNote(t.IP)
			noteSuffix := ""
			if note != "" {
				noteSuffix = " " + stCyan.Render("♦")
			}

			header := fmt.Sprintf("%-15s Services:%s%s", t.IP, pivotMark, noteSuffix)
			if i == m.cursor {
				b.WriteString(stSelRow.Width(m.width).Render("▸ "+header) + "\n")
			} else {
				b.WriteString("  " + header + "\n")
			}

			for _, svc := range t.ServiceDetails {
				detail := svc.Name
				if svc.Version != "" {
					detail += " " + svc.Version
				}
				portLine := fmt.Sprintf("      %d/tcp  open  %s", svc.Port, detail)
				if i == m.cursor {
					b.WriteString(stSelRow.Width(m.width).Render(portLine) + "\n")
				} else {
					b.WriteString(portLine + "\n")
				}
			}
			linesUsed += cost
			rendered++
		}

		if rendered < len(m.scanTargets) {
			b.WriteString(stDim.Render(fmt.Sprintf("  [%d/%d hosts]", m.cursor+1, len(m.scanTargets))) + "\n")
		}

		// Show note for selected host
		if m.cursor >= 0 && m.cursor < len(m.scanTargets) {
			note := m.mgr.GetHostNote(m.scanTargets[m.cursor].IP)
			if note != "" {
				b.WriteString("\n  " + stCyan.Render("Note: ") + tuiTruncate(note, max(m.width-10, 10)) + "\n")
			}
		}

		// Show suggested routes
		suggestions := m.mgr.SuggestRoutes(m.selected)
		if len(suggestions) > 0 {
			b.WriteString("\n" + stDim.Render("  Suggested routes: "+tuiTruncate(strings.Join(suggestions, ", "), max(m.width-22, 10))) + "\n")
		}
	}

	b.WriteString("\n")
	helpItems := []string{"a add route", "m note", "E export", "c clear", "esc back"}
	b.WriteString(renderHelpBarWidth(helpItems, m.width))
}

// ── Form View ───────────────────────────────────────────────────────────────

func (m tuiModel) viewForm(b *strings.Builder, title string) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	b.WriteString(stAccent.Bold(true).Render(fmt.Sprintf("  %s", title)))
	if len(m.inputFields) > 1 {
		b.WriteString(stFieldCtr.Render(fmt.Sprintf("  (Field %d/%d)", m.inputCursor+1, len(m.inputFields))))
	}
	b.WriteString("\n")
	b.WriteString(stDim.Render(fmt.Sprintf("  Session: %s", m.selected)) + "\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	if m.err != nil {
		b.WriteString(stError.Render("  ✗ "+m.err.Error()) + "\n\n")
	}

	isTunnelForm := title == "Add Tunnel"
	isScanForm := title == "Network Scan"

	if isTunnelForm {
		m.viewTunnelFormPaired(b)
	} else if isScanForm {
		boxW := min(m.width-8, 50)
		if boxW < 20 {
			boxW = 20
		}
		for i, field := range m.inputFields {
			m.renderFormField(b, i, field, m.inputValues[i], false, boxW)
			if i == 1 {
				preset := scanPresets[m.scanPresetIdx]
				b.WriteString(stDim.Render(fmt.Sprintf("    p: preset [%s]", preset.Name)) + "\n")
			}
			b.WriteString("\n")
		}
	} else {
		boxW := min(m.width-8, 50)
		if boxW < 20 {
			boxW = 20
		}
		for i, field := range m.inputFields {
			m.renderFormField(b, i, field, m.inputValues[i], false, boxW)
			b.WriteString("\n")
		}
	}

	var helpItems []string
	switch {
	case isTunnelForm:
		helpItems = []string{"enter submit", "tab/↓ next", "shift+tab/↑ prev", "space/←/→ toggle", "esc cancel"}
	case isScanForm:
		helpItems = []string{"enter scan", "tab/↓ next", "shift+tab/↑ prev", "p preset", "esc cancel"}
	case len(m.inputFields) > 1:
		helpItems = []string{"enter submit", "tab/↓ next", "shift+tab/↑ prev", "esc cancel"}
	default:
		helpItems = []string{"enter submit", "esc cancel"}
	}
	b.WriteString(renderHelpBarWidth(helpItems, m.width))
}

// viewTunnelFormPaired renders the tunnel form as two rows of paired fields
// (falling back to stacked single-column layout on narrow terminals).
// Row 1: Listen Address | Remote Address (text inputs)
// Row 2: Direction | Protocol (toggle selectors)
func (m tuiModel) viewTunnelFormPaired(b *strings.Builder) {
	// Direction options "[remote]  local   relay " need boxW >= 26.
	// Two paired boxes take 4 + (boxW+2) + 3 + (boxW+2) = 2*boxW + 11.
	const minToggleW = 26
	if m.width > 0 && m.width < 2*minToggleW+14 {
		boxW := min(max(m.width-8, 20), 46)
		m.renderFormField(b, 0, m.inputFields[0], m.inputValues[0], false, boxW)
		b.WriteString("\n")
		m.renderFormField(b, 1, m.inputFields[1], m.inputValues[1], false, boxW)
		b.WriteString("\n")
		m.renderToggleField(b, 2, m.inputFields[2], []string{"remote", "local", "relay"}, boxW)
		b.WriteString("\n")
		m.renderToggleField(b, 3, m.inputFields[3], []string{"tcp", "udp"}, boxW)
		b.WriteString("\n")
		return
	}

	colW := min((m.width-15)/2, 30)
	if colW < minToggleW {
		colW = minToggleW
	}
	gap := "   "

	// Row 1: Listen Address (0) | Remote Address (1)
	m.renderPairedLabels(b, 0, 1, colW, gap)
	m.renderPairedBoxes(b, 0, 1, colW, gap)
	b.WriteString("\n")

	// Row 2: Direction (2) | Protocol (3)
	m.renderPairedLabels(b, 2, 3, colW, gap)
	m.renderPairedToggleBoxes(b, 2, 3, colW, gap)
	b.WriteString("\n")
}

func (m tuiModel) renderToggleField(b *strings.Builder, idx int, field string, opts []string, boxW int) {
	label := field + ":"
	if idx == m.inputCursor {
		b.WriteString(stCyan.Bold(true).Render("▸ ") + stCyan.Bold(true).Render(label) + "\n")
	} else {
		b.WriteString("  " + stDim.Render(label) + "\n")
	}
	b.WriteString(m.renderToggleBox(idx, opts, boxW) + "\n")
}

func (m tuiModel) renderPairedLabels(b *strings.Builder, li, ri int, colW int, gap string) {
	lLabel := m.inputFields[li] + ":"
	rLabel := m.inputFields[ri] + ":"
	// Left box total rendered width is 4 ("    ") + colW + 2 ("┌" + "┐") = colW + 6.
	// Left label rendered width is 2 ("▸ " or "  ") + lipgloss.Width(lLabel).
	lPad := max(0, (colW+6)-(2+lipgloss.Width(lLabel)))

	if li == m.inputCursor {
		b.WriteString(stCyan.Bold(true).Render("▸ ") + stCyan.Bold(true).Render(lLabel))
	} else {
		b.WriteString("  " + stDim.Render(lLabel))
	}
	b.WriteString(strings.Repeat(" ", lPad) + gap)
	if ri == m.inputCursor {
		b.WriteString(stCyan.Bold(true).Render("▸ ") + stCyan.Bold(true).Render(rLabel))
	} else {
		b.WriteString("  " + stDim.Render(rLabel))
	}
	b.WriteString("\n")
}

func (m tuiModel) renderPairedBoxes(b *strings.Builder, li, ri int, colW int, gap string) {
	lBox := m.renderTextBox(li, m.inputValues[li], colW)
	rBox := m.renderTextBox(ri, m.inputValues[ri], colW)

	lLines := strings.Split(lBox, "\n")
	rLines := strings.Split(rBox, "\n")
	for i := 0; i < len(lLines) && i < len(rLines); i++ {
		pad := max(0, colW+6-lipgloss.Width(lLines[i]))
		b.WriteString(lLines[i] + strings.Repeat(" ", pad) + gap + rLines[i] + "\n")
	}
}

func (m tuiModel) renderPairedToggleBoxes(b *strings.Builder, li, ri int, colW int, gap string) {
	lOpts := []string{"remote", "local", "relay"}
	rOpts := []string{"tcp", "udp"}

	lBox := m.renderToggleBox(li, lOpts, colW)
	rBox := m.renderToggleBox(ri, rOpts, colW)

	lLines := strings.Split(lBox, "\n")
	rLines := strings.Split(rBox, "\n")
	for i := 0; i < len(lLines) && i < len(rLines); i++ {
		pad := max(0, colW+6-lipgloss.Width(lLines[i]))
		b.WriteString(lLines[i] + strings.Repeat(" ", pad) + gap + rLines[i] + "\n")
	}
}

func (m tuiModel) renderTextBox(idx int, value string, boxW int) string {
	focused := idx == m.inputCursor
	pos := len(value)
	if idx >= 0 && idx < len(m.inputPos) {
		pos = m.inputPos[idx]
	}
	return renderTextBoxValue(value, pos, focused, boxW)
}

// renderTextBoxValue renders a fixed-width single-line input box with horizontal
// sliding-window clipping around the cursor (showing ◀/▶ indicators when clipped)
// so long inputs never overflow or shatter box borders.
func renderTextBoxValue(value string, bytePos int, focused bool, boxW int) string {
	if boxW < 6 {
		boxW = 6
	}
	innerW := boxW - 2 // 1 space padding on each side inside │ ... │

	if bytePos < 0 {
		bytePos = 0
	}
	if bytePos > len(value) {
		bytePos = len(value)
	}

	runes := []rune(value)
	cursorRune := utf8.RuneCountInString(value[:bytePos])
	if cursorRune > len(runes) {
		cursorRune = len(runes)
	}

	var displayVal string
	var usedW int

	if !focused {
		clipped := tuiTruncate(value, innerW)
		displayVal = clipped
		usedW = lipgloss.Width(clipped)
	} else {
		// Reserve 1 cell for trailing block cursor when at end-of-line.
		totalRunes := len(runes)
		slotCount := totalRunes
		if cursorRune == totalRunes {
			slotCount++
		}

		// Compute visible window [winStart, winEnd) in rune indices that keeps cursorRune visible.
		winStart := 0
		winEnd := totalRunes

		// Helper to measure visual width of runes[a:b] + optional trailing cursor cell.
		sliceWidth := func(a, b int, includeEndCursor bool) int {
			w := lipgloss.Width(string(runes[a:b]))
			if includeEndCursor {
				w++
			}
			return w
		}

		fullW := sliceWidth(0, totalRunes, cursorRune == totalRunes)
		if fullW <= innerW {
			winStart = 0
			winEnd = totalRunes
		} else {
			// Window must fit within innerW, reserving 1 col each for ◀/▶ when needed.
			// Grow left/right around cursorRune.
			winStart = cursorRune
			winEnd = cursorRune
			if cursorRune < totalRunes {
				winEnd = cursorRune + 1
			}
			// First prefer showing text to the left of the cursor, then to the right.
			for {
				avail := innerW
				if winStart > 0 {
					avail-- // ◀ indicator
				}
				if winEnd < totalRunes || (cursorRune == totalRunes && winEnd == totalRunes && false) {
					avail-- // ▶ indicator
				}
				curW := sliceWidth(winStart, winEnd, cursorRune == totalRunes)
				expanded := false
				if winStart > 0 {
					nextW := lipgloss.Width(string(runes[winStart-1]))
					needLeft := 0
					if winStart-1 > 0 {
						needLeft = 1
					}
					needRight := 0
					if winEnd < totalRunes {
						needRight = 1
					}
					if curW+nextW <= innerW-needLeft-needRight {
						winStart--
						curW += nextW
						expanded = true
					}
				}
				if winEnd < totalRunes {
					nextW := lipgloss.Width(string(runes[winEnd]))
					needLeft := 0
					if winStart > 0 {
						needLeft = 1
					}
					needRight := 0
					if winEnd+1 < totalRunes {
						needRight = 1
					}
					if curW+nextW <= innerW-needLeft-needRight {
						winEnd++
						expanded = true
					}
				}
				if !expanded {
					_ = avail
					_ = slotCount
					break
				}
			}
		}

		hasLeft := winStart > 0
		hasRight := winEnd < totalRunes

		var mid strings.Builder
		if hasLeft {
			mid.WriteString(stDim.Render("◀"))
		}
		cursorStyle := lipgloss.NewStyle().Background(lipgloss.Color("86")).Foreground(lipgloss.Color("235")).Bold(true)
		for i := winStart; i < winEnd; i++ {
			ch := string(runes[i])
			if i == cursorRune {
				mid.WriteString(cursorStyle.Render(ch))
			} else {
				mid.WriteString(ch)
			}
		}
		if cursorRune == totalRunes {
			mid.WriteString(stCyan.Bold(true).Render("█"))
		}
		if hasRight {
			mid.WriteString(stDim.Render("▶"))
		}
		displayVal = mid.String()
		usedW = lipgloss.Width(displayVal)
	}

	padding := max(0, innerW-usedW)

	var sb strings.Builder
	if focused {
		sb.WriteString("    ┌" + strings.Repeat("─", boxW) + "┐\n")
		sb.WriteString("    │ " + displayVal + strings.Repeat(" ", padding) + " │\n")
		sb.WriteString("    └" + strings.Repeat("─", boxW) + "┘")
	} else {
		sb.WriteString(stFormBdr.Render("    ┌"+strings.Repeat("─", boxW)+"┐") + "\n")
		sb.WriteString(stFormBdr.Render("    │ ") + displayVal + stFormBdr.Render(strings.Repeat(" ", padding+1)+"│") + "\n")
		sb.WriteString(stFormBdr.Render("    └"+strings.Repeat("─", boxW)+"┘"))
	}
	return sb.String()
}

func (m tuiModel) renderToggleBox(idx int, options []string, boxW int) string {
	focused := idx == m.inputCursor
	value := m.inputValues[idx]

	var parts []string
	for _, opt := range options {
		if opt == value {
			if focused {
				parts = append(parts, stCyan.Bold(true).Render("["+opt+"]"))
			} else {
				parts = append(parts, "["+opt+"]")
			}
		} else {
			parts = append(parts, stDim.Render(" "+opt+" "))
		}
	}
	optStr := strings.Join(parts, " ")

	contentW := lipgloss.Width(optStr) + 2
	if contentW > boxW {
		boxW = contentW
	}

	var sb strings.Builder
	if focused {
		sb.WriteString("    ┌" + strings.Repeat("─", boxW) + "┐\n")
		sb.WriteString("    │ " + optStr + strings.Repeat(" ", max(0, boxW-1-lipgloss.Width(optStr))) + "│\n")
		sb.WriteString("    └" + strings.Repeat("─", boxW) + "┘")
	} else {
		sb.WriteString(stFormBdr.Render("    ┌"+strings.Repeat("─", boxW)+"┐") + "\n")
		sb.WriteString(stFormBdr.Render("    │ ") + optStr + stFormBdr.Render(strings.Repeat(" ", max(0, boxW-1-lipgloss.Width(optStr)))+"│") + "\n")
		sb.WriteString(stFormBdr.Render("    └"+strings.Repeat("─", boxW)+"┘"))
	}
	return sb.String()
}

// renderFormField renders a single-column form field (used for non-tunnel forms).
func (m tuiModel) renderFormField(b *strings.Builder, i int, field, value string, isToggle bool, boxW int) {
	label := field + ":"
	focused := i == m.inputCursor

	if focused {
		b.WriteString(stCyan.Bold(true).Render("▸ ") + stCyan.Bold(true).Render(label) + "\n")
	} else {
		b.WriteString("  " + stDim.Render(label) + "\n")
	}

	if isToggle {
		b.WriteString(m.renderToggleBox(i, []string{"tcp", "udp"}, boxW) + "\n")
	} else {
		b.WriteString(m.renderTextBox(i, value, boxW) + "\n")
	}
}

// ── Log Panel ───────────────────────────────────────────────────────────────

func (m tuiModel) renderLogPanel(b *strings.Builder) {
	b.WriteString(stDim.Render("  ── log ") + stDimmer.Render(strings.Repeat("─", max(0, m.width-14))) + "\n")
	entries := m.logs.all()
	if len(entries) == 0 {
		b.WriteString(stDimmer.Render("  (no recent activity)") + "\n")
		return
	}

	maxLines := 4
	total := len(entries)

	scroll := m.logScroll
	if scroll > total-maxLines {
		scroll = total - maxLines
	}
	if scroll < 0 {
		scroll = 0
	}
	end := total - scroll
	start := end - maxLines
	if start < 0 {
		start = 0
	}

	for _, e := range entries[start:end] {
		ts := e.ts.Format("15:04:05")
		b.WriteString(stDimmer.Render("  "+ts+" ") + stDim.Render(tuiTruncate(e.text, max(m.width-14, 4))) + "\n")
	}
}

// ── Help Overlay ─────────────────────────────────────────────────────────

func (m tuiModel) handleHelpKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "?", "esc", "q", "enter":
		m.helpPage = 0
		m.view = m.returnView
	case "right", "l", "n", "tab":
		m.helpPage = (m.helpPage + 1) % 3
	case "left", "h", "p":
		m.helpPage = (m.helpPage + 2) % 3
	}
	return m, nil
}

func (m tuiModel) viewHelpOverlay(b *strings.Builder) {
	m.renderCompactBanner(b)
	b.WriteString("\n")
	page := m.helpPage
	b.WriteString(stAccent.Bold(true).Render(fmt.Sprintf("  Keyboard Shortcuts — %d/3", page+1)) + "\n")
	b.WriteString(renderSep(m.width) + "\n\n")

	padKey := func(s string, w int) string {
		vis := lipgloss.Width(s)
		if vis >= w {
			return s
		}
		return s + strings.Repeat(" ", w-vis)
	}

	renderKeys := func(title string, keys [][2]string) {
		b.WriteString(stBold.Render("  "+title) + "\n")
		half := (len(keys) + 1) / 2
		for i := 0; i < half; i++ {
			lKey := stCyan.Render(padKey(keys[i][0], 8))
			lDesc := stDim.Render(fmt.Sprintf("%-26s", tuiTruncate(keys[i][1], 26)))
			row := fmt.Sprintf("    %s  %s", lKey, lDesc)
			if i+half < len(keys) {
				rKey := stCyan.Render(padKey(keys[i+half][0], 8))
				rDesc := stDim.Render(tuiTruncate(keys[i+half][1], 26))
				row += fmt.Sprintf("  %s  %s", rKey, rDesc)
			}
			b.WriteString(row + "\n")
		}
		b.WriteString("\n")
	}

	switch page {
	case 0:
		renderKeys("Navigation", [][2]string{
			{"↑/k", "Move up"},
			{"↓/j", "Move down"},
			{"Home/End", "Top / bottom"},
			{"g/G", "Log scroll up/down"},
			{"enter", "Select / confirm"},
			{"esc/q", "Back"},
			{"^Q/^C", "Quit"},
			{"Tab", "Switch tabs (detail)"},
			{"?", "This help"},
		})
	case 1:
		renderKeys("Session & Agent Controls", [][2]string{
			{"^T", "Toggle TUN"},
			{"^A", "Toggle TAP"},
			{"^S", "Toggle SOCKS5"},
			{"^R", "Toggle reverse SOCKS5"},
			{"S", "Sleep agent"},
			{"^K", "Stop agent (permanent)"},
			{"U", "Upgrade agent"},
			{"n/N", "Scan / scan results"},
			{"x", "Execute command"},
			{"w/p", "Download / upload file"},
			{"E", "Export engagement (list)"},
			{"L", "Set session label (list)"},
			{"T", "Network topology"},
			{"y", "Copy session ID"},
			{"F", "Copy server fingerprint"},
			{"l", "Add transport listener"},
		})
	case 2:
		renderKeys("Tunnel & Route Operations", [][2]string{
			{"t", "Add tunnel"},
			{"r", "Add route"},
			{"u", "Start stopped tunnel"},
			{"^N", "Stop active tunnel"},
			{"^D", "Delete tunnel/lis/route"},
			{"C", "SOCKS5 chain builder"},
			{"P", "Tunnel profiles"},
			{"o", "Exec output history"},
			{"Y", "Copy tunnel/route data"},
		})
	}

	b.WriteString(renderHelpBarWidth([]string{"→/n next page", "←/p prev page", "esc close"}, m.width))
}

// ── Feature 3: OSC 52 clipboard ─────────────────────────────────────────────

func (m *tuiModel) oscCopy(text string) {
	if cmd := findClipboardCmd(); cmd != "" {
		if copyToSystemClipboard(text, cmd) {
			return
		}
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(text))
	fmt.Fprintf(os.Stderr, "\x1b]52;c;%s\x07", encoded)
}

func findClipboardCmd() string {
	// Wayland clipboard (only when WAYLAND_DISPLAY is active)
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		if _, err := exec.LookPath("wl-copy"); err == nil {
			return "wl-copy"
		}
	}
	// X11 clipboard (only when DISPLAY is active)
	if os.Getenv("DISPLAY") != "" {
		for _, cmd := range []string{"xclip", "xsel"} {
			if _, err := exec.LookPath(cmd); err == nil {
				return cmd
			}
		}
	}
	// macOS / Windows / WSL native clipboards
	for _, cmd := range []string{"pbcopy", "clip.exe"} {
		if _, err := exec.LookPath(cmd); err == nil {
			return cmd
		}
	}
	return ""
}

func copyToSystemClipboard(text, cmd string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	var c *exec.Cmd
	switch cmd {
	case "wl-copy":
		c = exec.CommandContext(ctx, "wl-copy")
	case "xclip":
		c = exec.CommandContext(ctx, "xclip", "-selection", "clipboard")
	case "xsel":
		c = exec.CommandContext(ctx, "xsel", "--clipboard", "--input")
	case "pbcopy":
		c = exec.CommandContext(ctx, "pbcopy")
	case "clip.exe":
		c = exec.CommandContext(ctx, "clip.exe")
	default:
		return false
	}
	c.Stdin = strings.NewReader(text)
	return c.Run() == nil
}

// ── Feature 11: Health Score ────────────────────────────────────────────────

func (m tuiModel) healthDot(s web.SessionInfo) string {
	if !s.Active {
		return stRed.Render("●")
	}
	if s.RTTMicros > 0 && s.RTTMicros < 500000 { // < 500ms
		return stGreen.Render("●")
	}
	// Active but RTT unknown or > 500ms
	return stYellow.Render("●")
}

// ── Feature 12: Profile persistence ─────────────────────────────────────────

func (m *tuiModel) loadProfiles() {
	path := profilePath()
	data, err := os.ReadFile(path)
	if err != nil {
		return // File doesn't exist yet
	}
	profiles := make(map[string][]profileEntry)
	if err := json.Unmarshal(data, &profiles); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to parse profiles from %s: %v\n", path, err)
		return
	}
	m.profiles = profiles
}

func (m *tuiModel) saveProfiles() error {
	path := profilePath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create profile directory: %w", err)
	}
	data, err := json.MarshalIndent(m.profiles, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal profiles: %w", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("write profiles: %w", err)
	}
	return nil
}

func (m tuiModel) sortedProfileNames() []string {
	names := make([]string, 0, len(m.profiles))
	for name := range m.profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func profilePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".burrow", "profiles.json")
}

// ── Helpers ─────────────────────────────────────────────────────────────────

func renderSep(width int) string {
	w := min(width-4, 100)
	if w < 10 {
		w = 10
	}
	return stDim.Render("  " + strings.Repeat("─", w))
}

func renderHelpBar(items []string) string {
	return stDim.Render("  " + strings.Join(items, " │ "))
}

func renderHelpBarWidth(items []string, width int) string {
	line := "  " + strings.Join(items, " │ ")
	if width > 4 {
		line = tuiTruncate(line, width-1)
	}
	return stDim.Render(line)
}

func tuiShortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}

// stripANSI removes ANSI CSI/OSC escape sequences so untrusted remote output
// cannot corrupt TUI layout or truncate mid-escape sequence.
func stripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\x1b' && i+1 < len(s) {
			next := s[i+1]
			if next == '[' { // CSI sequence
				j := i + 2
				for j < len(s) && !(s[j] >= 0x40 && s[j] <= 0x7e) {
					j++
				}
				if j < len(s) {
					i = j + 1
					continue
				}
				break
			}
			if next == ']' { // OSC sequence terminated by BEL or ST
				j := i + 2
				for j < len(s) {
					if s[j] == '\x07' {
						j++
						break
					}
					if s[j] == '\x1b' && j+1 < len(s) && s[j+1] == '\\' {
						j += 2
						break
					}
					j++
				}
				i = j
				continue
			}
			i += 2
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func tuiFormatBytes(b int64) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
	)
	switch {
	case b >= GB:
		return fmt.Sprintf("%.1fG", float64(b)/float64(GB))
	case b >= MB:
		return fmt.Sprintf("%.1fM", float64(b)/float64(MB))
	case b >= KB:
		return fmt.Sprintf("%.1fK", float64(b)/float64(KB))
	default:
		return fmt.Sprintf("%dB", b)
	}
}

func tuiFormatRate(bytesPerSec float64) string {
	const (
		KB = 1024.0
		MB = KB * 1024
		GB = MB * 1024
	)
	switch {
	case bytesPerSec >= GB:
		return fmt.Sprintf("%.1fG/s", bytesPerSec/GB)
	case bytesPerSec >= MB:
		return fmt.Sprintf("%.1fM/s", bytesPerSec/MB)
	case bytesPerSec >= KB:
		return fmt.Sprintf("%.1fK/s", bytesPerSec/KB)
	case bytesPerSec > 0:
		return fmt.Sprintf("%.0fB/s", bytesPerSec)
	default:
		return "0B/s"
	}
}

func tuiColorBytes(b int64) string {
	text := tuiFormatBytes(b)
	const MB = 1024 * 1024
	switch {
	case b >= 100*MB:
		return stRed.Render(text)
	case b >= MB:
		return stYellow.Render(text)
	default:
		return stGreen.Render(text)
	}
}

func tuiFormatUptime(createdAt string) string {
	t, err := time.Parse(time.RFC3339, createdAt)
	if err != nil {
		return "?"
	}
	d := time.Since(t)
	if d < 0 {
		d = 0
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, minutes)
	case minutes > 0:
		return fmt.Sprintf("%dm", minutes)
	default:
		return "< 1m"
	}
}

func tuiDirIndicator(dir string) string {
	switch strings.ToLower(dir) {
	case "remote":
		return "R"
	case "local", "reverse":
		return "L"
	default:
		if len(dir) == 0 {
			return "?"
		}
		return string(dir[0])
	}
}

func tuiTruncate(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	clean := stripANSI(s)
	if lipgloss.Width(clean) <= maxLen {
		return clean
	}
	runes := []rune(clean)
	if maxLen <= 3 {
		var out strings.Builder
		w := 0
		for _, r := range runes {
			rw := lipgloss.Width(string(r))
			if w+rw > maxLen {
				break
			}
			out.WriteRune(r)
			w += rw
		}
		return out.String()
	}
	target := maxLen - 3
	var out strings.Builder
	w := 0
	for _, r := range runes {
		rw := lipgloss.Width(string(r))
		if w+rw > target {
			break
		}
		out.WriteRune(r)
		w += rw
	}
	return out.String() + "..."
}

// tuiShortFingerprint returns the first n colon-separated hex pairs from a
// full SHA-256 fingerprint. e.g. tuiShortFingerprint("AB:CD:EF:01:23:...", 4)
// returns "AB:CD:EF:01" (first 4 bytes, 11 chars).
func tuiShortFingerprint(fp string, pairs int) string {
	count := 0
	for i, c := range fp {
		if c == ':' {
			count++
			if count == pairs {
				return fp[:i]
			}
		}
	}
	return fp
}

// ── RunTUI ──────────────────────────────────────────────────────────────────

// RunTUI launches the interactive TUI dashboard, talking directly to the
// session.Manager in-process (no HTTP). Blocks until the user exits.
// fingerprint is the server TLS certificate SHA-256 fingerprint to display
// in the dashboard header; pass empty string when TLS is disabled.
func RunTUI(mgr *session.Manager, listenerMgr web.ListenerProvider, fingerprint string, logBuf *tuiLogCapture) error {
	sp := spinner.New()
	sp.Spinner = spinner.Spinner{
		Frames: []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"},
		FPS:    100 * time.Millisecond,
	}
	sp.Style = stCyan

	m := tuiModel{
		mgr:               mgr,
		listenerMgr:       listenerMgr,
		rates:             make(map[string]*rateSnapshot),
		sparks:            make(map[string]*sparkData),
		logs:              newLogRing(50),
		startTime:         time.Now(),
		spinner:           sp,
		profiles:          make(map[string][]profileEntry),
		serverFingerprint: fingerprint,
		serverLogBuf:      logBuf,
		nextChainPort:     1090,
	}

	// Feature 12: load saved profiles
	m.loadProfiles()

	p := tea.NewProgram(m, tea.WithAltScreen())

	// Feature 2: EventBus wiring — subscribe and forward events as tea.Msg
	if eb := mgr.GetEventBus(); eb != nil {
		ch := eb.Subscribe()
		go func() {
			for evt := range ch {
				p.Send(tuiEventMsg{event: evt})
			}
		}()
		// Note: we don't unsubscribe here because when p.Run() returns,
		// the server is about to shut down anyway.
	}

	_, err := p.Run()
	return err
}
