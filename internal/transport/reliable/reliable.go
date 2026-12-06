// Package reliable provides a lightweight sliding-window ARQ (Automatic Repeat
// reQuest) reliability shim over unreliable datagram/packet endpoints. It is
// shared by Burrow's low-bandwidth covert transports (DNS, DoH, ICMP) so that
// yamux sessions survive packet loss, duplication, and reordering.
//
// Wire packet format (10-byte header + payload):
//
//	Byte  0:     Flags (bit 0 = DATA, bit 1 = ACK, bit 2 = FIN)
//	Bytes 1..4:  Seq   (uint32 big-endian, packet sequence number)
//	Bytes 5..8:  Ack   (uint32 big-endian, cumulative next expected seq)
//	Byte  9:     SACK  (uint8 bitmask of out-of-order packets at Ack+1..Ack+8)
//	Bytes 10..:  Payload (0..MaxPayload bytes)
package reliable

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const (
	// HeaderSize is the fixed wire header size in bytes.
	HeaderSize = 10

	flagData byte = 1 << 0
	flagACK  byte = 1 << 1
	flagFIN  byte = 1 << 2
)

// PacketEndpoint is an unreliable packet channel carrying discrete datagrams.
// Implementations must return each received datagram intact without coalescing.
type PacketEndpoint interface {
	SendPacket(pkt []byte) error
	RecvPacket() ([]byte, error)
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
}

// Config tunes the ARQ sliding window and retransmission timers.
type Config struct {
	MaxPayload         int           // max application payload bytes per packet (default 1000)
	WindowSize         int           // max unacked packets in flight (default 16)
	RetransmitInterval time.Duration // initial retransmit timeout (default 150ms)
	MaxRTO             time.Duration // upper bound on backoff RTO (default 2s)
	MaxRetries         int           // max retransmits per packet before closing (default 40)
}

func (c Config) withDefaults() Config {
	if c.MaxPayload <= 0 {
		c.MaxPayload = 1000
	}
	if c.WindowSize <= 0 {
		c.WindowSize = 16
	}
	if c.RetransmitInterval <= 0 {
		c.RetransmitInterval = 150 * time.Millisecond
	}
	if c.MaxRTO <= 0 {
		c.MaxRTO = 2 * time.Second
	}
	if c.MaxRetries <= 0 {
		c.MaxRetries = 40
	}
	return c
}

type sentPacket struct {
	seq     uint32
	flags   byte
	payload []byte
	sentAt  time.Time
	rto     time.Duration
	retries int
	sacked  bool
}

// Conn implements net.Conn with reliable, ordered, duplicate-free delivery
// over an unreliable PacketEndpoint.
type Conn struct {
	ep  PacketEndpoint
	cfg Config

	mu sync.Mutex

	// Send state
	sendNext   uint32
	unacked    map[uint32]*sentPacket
	winNotify  chan struct{} // signaled when window opens or conn closes
	writeMu    sync.Mutex    // serializes Write callers

	// Receive state
	recvNext    uint32
	recvOOOBuf  map[uint32][]byte // out-of-order packets waiting for gap fill
	readBuf     []byte            // contiguous delivered plaintext awaiting Read
	readEOF     bool
	finReceived bool
	finSeq      uint32
	finAt       time.Time
	readNotify  chan struct{} // signaled when readBuf has data, EOF, or closed

	// Lifecycle
	closed    bool
	closeCh   chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	// Deadlines
	deadlineMu      sync.Mutex
	readDeadline    time.Time
	writeDeadline   time.Time
	deadlineChanged chan struct{}
}

// NewConn wraps an unreliable PacketEndpoint in a reliable net.Conn.
func NewConn(ep PacketEndpoint, cfg Config) *Conn {
	cfg = cfg.withDefaults()
	c := &Conn{
		ep:              ep,
		cfg:             cfg,
		unacked:         make(map[uint32]*sentPacket),
		winNotify:       make(chan struct{}, 1),
		recvOOOBuf:      make(map[uint32][]byte),
		readNotify:      make(chan struct{}, 1),
		closeCh:         make(chan struct{}),
		deadlineChanged: make(chan struct{}, 1),
	}
	c.wg.Add(2)
	go c.recvLoop()
	go c.retransmitLoop()
	return c
}

func signalChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func encodePacket(flags byte, seq, ack uint32, sack byte, payload []byte) []byte {
	pkt := make([]byte, HeaderSize+len(payload))
	pkt[0] = flags
	binary.BigEndian.PutUint32(pkt[1:5], seq)
	binary.BigEndian.PutUint32(pkt[5:9], ack)
	pkt[9] = sack
	copy(pkt[HeaderSize:], payload)
	return pkt
}

func decodePacket(pkt []byte) (flags byte, seq, ack uint32, sack byte, payload []byte, ok bool) {
	if len(pkt) < HeaderSize {
		return 0, 0, 0, 0, nil, false
	}
	flags = pkt[0]
	seq = binary.BigEndian.Uint32(pkt[1:5])
	ack = binary.BigEndian.Uint32(pkt[5:9])
	sack = pkt[9]
	payload = pkt[HeaderSize:]
	return flags, seq, ack, sack, payload, true
}

// computeSACKLocked builds the 8-bit SACK mask for recvNext+1 .. recvNext+8.
// Caller must hold c.mu.
func (c *Conn) computeSACKLocked() byte {
	var mask byte
	for i := uint32(0); i < 8; i++ {
		if _, ok := c.recvOOOBuf[c.recvNext+1+i]; ok {
			mask |= 1 << i
		}
	}
	return mask
}

// sendACK sends a standalone ACK packet reflecting current recvNext and SACK.
func (c *Conn) sendACK() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	ack := c.recvNext
	sack := c.computeSACKLocked()
	c.mu.Unlock()

	pkt := encodePacket(flagACK, 0, ack, sack, nil)
	_ = c.ep.SendPacket(pkt)
}

func (c *Conn) recvLoop() {
	defer c.wg.Done()
	for {
		raw, err := c.ep.RecvPacket()
		if err != nil {
			c.mu.Lock()
			c.readEOF = true
			c.mu.Unlock()
			signalChan(c.readNotify)
			signalChan(c.winNotify)
			return
		}

		flags, seq, ack, sack, payload, ok := decodePacket(raw)
		if !ok {
			continue
		}

		needACK := false

		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}

		// 1. Process cumulative ACK + SACK bitmask.
		if flags&flagACK != 0 {
			ackedAny := false
			for s := range c.unacked {
				if seqBefore(s, ack) {
					delete(c.unacked, s)
					ackedAny = true
				}
			}
			for i := uint32(0); i < 8; i++ {
				if sack&(1<<i) != 0 {
					if sp, exists := c.unacked[ack+1+i]; exists {
						sp.sacked = true
					}
				}
			}
			if ackedAny {
				signalChan(c.winNotify)
			}
		}

		// 2. Process DATA payload with in-order reassembly and duplicate suppression.
		if flags&flagData != 0 {
			needACK = true
			if seq == c.recvNext {
				if len(payload) > 0 {
					c.readBuf = append(c.readBuf, payload...)
				}
				c.recvNext++
				// Drain any contiguous out-of-order packets now unblocked.
				for {
					nextData, hasNext := c.recvOOOBuf[c.recvNext]
					if !hasNext {
						break
					}
					delete(c.recvOOOBuf, c.recvNext)
					if len(nextData) > 0 {
						c.readBuf = append(c.readBuf, nextData...)
					}
					c.recvNext++
				}
				signalChan(c.readNotify)
			} else if seqAfter(seq, c.recvNext) && seqDiff(seq, c.recvNext) < uint32(c.cfg.WindowSize*2) {
				// Out-of-order packet within window — buffer copy if not already buffered.
				if _, exists := c.recvOOOBuf[seq]; !exists {
					cp := make([]byte, len(payload))
					copy(cp, payload)
					c.recvOOOBuf[seq] = cp
				}
			}
			// seq < recvNext is a duplicate; drop payload, still send ACK.
		}

		// 3. Process FIN (defer EOF briefly so reordered pre-FIN packets can arrive,
		// bounded by retransmitLoop so lost pre-FIN packets cannot hang Read forever).
		if flags&flagFIN != 0 {
			if !c.finReceived {
				c.finAt = time.Now()
			}
			c.finReceived = true
			c.finSeq = seq
			needACK = true
		}
		if c.finReceived && !seqAfter(c.finSeq, c.recvNext) {
			c.readEOF = true
			signalChan(c.readNotify)
		}
		c.mu.Unlock()

		if needACK {
			c.sendACK()
		}
	}
}

func (c *Conn) retransmitLoop() {
	defer c.wg.Done()
	tickInterval := c.cfg.RetransmitInterval / 2
	if tickInterval < 10*time.Millisecond {
		tickInterval = 10 * time.Millisecond
	}
	finGrace := c.cfg.RetransmitInterval * 4
	if finGrace < 200*time.Millisecond {
		finGrace = 200 * time.Millisecond
	}
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.closeCh:
			return
		case <-ticker.C:
			now := time.Now()
			var toResend [][]byte
			var failed bool

			c.mu.Lock()
			if c.closed {
				c.mu.Unlock()
				return
			}
			if c.finReceived && !c.readEOF && now.Sub(c.finAt) >= finGrace {
				c.readEOF = true
				signalChan(c.readNotify)
			}
			ack := c.recvNext
			sack := c.computeSACKLocked()
			for _, sp := range c.unacked {
				if sp.sacked {
					continue
				}
				if now.Sub(sp.sentAt) >= sp.rto {
					sp.retries++
					if sp.retries > c.cfg.MaxRetries {
						failed = true
						break
					}
					sp.sentAt = now
					sp.rto = sp.rto * 3 / 2
					if sp.rto > c.cfg.MaxRTO {
						sp.rto = c.cfg.MaxRTO
					}
					toResend = append(toResend, encodePacket(sp.flags|flagACK, sp.seq, ack, sack, sp.payload))
				}
			}
			c.mu.Unlock()

			if failed {
				go c.Close()
				return
			}
			for _, pkt := range toResend {
				_ = c.ep.SendPacket(pkt)
			}
		}
	}
}

// Read returns ordered, deduplicated stream bytes from the peer.
func (c *Conn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.readBuf) > 0 {
			n := copy(p, c.readBuf)
			c.readBuf = c.readBuf[n:]
			c.mu.Unlock()
			return n, nil
		}
		if c.readEOF || c.closed {
			c.mu.Unlock()
			return 0, io.EOF
		}
		c.mu.Unlock()

		c.deadlineMu.Lock()
		dl := c.readDeadline
		c.deadlineMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timerCh = timer.C
		}

		select {
		case <-c.readNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-c.deadlineChanged:
			if timer != nil {
				timer.Stop()
			}
		case <-c.closeCh:
			if timer != nil {
				timer.Stop()
			}
			// Drain any buffered data before returning EOF.
			c.mu.Lock()
			if len(c.readBuf) > 0 {
				n := copy(p, c.readBuf)
				c.readBuf = c.readBuf[n:]
				c.mu.Unlock()
				return n, nil
			}
			c.mu.Unlock()
			return 0, io.EOF
		case <-timerCh:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

// Write fragments p into MaxPayload-sized reliable packets and sends them
// subject to the sliding window.
func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > c.cfg.MaxPayload {
			chunk = chunk[:c.cfg.MaxPayload]
		}

		// Wait for send window space.
		for {
			c.mu.Lock()
			if c.closed {
				c.mu.Unlock()
				return total, net.ErrClosed
			}
			if len(c.unacked) < c.cfg.WindowSize {
				seq := c.sendNext
				c.sendNext++
				cp := make([]byte, len(chunk))
				copy(cp, chunk)
				ack := c.recvNext
				sack := c.computeSACKLocked()
				c.unacked[seq] = &sentPacket{
					seq:     seq,
					flags:   flagData,
					payload: cp,
					sentAt:  time.Now(),
					rto:     c.cfg.RetransmitInterval,
				}
				c.mu.Unlock()

				pkt := encodePacket(flagData|flagACK, seq, ack, sack, cp)
				if err := c.ep.SendPacket(pkt); err != nil {
					// Even if the initial send fails transiently on an unreliable link,
					// only treat endpoint closure as fatal.
					if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
						return total, err
					}
				}
				total += len(chunk)
				p = p[len(chunk):]
				break
			}
			c.mu.Unlock()

			c.deadlineMu.Lock()
			dl := c.writeDeadline
			c.deadlineMu.Unlock()

			var timer *time.Timer
			var timerCh <-chan time.Time
			if !dl.IsZero() {
				d := time.Until(dl)
				if d <= 0 {
					return total, os.ErrDeadlineExceeded
				}
				timer = time.NewTimer(d)
				timerCh = timer.C
			}

			select {
			case <-c.winNotify:
				if timer != nil {
					timer.Stop()
				}
			case <-c.closeCh:
				if timer != nil {
					timer.Stop()
				}
				return total, net.ErrClosed
			case <-timerCh:
				return total, os.ErrDeadlineExceeded
			}
		}
	}
	return total, nil
}

// Close sends a best-effort FIN packet, closes the underlying PacketEndpoint,
// and unblocks any pending Read/Write calls.
func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		ack := c.recvNext
		seq := c.sendNext
		c.mu.Unlock()

		// Best-effort FIN notification to peer.
		_ = c.ep.SendPacket(encodePacket(flagFIN|flagACK, seq, ack, 0, nil))

		close(c.closeCh)
		signalChan(c.readNotify)
		signalChan(c.winNotify)
		signalChan(c.deadlineChanged)

		err = c.ep.Close()
		c.wg.Wait()
	})
	return err
}

func (c *Conn) LocalAddr() net.Addr  { return c.ep.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.ep.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.deadlineMu.Unlock()
	signalChan(c.deadlineChanged)
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	signalChan(c.winNotify)
	return nil
}

// Wrap-around-safe uint32 sequence comparisons (RFC 1982 serial arithmetic).
func seqBefore(a, b uint32) bool { return int32(a-b) < 0 }
func seqAfter(a, b uint32) bool  { return int32(a-b) > 0 }
func seqDiff(a, b uint32) uint32 { return a - b }
