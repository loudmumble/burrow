//go:build linux

package netstack

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"
)

type icmpRequest struct {
	srcIP [4]byte
	ts    time.Time
}

type icmpSendJob struct {
	data []byte
	addr syscall.SockaddrInet4
}

type ICMPForwarder struct {
	fd      int
	mu      sync.Mutex
	closed  bool
	onReply func(reply []byte)
	done    chan struct{}

	reqMu  sync.RWMutex
	reqMap map[reqKey]icmpRequest

	sendCh chan icmpSendJob
}

type reqKey struct {
	dst [4]byte
	id  uint16
}

const (
	icmpSendQueueSize = 4096
)

func NewICMPForwarder(onReply func([]byte)) (*ICMPForwarder, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_NONBLOCK, syscall.IPPROTO_ICMP)
	if err != nil {
		return nil, fmt.Errorf("icmp forwarder: socket: %w", err)
	}

	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4<<20); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("icmp forwarder: sndbuf: %w", err)
	}

	tv := syscall.Timeval{Sec: 1, Usec: 0}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("icmp forwarder: setsockopt: %w", err)
	}

	f := &ICMPForwarder{
		fd:      fd,
		onReply: onReply,
		done:    make(chan struct{}),
		reqMap:  make(map[reqKey]icmpRequest),
		sendCh:  make(chan icmpSendJob, icmpSendQueueSize),
	}

	go f.sendLoop()
	go f.readLoop()
	go f.pruneLoop()

	return f, nil
}

func (f *ICMPForwarder) Send(packet []byte) error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return fmt.Errorf("icmp forwarder: closed")
	}
	f.mu.Unlock()

	if len(packet) < 28 {
		return fmt.Errorf("icmp forwarder: packet too short")
	}

	ihl := int(packet[0]&0x0F) * 4
	if len(packet) < ihl+8 {
		return fmt.Errorf("icmp forwarder: invalid IP header length")
	}
	if packet[0]>>4 != 4 {
		return fmt.Errorf("icmp forwarder: not IPv4")
	}
	if packet[9] != 1 {
		return fmt.Errorf("icmp forwarder: not ICMP")
	}

	var srcIP [4]byte
	copy(srcIP[:], packet[12:16])
	var dstIP [4]byte
	copy(dstIP[:], packet[16:20])

	icmpID := uint16(packet[ihl+4])<<8 | uint16(packet[ihl+5])

	key := reqKey{dst: dstIP, id: icmpID}
	f.reqMu.Lock()
	f.reqMap[key] = icmpRequest{srcIP: srcIP, ts: time.Now()}
	f.reqMu.Unlock()

	icmpPayload := make([]byte, len(packet[ihl:]))
	copy(icmpPayload, packet[ihl:])

	job := icmpSendJob{
		data: icmpPayload,
	}
	copy(job.addr.Addr[:], dstIP[:])

	select {
	case f.sendCh <- job:
		return nil
	default:
		return fmt.Errorf("icmp forwarder: send queue full (%d pending)", len(f.sendCh))
	}
}

func (f *ICMPForwarder) sendLoop() {
	for {
		select {
		case <-f.done:
			return
		case job := <-f.sendCh:
			if err := syscall.Sendto(f.fd, job.data, 0, &job.addr); err != nil {
				if !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EWOULDBLOCK) {
					// Non-recoverable error — log is too heavy here, just skip.
				}
			}
		}
	}
}

func (f *ICMPForwarder) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	f.mu.Unlock()

	close(f.done)
	return syscall.Close(f.fd)
}

func (f *ICMPForwarder) readLoop() {
	buf := make([]byte, 1500)

	for {
		select {
		case <-f.done:
			return
		default:
		}

		n, _, err := syscall.Recvfrom(f.fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				select {
				case <-f.done:
					return
				case <-time.After(1 * time.Millisecond):
				}
				continue
			}
			f.mu.Lock()
			closed := f.closed
			f.mu.Unlock()
			if closed {
				return
			}
			continue
		}

		if n < 20 {
			continue
		}

		if buf[0]>>4 != 4 {
			continue
		}

		ihl := int(buf[0]&0x0F) * 4
		if ihl < 20 || n < ihl+8 {
			continue
		}

		if buf[ihl] != 0 {
			continue
		}

		icmpID := uint16(buf[ihl+4])<<8 | uint16(buf[ihl+5])
		var srcIP [4]byte
		copy(srcIP[:], buf[12:16])

		key := reqKey{dst: srcIP, id: icmpID}
		f.reqMu.RLock()
		req, ok := f.reqMap[key]
		f.reqMu.RUnlock()

		if !ok {
			continue
		}

		reply := make([]byte, n)
		copy(reply, buf[:n])

		copy(reply[16:20], req.srcIP[:])

		reply[8] = 64

		binary.BigEndian.PutUint16(reply[10:12], 0)
		csum := internetChecksum(reply[:ihl])
		binary.BigEndian.PutUint16(reply[10:12], csum)

		if f.onReply != nil {
			f.onReply(reply)
		}
	}
}

func (f *ICMPForwarder) pruneLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-f.done:
			return
		case <-ticker.C:
			now := time.Now()
			f.reqMu.Lock()
			for k, v := range f.reqMap {
				if now.Sub(v.ts) > 60*time.Second {
					delete(f.reqMap, k)
				}
			}
			f.reqMu.Unlock()
		}
	}
}

func IsICMPEchoRequest(packet []byte) bool {
	if len(packet) < 28 {
		return false
	}
	if packet[0]>>4 != 4 {
		return false
	}
	if packet[9] != 1 {
		return false
	}
	ihl := int(packet[0]&0x0F) * 4
	if len(packet) < ihl+8 {
		return false
	}
	return packet[ihl] == 8
}
