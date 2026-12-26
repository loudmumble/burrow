// Package protocol defines the binary message framing and typed payloads
// for agent-proxy communication in Burrow.
//
// Frame format: [type:1][length:4 big-endian][payload:length]
// All structured payloads are JSON-encoded for simplicity and debuggability.
package protocol

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// MaxPayloadSize is the maximum payload for upgrade transfers (30 MB).
// Regular control messages are capped at MaxControlPayloadSize.
const MaxPayloadSize = 30 << 20

// MaxControlPayloadSize is the maximum payload for control messages.
// Upgrade (MsgUpgrade/MsgUpgradeAck) is exempt and allowed up to MaxPayloadSize.
const MaxControlPayloadSize = 1 << 20 // 1 MB

// frameHeaderSize is type (1 byte) + length (4 bytes).
const frameHeaderSize = 5

// StreamType identifies the purpose of a yamux data stream.
const (
	StreamTUN           = 0x01
	StreamRemoteTunnel   = 0x02
	StreamTAP            = 0x03
	StreamReverseSOCKS5  = 0x05 // TCP relay for Reverse SOCKS5
	StreamTUNConn        = 0x06 // per-connection TUN stream (TCP/UDP/ICMP)
	StreamReverseSOCKS5UDP = 0x07 // UDP relay for Reverse SOCKS5
	StreamAgentRelay       = 0x08 // agent-to-agent chained relay stream
)

// ProxySubtype identifies the type of proxy stream (used within SOCKS5 connections).
const (
	ProxyTCP  = 0x00
	ProxyUDP  = 0x01
	ProxyScan = 0x04
)

// MessageType identifies the kind of protocol message.
type MessageType uint8

const (
	// MsgHandshake is sent by the agent to identify itself.
	MsgHandshake MessageType = 0x01
	// MsgHandshakeAck is sent by the proxy to acknowledge and assign a session ID.
	MsgHandshakeAck MessageType = 0x02

	// MsgTunnelRequest is sent by the proxy to request a tunnel.
	MsgTunnelRequest MessageType = 0x10
	// MsgTunnelAck is sent by the agent to confirm a tunnel is active.
	MsgTunnelAck MessageType = 0x11
	// MsgTunnelClose is sent by either side to close a tunnel.
	MsgTunnelClose MessageType = 0x12

	// MsgRouteAdd is sent by the proxy to add a network route.
	MsgRouteAdd MessageType = 0x20
	// MsgRouteRemove is sent by the proxy to remove a network route.
	MsgRouteRemove MessageType = 0x21

	// MsgListenerRequest is sent by the proxy to request a listener on the agent.
	MsgListenerRequest MessageType = 0x30
	// MsgListenerAck is sent by the agent to confirm a listener is active.
	MsgListenerAck MessageType = 0x31

	// MsgPing is a keepalive request.
	MsgPing MessageType = 0x40
	// MsgPong is a keepalive response.
	MsgPong MessageType = 0x41

	// MsgTunStart is sent by the proxy to request TUN mode activation.
	MsgTunStart MessageType = 0x50
	// MsgTunStartAck is sent by the agent to confirm TUN mode is active.
	MsgTunStartAck MessageType = 0x51
	// MsgTunStop is sent by the proxy to deactivate TUN mode.
	MsgTunStop MessageType = 0x52

	// MsgTapStart is sent by the proxy to request TAP (L2) mode activation.
	MsgTapStart MessageType = 0x53
	// MsgTapStartAck is sent by the agent to confirm TAP mode is active.
	MsgTapStartAck MessageType = 0x54
	// MsgTapStop is sent by the proxy to deactivate TAP mode.
	MsgTapStop MessageType = 0x55

	// MsgExecRequest is sent by the proxy to request command execution on the agent.
	MsgExecRequest MessageType = 0x60
	// MsgExecResponse is sent by the agent with command execution results.
	MsgExecResponse MessageType = 0x61

	// MsgFileDownloadRequest is sent by the proxy to request a file download from the agent.
	MsgFileDownloadRequest MessageType = 0x70
	// MsgFileDownloadResponse is sent by the agent with the requested file data.
	MsgFileDownloadResponse MessageType = 0x71
	// MsgFileUploadRequest is sent by the proxy to upload a file to the agent.
	MsgFileUploadRequest MessageType = 0x72
	// MsgFileUploadResponse is sent by the agent to confirm a file upload.
	MsgFileUploadResponse MessageType = 0x73

	// MsgFileUploadStart begins a chunked file upload session.
	MsgFileUploadStart MessageType = 0x74
	// MsgFileUploadChunk sends a data chunk within a chunked upload.
	MsgFileUploadChunk MessageType = 0x75
	// MsgFileUploadChunkAck acknowledges receipt of a chunk.
	MsgFileUploadChunkAck MessageType = 0x76
	// MsgFileUploadComplete finalizes a chunked upload.
	MsgFileUploadComplete MessageType = 0x77

	// MsgError carries an error string.
	// MsgSleep tells the agent to disconnect and sleep for a duration.
	MsgSleep MessageType = 0x80
	MsgDie MessageType = 0x81
	MsgUpgrade MessageType = 0x82
	MsgUpgradeAck MessageType = 0x83

	MsgReverseSOCKS5Request MessageType = 0x90
	MsgReverseSOCKS5Ack     MessageType = 0x91
	MsgSOCKS5Start          MessageType = 0x92
	MsgSOCKS5Stop           MessageType = 0x93
	MsgSOCKS5StartAck       MessageType = 0x94
	MsgSOCKS5StopAck        MessageType = 0x95
	// MsgSOCKS5StartAuth cannot be mistaken by older agents for an
	// unauthenticated start request; unsupported agents ignore it safely.
	MsgSOCKS5StartAuth MessageType = 0x96

	MsgError MessageType = 0xFF
)

// String returns a human-readable name for the message type.
func (m MessageType) String() string {
	switch m {
	case MsgHandshake:
		return "Handshake"
	case MsgHandshakeAck:
		return "HandshakeAck"
	case MsgTunnelRequest:
		return "TunnelRequest"
	case MsgTunnelAck:
		return "TunnelAck"
	case MsgTunnelClose:
		return "TunnelClose"
	case MsgRouteAdd:
		return "RouteAdd"
	case MsgRouteRemove:
		return "RouteRemove"
	case MsgListenerRequest:
		return "ListenerRequest"
	case MsgListenerAck:
		return "ListenerAck"
	case MsgPing:
		return "Ping"
	case MsgPong:
		return "Pong"
	case MsgTunStart:
		return "TunStart"
	case MsgTunStartAck:
		return "TunStartAck"
	case MsgTunStop:
		return "TunStop"
	case MsgTapStart:
		return "TapStart"
	case MsgTapStartAck:
		return "TapStartAck"
	case MsgTapStop:
		return "TapStop"
	case MsgExecRequest:
		return "ExecRequest"
	case MsgExecResponse:
		return "ExecResponse"
	case MsgFileDownloadRequest:
		return "FileDownloadRequest"
	case MsgFileDownloadResponse:
		return "FileDownloadResponse"
	case MsgFileUploadRequest:
		return "FileUploadRequest"
	case MsgFileUploadResponse:
		return "FileUploadResponse"
	case MsgFileUploadStart:
		return "FileUploadStart"
	case MsgFileUploadChunk:
		return "FileUploadChunk"
	case MsgFileUploadChunkAck:
		return "FileUploadChunkAck"
	case MsgFileUploadComplete:
		return "FileUploadComplete"
	case MsgSleep:
		return "Sleep"
	case MsgDie:
		return "Die"
	case MsgUpgrade:
		return "Upgrade"
	case MsgUpgradeAck:
		return "UpgradeAck"
	case MsgReverseSOCKS5Request:
		return "ReverseSOCKS5Request"
	case MsgReverseSOCKS5Ack:
		return "ReverseSOCKS5Ack"
	case MsgSOCKS5Start:
		return "SOCKS5Start"
	case MsgSOCKS5Stop:
		return "SOCKS5Stop"
	case MsgSOCKS5StartAck:
		return "SOCKS5StartAck"
	case MsgSOCKS5StopAck:
		return "SOCKS5StopAck"
	case MsgSOCKS5StartAuth:
		return "SOCKS5StartAuth"
	case MsgError:
		return "Error"
	default:
		return fmt.Sprintf("Unknown(0x%02x)", uint8(m))
	}
}

// Errors returned by protocol operations.
var (
	ErrPayloadTooLarge = errors.New("payload exceeds maximum size")
	ErrInvalidMessage  = errors.New("invalid message")
	ErrTypeMismatch    = errors.New("message type mismatch")
)

// Message is the fundamental unit of the protocol.
type Message struct {
	Type    MessageType
	Payload []byte
}

// --- Payload types ---

// HandshakePayload is sent by the agent to identify itself to the proxy.
type HandshakePayload struct {
	Hostname    string   `json:"hostname"`
	OS          string   `json:"os"`
	Arch        string   `json:"arch,omitempty"`
	IPs         []string `json:"ips"`
	PID         int      `json:"pid"`
	Version     string   `json:"version"`
	NumCPU      int      `json:"num_cpu,omitempty"`
	GoVersion   string   `json:"go_version,omitempty"`
	Debugged    bool     `json:"debugged,omitempty"`
}

// HandshakeAckPayload is sent by the proxy to acknowledge the agent.
type HandshakeAckPayload struct {
	SessionID    string `json:"session_id"`
	ProxyVersion string `json:"proxy_version"`
}

// TunnelRequestPayload is sent by the proxy to request a tunnel.
type TunnelRequestPayload struct {
	ID         string `json:"id"`
	Direction  string `json:"direction"` // "local", "remote", or "reverse"
	ListenAddr string `json:"listen_addr"`
	RemoteAddr string `json:"remote_addr"`
	Protocol   string `json:"protocol"` // "tcp" or "udp"
}

// TunnelAckPayload is sent by the agent to confirm a tunnel.
type TunnelAckPayload struct {
	ID        string `json:"id"`
	BoundAddr string `json:"bound_addr"`
	Error     string `json:"error,omitempty"`
}

// RoutePayload describes a network route to add or remove.
type RoutePayload struct {
	CIDR    string `json:"cidr"`
	Gateway string `json:"gateway"`
}

// ListenerRequestPayload is sent by the proxy to request a listener.
type ListenerRequestPayload struct {
	ID          string `json:"id"`
	ListenAddr  string `json:"listen_addr"`
	ForwardAddr string `json:"forward_addr"`
}

// ListenerAckPayload is sent by the agent to confirm a listener.
type ListenerAckPayload struct {
	ID        string `json:"id"`
	BoundAddr string `json:"bound_addr"`
	Error     string `json:"error,omitempty"`
}

// ExecRequestPayload is sent by the proxy to request command execution.
type ExecRequestPayload struct {
	ID      string `json:"id"`
	Command string `json:"command"`
}

// ExecResponsePayload is sent by the agent with command execution results.
type ExecResponsePayload struct {
	ID     string `json:"id"`
	Output string `json:"output"`
	Error  string `json:"error,omitempty"`
}

// FileDownloadRequestPayload is sent by the proxy to request a file from the agent.
type FileDownloadRequestPayload struct {
	ID       string `json:"id"`
	FilePath string `json:"file_path"`
}

// FileDownloadResponsePayload is sent by the agent with the requested file data.
type FileDownloadResponsePayload struct {
	ID       string `json:"id"`
	FileName string `json:"file_name"`
	Data     []byte `json:"data"`
	Size     int64  `json:"size"`
	Error    string `json:"error,omitempty"`
}

// FileUploadRequestPayload is sent by the proxy to upload a file to the agent.
type FileUploadRequestPayload struct {
	ID       string `json:"id"`
	FilePath string `json:"file_path"`
	Data     []byte `json:"data"`
}

// FileUploadResponsePayload is sent by the agent to confirm a file upload.
type FileUploadResponsePayload struct {
	ID    string `json:"id"`
	Size  int64  `json:"size"`
	Error string `json:"error,omitempty"`
}

// FileUploadStartPayload begins a chunked file upload session.
type FileUploadStartPayload struct {
	ID       string `json:"id"`
	FilePath string `json:"file_path"`
	TotalSize int64  `json:"total_size"`
}

// FileUploadChunkPayload carries a data chunk within a chunked upload.
type FileUploadChunkPayload struct {
	ID       string `json:"id"`
	ChunkIdx int32  `json:"chunk_idx"`
	Data     []byte `json:"data"`
}

// FileUploadChunkAckPayload acknowledges receipt of a chunk.
type FileUploadChunkAckPayload struct {
	ID       string `json:"id"`
	ChunkIdx int32  `json:"chunk_idx"`
	Error    string `json:"error,omitempty"`
}

// FileUploadCompletePayload finalizes a chunked upload.
type FileUploadCompletePayload struct {
	ID    string `json:"id"`
	Size  int64  `json:"size"`
	Error string `json:"error,omitempty"`
}

// --- Wire format ---

// WriteMessage writes a framed message to w.
// Frame format: [type:1][length:4 big-endian][payload:length]
func WriteMessage(w io.Writer, msg *Message) error {
	maxLen := MaxControlPayloadSize
	if msg.Type == MsgUpgrade || msg.Type == MsgUpgradeAck {
		maxLen = MaxPayloadSize
	}
	if len(msg.Payload) > maxLen {
		return ErrPayloadTooLarge
	}

	// Coalesce header + payload into a single write to reduce syscalls/yamux frames.
	total := frameHeaderSize + len(msg.Payload)
	buf := make([]byte, total)
	buf[0] = byte(msg.Type)
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(msg.Payload)))
	copy(buf[frameHeaderSize:], msg.Payload)

	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("write message: %w", err)
	}
	return nil
}

// ReadMessage reads a framed message from r.
// Returns ErrPayloadTooLarge if the payload exceeds the limit for its message type.
// Upgrade messages (MsgUpgrade/MsgUpgradeAck) are allowed up to MaxPayloadSize;
// all other control messages are capped at MaxControlPayloadSize.
func ReadMessage(r io.Reader) (*Message, error) {
	header := make([]byte, frameHeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}

	msgType := MessageType(header[0])
	length := binary.BigEndian.Uint32(header[1:5])

	maxLen := MaxControlPayloadSize
	if msgType == MsgUpgrade || msgType == MsgUpgradeAck {
		maxLen = MaxPayloadSize
	}
	if length > uint32(maxLen) {
		return nil, ErrPayloadTooLarge
	}

	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, fmt.Errorf("read payload: %w", err)
		}
	}

	return &Message{Type: msgType, Payload: payload}, nil
}

// --- Encode/Decode helpers ---

// EncodeHandshake creates a Handshake message from the given payload.
func EncodeHandshake(p *HandshakePayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal handshake: %w", err)
	}
	return &Message{Type: MsgHandshake, Payload: data}, nil
}

// DecodeHandshake extracts a HandshakePayload from a message.
func DecodeHandshake(msg *Message) (*HandshakePayload, error) {
	if msg.Type != MsgHandshake {
		return nil, fmt.Errorf("%w: got %s, want Handshake", ErrTypeMismatch, msg.Type)
	}
	var p HandshakePayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal handshake: %w", err)
	}
	return &p, nil
}

// EncodeHandshakeAck creates a HandshakeAck message from the given payload.
func EncodeHandshakeAck(p *HandshakeAckPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal handshake ack: %w", err)
	}
	return &Message{Type: MsgHandshakeAck, Payload: data}, nil
}

// DecodeHandshakeAck extracts a HandshakeAckPayload from a message.
func DecodeHandshakeAck(msg *Message) (*HandshakeAckPayload, error) {
	if msg.Type != MsgHandshakeAck {
		return nil, fmt.Errorf("%w: got %s, want HandshakeAck", ErrTypeMismatch, msg.Type)
	}
	var p HandshakeAckPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal handshake ack: %w", err)
	}
	return &p, nil
}

// EncodeTunnelRequest creates a TunnelRequest message from the given payload.
func EncodeTunnelRequest(p *TunnelRequestPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal tunnel request: %w", err)
	}
	return &Message{Type: MsgTunnelRequest, Payload: data}, nil
}

// DecodeTunnelRequest extracts a TunnelRequestPayload from a message.
func DecodeTunnelRequest(msg *Message) (*TunnelRequestPayload, error) {
	if msg.Type != MsgTunnelRequest {
		return nil, fmt.Errorf("%w: got %s, want TunnelRequest", ErrTypeMismatch, msg.Type)
	}
	var p TunnelRequestPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal tunnel request: %w", err)
	}
	return &p, nil
}

// EncodeTunnelAck creates a TunnelAck message from the given payload.
func EncodeTunnelAck(p *TunnelAckPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal tunnel ack: %w", err)
	}
	return &Message{Type: MsgTunnelAck, Payload: data}, nil
}

// DecodeTunnelAck extracts a TunnelAckPayload from a message.
func DecodeTunnelAck(msg *Message) (*TunnelAckPayload, error) {
	if msg.Type != MsgTunnelAck {
		return nil, fmt.Errorf("%w: got %s, want TunnelAck", ErrTypeMismatch, msg.Type)
	}
	var p TunnelAckPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal tunnel ack: %w", err)
	}
	return &p, nil
}

// EncodeTunnelClose creates a TunnelClose message. The payload is the tunnel ID as raw bytes.
func EncodeTunnelClose(tunnelID string) *Message {
	return &Message{Type: MsgTunnelClose, Payload: []byte(tunnelID)}
}

// DecodeTunnelClose extracts the tunnel ID from a TunnelClose message.
func DecodeTunnelClose(msg *Message) (string, error) {
	if msg.Type != MsgTunnelClose {
		return "", fmt.Errorf("%w: got %s, want TunnelClose", ErrTypeMismatch, msg.Type)
	}
	return string(msg.Payload), nil
}

// EncodeRouteAdd creates a RouteAdd message from the given payload.
func EncodeRouteAdd(p *RoutePayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal route add: %w", err)
	}
	return &Message{Type: MsgRouteAdd, Payload: data}, nil
}

// DecodeRouteAdd extracts a RoutePayload from a RouteAdd message.
func DecodeRouteAdd(msg *Message) (*RoutePayload, error) {
	if msg.Type != MsgRouteAdd {
		return nil, fmt.Errorf("%w: got %s, want RouteAdd", ErrTypeMismatch, msg.Type)
	}
	var p RoutePayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal route add: %w", err)
	}
	return &p, nil
}

// EncodeRouteRemove creates a RouteRemove message from the given payload.
func EncodeRouteRemove(p *RoutePayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal route remove: %w", err)
	}
	return &Message{Type: MsgRouteRemove, Payload: data}, nil
}

// DecodeRouteRemove extracts a RoutePayload from a RouteRemove message.
func DecodeRouteRemove(msg *Message) (*RoutePayload, error) {
	if msg.Type != MsgRouteRemove {
		return nil, fmt.Errorf("%w: got %s, want RouteRemove", ErrTypeMismatch, msg.Type)
	}
	var p RoutePayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal route remove: %w", err)
	}
	return &p, nil
}

// EncodeListenerRequest creates a ListenerRequest message from the given payload.
func EncodeListenerRequest(p *ListenerRequestPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal listener request: %w", err)
	}
	return &Message{Type: MsgListenerRequest, Payload: data}, nil
}

// DecodeListenerRequest extracts a ListenerRequestPayload from a message.
func DecodeListenerRequest(msg *Message) (*ListenerRequestPayload, error) {
	if msg.Type != MsgListenerRequest {
		return nil, fmt.Errorf("%w: got %s, want ListenerRequest", ErrTypeMismatch, msg.Type)
	}
	var p ListenerRequestPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal listener request: %w", err)
	}
	return &p, nil
}

// EncodeListenerAck creates a ListenerAck message from the given payload.
func EncodeListenerAck(p *ListenerAckPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal listener ack: %w", err)
	}
	return &Message{Type: MsgListenerAck, Payload: data}, nil
}

// DecodeListenerAck extracts a ListenerAckPayload from a message.
func DecodeListenerAck(msg *Message) (*ListenerAckPayload, error) {
	if msg.Type != MsgListenerAck {
		return nil, fmt.Errorf("%w: got %s, want ListenerAck", ErrTypeMismatch, msg.Type)
	}
	var p ListenerAckPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal listener ack: %w", err)
	}
	return &p, nil
}

// NewPing creates a Ping message (empty payload).
func NewPing() *Message {
	return &Message{Type: MsgPing}
}

// NewPong creates a Pong message (empty payload).
func NewPong() *Message {
	return &Message{Type: MsgPong}
}

// NewError creates an Error message with the given string.
func NewError(msg string) *Message {
	return &Message{Type: MsgError, Payload: []byte(msg)}
}

// DecodeError extracts the error string from an Error message.
func DecodeError(msg *Message) (string, error) {
	if msg.Type != MsgError {
		return "", fmt.Errorf("%w: got %s, want Error", ErrTypeMismatch, msg.Type)
	}
	return string(msg.Payload), nil
}

// --- Sleep payload ---

// SleepPayload tells the agent to disconnect and sleep for a duration.
type SleepPayload struct {
	Seconds int64 `json:"seconds"`
}

// EncodeSleep creates a MsgSleep message.
func EncodeSleep(seconds int64) (*Message, error) {
	data, err := json.Marshal(&SleepPayload{Seconds: seconds})
	if err != nil {
		return nil, fmt.Errorf("marshal sleep: %w", err)
	}
	return &Message{Type: MsgSleep, Payload: data}, nil
}

// DecodeSleep extracts sleep duration from a MsgSleep message.
func DecodeSleep(msg *Message) (*SleepPayload, error) {
	if msg.Type != MsgSleep {
		return nil, fmt.Errorf("%w: got %s, want Sleep", ErrTypeMismatch, msg.Type)
	}
	var p SleepPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal sleep: %w", err)
	}
	return &p, nil
}

// --- Die payload ---

// EncodeDie creates a MsgDie message (no payload).
func EncodeDie() (*Message, error) {
	return &Message{Type: MsgDie, Payload: nil}, nil
}

// DecodeDie validates a MsgDie message.
func DecodeDie(msg *Message) error {
	if msg.Type != MsgDie {
		return fmt.Errorf("%w: got %s, want Die", ErrTypeMismatch, msg.Type)
	}
	return nil
}

// --- Upgrade payload ---

// UpgradePayload pushes a new binary to the agent for in-memory execution.
// Signed upgrades include an Ed25519 signature and public key.
type UpgradePayload struct {
	Binary    []byte   `json:"binary"`      // ELF/PE binary
	Args      []string `json:"args"`        // CLI arguments for the new binary
	Signature []byte   `json:"signature"`   // Ed25519 signature of Binary (empty = unsigned)
	PublicKey []byte   `json:"public_key"`  // Ed25519 public key (32 bytes, empty = unsigned)
}

// EncodeUpgrade creates a signed MsgUpgrade message.
// The private key signs the binary; the public key is included in the payload.
func EncodeUpgrade(binary []byte, args []string, privKey ed25519.PrivateKey, pubKey []byte) (*Message, error) {
	sig := ed25519.Sign(privKey, binary)
	data, err := json.Marshal(&UpgradePayload{
		Binary: binary, Args: args,
		Signature: sig, PublicKey: pubKey,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal upgrade: %w", err)
	}
	return &Message{Type: MsgUpgrade, Payload: data}, nil
}

// EncodeUpgradeUnsigned creates an unsigned MsgUpgrade message (legacy fallback).
func EncodeUpgradeUnsigned(binary []byte, args []string) (*Message, error) {
	data, err := json.Marshal(&UpgradePayload{Binary: binary, Args: args})
	if err != nil {
		return nil, fmt.Errorf("marshal upgrade: %w", err)
	}
	return &Message{Type: MsgUpgrade, Payload: data}, nil
}

// DecodeUpgrade extracts the upgrade payload.
func DecodeUpgrade(msg *Message) (*UpgradePayload, error) {
	if msg.Type != MsgUpgrade {
		return nil, fmt.Errorf("%w: got %s, want Upgrade", ErrTypeMismatch, msg.Type)
	}
	var p UpgradePayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal upgrade: %w", err)
	}
	return &p, nil
}

// VerifyUpgradeSignature verifies the Ed25519 signature on an upgrade payload.
// If the agent has a pinned public key (storedPubKey), unsigned payloads are
// rejected — the operator signed their upgrades at build time, so any unsigned
// binary is unauthorized. If no key is pinned (pre-signing deployments),
// unsigned payloads are allowed for backwards compatibility.
func VerifyUpgradeSignature(p *UpgradePayload, storedPubKey []byte) error {
	// If the agent has a pinned key, unsigned payloads are always rejected.
	// The operator generated the key at server startup and embedded the public
	// half in the agent at build time — if the agent has a key, unsigned
	// upgrades are not a "legacy" scenario, they're an attack.
	if len(p.Signature) == 0 || len(p.PublicKey) == 0 {
		if len(storedPubKey) > 0 {
			return errors.New("unsigned upgrade rejected: agent requires signed upgrades")
		}
		// No pinned key — pre-signing deployment, allow unsigned.
		return nil
	}
	// Verify key length before calling ed25519.Verify (which panics on bad length).
	if len(p.PublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid upgrade public key length: %d", len(p.PublicKey))
	}
	pubKey := ed25519.PublicKey(p.PublicKey)
	if !ed25519.Verify(pubKey, p.Binary, p.Signature) {
		return errors.New("upgrade signature verification failed")
	}
	// If we have a stored public key, ensure the presented key matches.
	if len(storedPubKey) > 0 {
		if len(storedPubKey) != ed25519.PublicKeySize || !pubKey.Equal(ed25519.PublicKey(storedPubKey)) {
			return errors.New("upgrade public key does not match stored key")
		}
	}
	return nil
}

// UpgradeAckPayload confirms or rejects the upgrade.
type UpgradeAckPayload struct {
	Error string `json:"error,omitempty"`
}

// EncodeUpgradeAck creates a MsgUpgradeAck message.
func EncodeUpgradeAck(errStr string) (*Message, error) {
	data, err := json.Marshal(&UpgradeAckPayload{Error: errStr})
	if err != nil {
		return nil, fmt.Errorf("marshal upgrade ack: %w", err)
	}
	return &Message{Type: MsgUpgradeAck, Payload: data}, nil
}

// DecodeUpgradeAck extracts the upgrade ack.
func DecodeUpgradeAck(msg *Message) (*UpgradeAckPayload, error) {
	if msg.Type != MsgUpgradeAck {
		return nil, fmt.Errorf("%w: got %s, want UpgradeAck", ErrTypeMismatch, msg.Type)
	}
	var p UpgradeAckPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal upgrade ack: %w", err)
	}
	return &p, nil
}

// --- TUN mode payload and helpers ---

// TunStartAckPayload is sent by the agent to confirm or reject TUN mode activation.
type TunStartAckPayload struct {
	Error string `json:"error,omitempty"`
}

// EncodeTunStart creates a TunStart message (empty payload).
func EncodeTunStart() *Message {
	return &Message{Type: MsgTunStart}
}

// EncodeTunStartAck creates a TunStartAck message from the given payload.
func EncodeTunStartAck(p *TunStartAckPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal tun start ack: %w", err)
	}
	return &Message{Type: MsgTunStartAck, Payload: data}, nil
}

// DecodeTunStartAck extracts a TunStartAckPayload from a message.
func DecodeTunStartAck(msg *Message) (*TunStartAckPayload, error) {
	if msg.Type != MsgTunStartAck {
		return nil, fmt.Errorf("%w: got %s, want TunStartAck", ErrTypeMismatch, msg.Type)
	}
	var p TunStartAckPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal tun start ack: %w", err)
	}
	return &p, nil
}

// EncodeTunStop creates a TunStop message (empty payload).
func EncodeTunStop() *Message {
	return &Message{Type: MsgTunStop}
}

// --- TAP (Layer 2) payload helpers ---

// RelayPortMapping describes a single inbound TCP relay that TAP mode sets up
// on the agent side. The agent listens on Listen and forwards connections to
// the operator on Forward (0 means same port as Listen).
type RelayPortMapping struct {
	Listen  int `json:"listen"`
	Forward int `json:"forward,omitempty"`
}

// TapStartPayload tells the agent which network interface to capture on and
// which TCP ports to relay inbound. RelayPorts is optional; if empty the
// agent uses no automatic port relay (raw L2 TAP only).
type TapStartPayload struct {
	Interface  string             `json:"interface,omitempty"`
	RelayPorts []RelayPortMapping `json:"relay_ports,omitempty"`
}

// TapStartAckPayload is sent by the agent to confirm or reject TAP mode.
type TapStartAckPayload struct {
	Error     string `json:"error,omitempty"`
	Interface string `json:"interface,omitempty"` // actual interface used
}

// EncodeTapStart creates a TapStart message.
func EncodeTapStart(p *TapStartPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal tap start: %w", err)
	}
	return &Message{Type: MsgTapStart, Payload: data}, nil
}

// DecodeTapStart extracts a TapStartPayload from a message.
func DecodeTapStart(msg *Message) (*TapStartPayload, error) {
	if msg.Type != MsgTapStart {
		return nil, fmt.Errorf("%w: got %s, want TapStart", ErrTypeMismatch, msg.Type)
	}
	var p TapStartPayload
	if len(msg.Payload) > 0 {
		if err := json.Unmarshal(msg.Payload, &p); err != nil {
			return nil, fmt.Errorf("unmarshal tap start: %w", err)
		}
	}
	return &p, nil
}

// EncodeTapStartAck creates a TapStartAck message.
func EncodeTapStartAck(p *TapStartAckPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal tap start ack: %w", err)
	}
	return &Message{Type: MsgTapStartAck, Payload: data}, nil
}

// DecodeTapStartAck extracts a TapStartAckPayload from a message.
func DecodeTapStartAck(msg *Message) (*TapStartAckPayload, error) {
	if msg.Type != MsgTapStartAck {
		return nil, fmt.Errorf("%w: got %s, want TapStartAck", ErrTypeMismatch, msg.Type)
	}
	var p TapStartAckPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal tap start ack: %w", err)
	}
	return &p, nil
}

// EncodeTapStop creates a TapStop message (empty payload).
func EncodeTapStop() *Message {
	return &Message{Type: MsgTapStop}
}

// --- Exec payload helpers ---

// EncodeExecRequest creates an ExecRequest message from the given payload.
func EncodeExecRequest(p *ExecRequestPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal exec request: %w", err)
	}
	return &Message{Type: MsgExecRequest, Payload: data}, nil
}

// DecodeExecRequest extracts an ExecRequestPayload from a message.
func DecodeExecRequest(msg *Message) (*ExecRequestPayload, error) {
	if msg.Type != MsgExecRequest {
		return nil, fmt.Errorf("%w: got %s, want ExecRequest", ErrTypeMismatch, msg.Type)
	}
	var p ExecRequestPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal exec request: %w", err)
	}
	return &p, nil
}

// EncodeExecResponse creates an ExecResponse message from the given payload.
func EncodeExecResponse(p *ExecResponsePayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal exec response: %w", err)
	}
	return &Message{Type: MsgExecResponse, Payload: data}, nil
}

// DecodeExecResponse extracts an ExecResponsePayload from a message.
func DecodeExecResponse(msg *Message) (*ExecResponsePayload, error) {
	if msg.Type != MsgExecResponse {
		return nil, fmt.Errorf("%w: got %s, want ExecResponse", ErrTypeMismatch, msg.Type)
	}
	var p ExecResponsePayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal exec response: %w", err)
	}
	return &p, nil
}

// --- File transfer payload helpers ---

// EncodeFileDownloadRequest creates a FileDownloadRequest message from the given payload.
func EncodeFileDownloadRequest(p *FileDownloadRequestPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal file download request: %w", err)
	}
	return &Message{Type: MsgFileDownloadRequest, Payload: data}, nil
}

// DecodeFileDownloadRequest extracts a FileDownloadRequestPayload from a message.
func DecodeFileDownloadRequest(msg *Message) (*FileDownloadRequestPayload, error) {
	if msg.Type != MsgFileDownloadRequest {
		return nil, fmt.Errorf("%w: got %s, want FileDownloadRequest", ErrTypeMismatch, msg.Type)
	}
	var p FileDownloadRequestPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal file download request: %w", err)
	}
	return &p, nil
}

// EncodeFileDownloadResponse creates a FileDownloadResponse message from the given payload.
func EncodeFileDownloadResponse(p *FileDownloadResponsePayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal file download response: %w", err)
	}
	return &Message{Type: MsgFileDownloadResponse, Payload: data}, nil
}

// DecodeFileDownloadResponse extracts a FileDownloadResponsePayload from a message.
func DecodeFileDownloadResponse(msg *Message) (*FileDownloadResponsePayload, error) {
	if msg.Type != MsgFileDownloadResponse {
		return nil, fmt.Errorf("%w: got %s, want FileDownloadResponse", ErrTypeMismatch, msg.Type)
	}
	var p FileDownloadResponsePayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal file download response: %w", err)
	}
	return &p, nil
}

// EncodeFileUploadRequest creates a FileUploadRequest message from the given payload.
func EncodeFileUploadRequest(p *FileUploadRequestPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal file upload request: %w", err)
	}
	return &Message{Type: MsgFileUploadRequest, Payload: data}, nil
}

// DecodeFileUploadRequest extracts a FileUploadRequestPayload from a message.
func DecodeFileUploadRequest(msg *Message) (*FileUploadRequestPayload, error) {
	if msg.Type != MsgFileUploadRequest {
		return nil, fmt.Errorf("%w: got %s, want FileUploadRequest", ErrTypeMismatch, msg.Type)
	}
	var p FileUploadRequestPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal file upload request: %w", err)
	}
	return &p, nil
}

// EncodeFileUploadResponse creates a FileUploadResponse message from the given payload.
func EncodeFileUploadResponse(p *FileUploadResponsePayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal file upload response: %w", err)
	}
	return &Message{Type: MsgFileUploadResponse, Payload: data}, nil
}

// DecodeFileUploadResponse extracts a FileUploadResponsePayload from a message.
func DecodeFileUploadResponse(msg *Message) (*FileUploadResponsePayload, error) {
	if msg.Type != MsgFileUploadResponse {
		return nil, fmt.Errorf("%w: got %s, want FileUploadResponse", ErrTypeMismatch, msg.Type)
	}
	var p FileUploadResponsePayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal file upload response: %w", err)
	}
	return &p, nil
}

// EncodeFileUploadStart creates a FileUploadStart message.
func EncodeFileUploadStart(p *FileUploadStartPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal file upload start: %w", err)
	}
	return &Message{Type: MsgFileUploadStart, Payload: data}, nil
}

// DecodeFileUploadStart extracts a FileUploadStartPayload from a message.
func DecodeFileUploadStart(msg *Message) (*FileUploadStartPayload, error) {
	if msg.Type != MsgFileUploadStart {
		return nil, fmt.Errorf("%w: got %s, want FileUploadStart", ErrTypeMismatch, msg.Type)
	}
	var p FileUploadStartPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal file upload start: %w", err)
	}
	return &p, nil
}

// EncodeFileUploadChunk creates a FileUploadChunk message.
func EncodeFileUploadChunk(p *FileUploadChunkPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal file upload chunk: %w", err)
	}
	return &Message{Type: MsgFileUploadChunk, Payload: data}, nil
}

// DecodeFileUploadChunk extracts a FileUploadChunkPayload from a message.
func DecodeFileUploadChunk(msg *Message) (*FileUploadChunkPayload, error) {
	if msg.Type != MsgFileUploadChunk {
		return nil, fmt.Errorf("%w: got %s, want FileUploadChunk", ErrTypeMismatch, msg.Type)
	}
	var p FileUploadChunkPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal file upload chunk: %w", err)
	}
	return &p, nil
}

// EncodeFileUploadChunkAck creates a FileUploadChunkAck message.
func EncodeFileUploadChunkAck(p *FileUploadChunkAckPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal file upload chunk ack: %w", err)
	}
	return &Message{Type: MsgFileUploadChunkAck, Payload: data}, nil
}

// DecodeFileUploadChunkAck extracts a FileUploadChunkAckPayload from a message.
func DecodeFileUploadChunkAck(msg *Message) (*FileUploadChunkAckPayload, error) {
	if msg.Type != MsgFileUploadChunkAck {
		return nil, fmt.Errorf("%w: got %s, want FileUploadChunkAck", ErrTypeMismatch, msg.Type)
	}
	var p FileUploadChunkAckPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal file upload chunk ack: %w", err)
	}
	return &p, nil
}

// EncodeFileUploadComplete creates a FileUploadComplete message.
func EncodeFileUploadComplete(p *FileUploadCompletePayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal file upload complete: %w", err)
	}
	return &Message{Type: MsgFileUploadComplete, Payload: data}, nil
}

// DecodeFileUploadComplete extracts a FileUploadCompletePayload from a message.
func DecodeFileUploadComplete(msg *Message) (*FileUploadCompletePayload, error) {
	if msg.Type != MsgFileUploadComplete {
		return nil, fmt.Errorf("%w: got %s, want FileUploadComplete", ErrTypeMismatch, msg.Type)
	}
	var p FileUploadCompletePayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal file upload complete: %w", err)
	}
	return &p, nil
}

// packetBufPool pools byte slices for raw packet I/O to reduce GC pressure.
// Buffers are MTU-sized (1500) + headroom; larger packets get fresh allocations.
var packetBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 1600)
		return &b
	},
}

// GetPacketBuf returns a pooled byte slice. Caller must call PutPacketBuf when done.
func GetPacketBuf(size int) []byte {
	bp := packetBufPool.Get().(*[]byte)
	b := *bp
	if cap(b) >= size {
		return b[:size]
	}
	// Too small — discard and allocate fresh.
	return make([]byte, size)
}

// PutPacketBuf returns a byte slice to the pool.
func PutPacketBuf(b []byte) {
	if cap(b) < 1600 {
		return // too small to pool, let GC handle it
	}
	b = b[:0]
	packetBufPool.Put(&b)
}

// WriteRawPacket writes a length-prefixed raw IP packet to w.
// Frame format: [length:4 big-endian][data:length]
// The header and data are coalesced into a single write to reduce syscalls.
func WriteRawPacket(w io.Writer, data []byte) error {
	if len(data) > MaxPayloadSize {
		return ErrPayloadTooLarge
	}
	// Coalesce header + data into a single write.
	total := 4 + len(data)
	buf := GetPacketBuf(total)
	binary.BigEndian.PutUint32(buf[:4], uint32(len(data)))
	copy(buf[4:], data)
	_, err := w.Write(buf[:total])
	PutPacketBuf(buf)
	if err != nil {
		return fmt.Errorf("write raw packet: %w", err)
	}
	return nil
}

// ReadRawPacket reads a length-prefixed raw IP packet from r.
// Returns a pooled buffer — caller MUST call PutPacketBuf when done.
func ReadRawPacket(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("read raw packet header: %w", err)
	}
	length := binary.BigEndian.Uint32(hdr[:])
	if length > MaxPayloadSize {
		return nil, ErrPayloadTooLarge
	}
	buf := GetPacketBuf(int(length))
	if _, err := io.ReadFull(r, buf); err != nil {
		PutPacketBuf(buf)
		return nil, fmt.Errorf("read raw packet data: %w", err)
	}
	return buf, nil
}

type SOCKS5StartPayload struct {
	SessionID string `json:"session_id"`
	ListenAddr string `json:"listen_addr"`
	RequestID string `json:"request_id"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
}

type SOCKS5StartAckPayload struct {
	SessionID string `json:"session_id"`
	ListenAddr string `json:"listen_addr"`
	RequestID string `json:"request_id"`
	Error      string `json:"error,omitempty"`
}

type SOCKS5StopPayload struct {
	SessionID string `json:"session_id"`
}

type SOCKS5StopAckPayload struct {
	SessionID string `json:"session_id"`
	Error     string `json:"error,omitempty"`
}

func EncodeSOCKS5Start(p *SOCKS5StartPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal socks5 start: %w", err)
	}
	return &Message{Type: MsgSOCKS5Start, Payload: data}, nil
}

// EncodeSOCKS5StartAuth encodes an authenticated listener request using a
// distinct message type so older agents cannot silently discard credentials.
func EncodeSOCKS5StartAuth(p *SOCKS5StartPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal authenticated socks5 start: %w", err)
	}
	return &Message{Type: MsgSOCKS5StartAuth, Payload: data}, nil
}

func DecodeSOCKS5Start(msg *Message) (*SOCKS5StartPayload, error) {
	if msg.Type != MsgSOCKS5Start && msg.Type != MsgSOCKS5StartAuth {
		return nil, fmt.Errorf("%w: got %s, want SOCKS5Start or SOCKS5StartAuth", ErrTypeMismatch, msg.Type)
	}
	var p SOCKS5StartPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal socks5 start: %w", err)
	}
	return &p, nil
}

func EncodeSOCKS5StartAck(p *SOCKS5StartAckPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal socks5 start ack: %w", err)
	}
	return &Message{Type: MsgSOCKS5StartAck, Payload: data}, nil
}

func DecodeSOCKS5StartAck(msg *Message) (*SOCKS5StartAckPayload, error) {
	if msg.Type != MsgSOCKS5StartAck {
		return nil, fmt.Errorf("%w: got %s, want SOCKS5StartAck", ErrTypeMismatch, msg.Type)
	}
	var p SOCKS5StartAckPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal socks5 start ack: %w", err)
	}
	return &p, nil
}

func EncodeSOCKS5Stop(p *SOCKS5StopPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal socks5 stop: %w", err)
	}
	return &Message{Type: MsgSOCKS5Stop, Payload: data}, nil
}

func DecodeSOCKS5Stop(msg *Message) (*SOCKS5StopPayload, error) {
	if msg.Type != MsgSOCKS5Stop {
		return nil, fmt.Errorf("%w: got %s, want SOCKS5Stop", ErrTypeMismatch, msg.Type)
	}
	var p SOCKS5StopPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal socks5 stop: %w", err)
	}
	return &p, nil
}

func EncodeSOCKS5StopAck(p *SOCKS5StopAckPayload) (*Message, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal socks5 stop ack: %w", err)
	}
	return &Message{Type: MsgSOCKS5StopAck, Payload: data}, nil
}

func DecodeSOCKS5StopAck(msg *Message) (*SOCKS5StopAckPayload, error) {
	if msg.Type != MsgSOCKS5StopAck {
		return nil, fmt.Errorf("%w: got %s, want SOCKS5StopAck", ErrTypeMismatch, msg.Type)
	}
	var p SOCKS5StopAckPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		return nil, fmt.Errorf("unmarshal socks5 stop ack: %w", err)
	}
	return &p, nil
}

// TUNConnectRequest is sent by the server on a StreamTUNConn yamux stream to
// tell the agent which destination to connect to.
type TUNConnectRequest struct {
	Proto string `json:"proto"` // "tcp4", "udp4", or "icmp"
	Addr  string `json:"addr"`  // "host:port" for tcp/udp, "host" for icmp
}

// TUNConnectResponse is sent by the agent to confirm or reject the connection.
type TUNConnectResponse struct {
	Error string `json:"error,omitempty"`
}

