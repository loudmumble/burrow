package httptunnel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

type TunnelStatus string

const (
	TunnelStatusStarting TunnelStatus = "starting"
	TunnelStatusRunning  TunnelStatus = "running"
	TunnelStatusStopped  TunnelStatus = "stopped"
	TunnelStatusFailed   TunnelStatus = "error"
)

type TunnelClientEntry struct {
	mu          sync.RWMutex
	ID          string       `json:"id"`
	ServerURL   string       `json:"server_url"`
	SocksAddr   string       `json:"socks_addr"`
	Secure      bool         `json:"secure"`
	Status      TunnelStatus `json:"status"`
	BytesIn     int64        `json:"bytes_in"`
	BytesOut    int64        `json:"bytes_out"`
	CreatedAt   time.Time    `json:"created_at"`
	Error       string       `json:"error,omitempty"`
	client      *Client
	cancel      context.CancelFunc
}

type TunnelClientManager struct {
	clients map[string]*TunnelClientEntry
	mu      sync.RWMutex
}

func NewTunnelClientManager() *TunnelClientManager {
	return &TunnelClientManager{
		clients: make(map[string]*TunnelClientEntry),
	}
}

func (m *TunnelClientManager) Add(cfg *ClientConfig) (*TunnelClientEntry, error) {
	id, err := generateClientID()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())

	client := NewClient(cfg)

	entry := &TunnelClientEntry{
		ID:        id,
		ServerURL: cfg.ServerURL,
		SocksAddr: cfg.SocksAddr,
		Secure:    cfg.Secure,
		Status:    TunnelStatusStarting,
		CreatedAt: time.Now(),
		client:    client,
		cancel:    cancel,
	}

	m.mu.Lock()
	m.clients[id] = entry
	m.mu.Unlock()

	go func() {
		entry.mu.Lock()
		entry.Status = TunnelStatusRunning
		entry.mu.Unlock()
		err := client.Start(ctx)
		entry.mu.Lock()
		if err != nil && ctx.Err() == nil {
			entry.Status = TunnelStatusFailed
			entry.Error = err.Error()
		} else {
			entry.Status = TunnelStatusStopped
		}
		entry.mu.Unlock()
	}()

	return entry, nil
}

func (m *TunnelClientManager) Stop(id string) error {
	m.mu.Lock()
	entry, ok := m.clients[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("tunnel client %s not found", id)
	}
	m.mu.Unlock()

	entry.cancel()
	entry.mu.Lock()
	entry.Status = TunnelStatusStopped
	entry.mu.Unlock()
	return nil
}

func (m *TunnelClientManager) Remove(id string) error {
	m.mu.Lock()
	entry, ok := m.clients[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("tunnel client %s not found", id)
	}
	delete(m.clients, id)
	m.mu.Unlock()

	entry.cancel()
	entry.mu.Lock()
	entry.Status = TunnelStatusStopped
	entry.mu.Unlock()
	return nil
}

func (m *TunnelClientManager) List() []*TunnelClientEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]*TunnelClientEntry, 0, len(m.clients))
	for _, entry := range m.clients {
		entry.mu.Lock()
		if entry.client != nil {
			entry.BytesIn, entry.BytesOut = entry.client.Stats()
		}
		snap := &TunnelClientEntry{
			ID:        entry.ID,
			ServerURL: entry.ServerURL,
			SocksAddr: entry.SocksAddr,
			Secure:    entry.Secure,
			Status:    entry.Status,
			BytesIn:   entry.BytesIn,
			BytesOut:  entry.BytesOut,
			CreatedAt: entry.CreatedAt,
			Error:     entry.Error,
		}
		entry.mu.Unlock()
		result = append(result, snap)
	}
	return result
}

func (m *TunnelClientManager) Get(id string) (*TunnelClientEntry, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	entry, ok := m.clients[id]
	if !ok {
		return nil, false
	}
	entry.mu.Lock()
	if entry.client != nil {
		entry.BytesIn, entry.BytesOut = entry.client.Stats()
	}
	snap := &TunnelClientEntry{
		ID:        entry.ID,
		ServerURL: entry.ServerURL,
		SocksAddr: entry.SocksAddr,
		Secure:    entry.Secure,
		Status:    entry.Status,
		BytesIn:   entry.BytesIn,
		BytesOut:  entry.BytesOut,
		CreatedAt: entry.CreatedAt,
		Error:     entry.Error,
	}
	entry.mu.Unlock()
	return snap, true
}

func generateClientID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "tc-" + hex.EncodeToString(b), nil
}