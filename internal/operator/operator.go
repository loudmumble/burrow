// Package operator provides multi-operator management for team engagements.
// Operators authenticate via tokens and have role-based access control.
package operator

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Role defines the access level for an operator.
type Role string

const (
	RoleAdmin    Role = "admin"    // full access
	RoleOperator Role = "operator" // can modify sessions, tunnels, routes
	RoleObserver Role = "observer" // read-only
	RoleViewer   Role = "viewer"   // read-only alias
)

// Operator represents a connected team member.
type Operator struct {
	Name    string    `json:"name"`
	Token   string    `json:"token"`
	Role    Role      `json:"role"`
	Created time.Time `json:"created"`
}

// AuditEntry records a single operator action.
type AuditEntry struct {
	Time     time.Time `json:"time"`
	Operator string    `json:"operator"`
	Action   string    `json:"action"`
	Target   string    `json:"target,omitempty"` // session ID, tunnel ID, etc.
	Detail   string    `json:"detail,omitempty"`
}

// LootEntry is a shared finding (note, host info, etc.).
type LootEntry struct {
	ID      string    `json:"id"`
	Type    string    `json:"type"` // "credential", "hash", "finding", "note"
	Host    string    `json:"host"`
	Data    string    `json:"data"`
	AddedBy string    `json:"added_by"`
	AddedAt time.Time `json:"added_at"`
}

// Registry manages operators, audit log, and shared entries.
type Registry struct {
	operators map[string]*Operator // token -> operator
	locked    map[string]string    // session ID -> operator name (who has lock)
	audit     []AuditEntry
	loot      []LootEntry
	mu        sync.RWMutex
}

// NewRegistry creates an empty operator registry.
func NewRegistry() *Registry {
	return &Registry{
		operators: make(map[string]*Operator),
		locked:    make(map[string]string),
	}
}

// IsValidRole returns true if role is a recognized RBAC role.
func IsValidRole(role Role) bool {
	switch role {
	case RoleAdmin, RoleOperator, RoleObserver, RoleViewer:
		return true
	default:
		return false
	}
}

// AddOperator creates a new operator with a generated token.
func (r *Registry) AddOperator(name string, role Role) (string, error) {
	token := generateToken()
	if err := r.AddOperatorWithToken(name, token, role); err != nil {
		return "", err
	}
	return token, nil
}

// AddOperatorWithToken registers an operator with an explicit token and role.
func (r *Registry) AddOperatorWithToken(name, token string, role Role) error {
	name = strings.TrimSpace(name)
	token = strings.TrimSpace(token)
	if name == "" {
		return fmt.Errorf("operator name is required")
	}
	if token == "" {
		return fmt.Errorf("operator token is required")
	}
	if !IsValidRole(role) {
		return fmt.Errorf("invalid role %q (must be admin, operator, observer, or viewer)", role)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for tok, op := range r.operators {
		if op.Name == name {
			return fmt.Errorf("operator %q already exists", name)
		}
		if len(tok) == len(token) && hmac.Equal([]byte(tok), []byte(token)) {
			return fmt.Errorf("duplicate operator token")
		}
	}

	r.operators[token] = &Operator{
		Name:    name,
		Token:   token,
		Role:    role,
		Created: time.Now(),
	}
	return nil
}

type operatorsFileSchema struct {
	Operators []struct {
		Name  string `yaml:"name"`
		Role  string `yaml:"role"`
		Token string `yaml:"token"`
	} `yaml:"operators"`
}

// LoadOperatorsFile loads a YAML operator registry file.
func LoadOperatorsFile(path string) (*Registry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read operators file %s: %w", path, err)
	}
	var parsed operatorsFileSchema
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("parse operators file %s: %w", path, err)
	}
	reg := NewRegistry()
	for _, entry := range parsed.Operators {
		if err := reg.AddOperatorWithToken(entry.Name, entry.Token, Role(strings.ToLower(strings.TrimSpace(entry.Role)))); err != nil {
			return nil, fmt.Errorf("operators file %s: %w", path, err)
		}
	}
	return reg, nil
}

// RemoveOperator removes an operator by name.
func (r *Registry) RemoveOperator(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for token, op := range r.operators {
		if op.Name == name {
			delete(r.operators, token)
			break
		}
	}
	// Release any locks held by this operator.
	for sid, holder := range r.locked {
		if holder == name {
			delete(r.locked, sid)
		}
	}
}

// Authenticate returns the operator for a given token using constant-time
// comparison across registered tokens, or nil if invalid.
func (r *Registry) Authenticate(token string) *Operator {
	if token == "" {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	var matched *Operator
	tb := []byte(token)
	for tok, op := range r.operators {
		if len(tok) == len(token) && hmac.Equal([]byte(tok), tb) {
			matched = op
		}
	}
	return matched
}

// ListOperators returns all registered operators.
func (r *Registry) ListOperators() []*Operator {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var ops []*Operator
	for _, op := range r.operators {
		ops = append(ops, op)
	}
	return ops
}

// CanWrite returns true if the role allows write operations.
func (r Role) CanWrite() bool {
	return r == RoleAdmin || r == RoleOperator
}

// IsAdmin returns true if the role is admin.
func (r Role) IsAdmin() bool {
	return r == RoleAdmin
}

// --- Session locking ---

// LockSession claims exclusive control of a session for an operator.
func (r *Registry) LockSession(sessionID, operatorName string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if holder, locked := r.locked[sessionID]; locked {
		if holder == operatorName {
			return nil // already locked by this operator
		}
		return fmt.Errorf("session %s locked by %s", sessionID, holder)
	}
	r.locked[sessionID] = operatorName
	return nil
}

// UnlockSession releases exclusive control.
func (r *Registry) UnlockSession(sessionID, operatorName string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if holder, locked := r.locked[sessionID]; locked {
		if holder != operatorName {
			return fmt.Errorf("session %s locked by %s, not %s", sessionID, holder, operatorName)
		}
		delete(r.locked, sessionID)
	}
	return nil
}

// ForceUnlockSession unconditionally releases a session lock (admin override).
func (r *Registry) ForceUnlockSession(sessionID string) {
	r.mu.Lock()
	delete(r.locked, sessionID)
	r.mu.Unlock()
}

// SessionLockedBy returns who holds the lock, or empty string.
func (r *Registry) SessionLockedBy(sessionID string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.locked[sessionID]
}

// --- Audit log ---

// Log records an operator action.
func (r *Registry) Log(operatorName, action, target, detail string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.audit = append(r.audit, AuditEntry{
		Time:     time.Now(),
		Operator: operatorName,
		Action:   action,
		Target:   target,
		Detail:   detail,
	})
	// Cap at 10000 entries.
	if len(r.audit) > 10000 {
		r.audit = r.audit[len(r.audit)-10000:]
	}
}

// AuditLog returns the full audit log.
func (r *Registry) AuditLog() []AuditEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cp := make([]AuditEntry, len(r.audit))
	copy(cp, r.audit)
	return cp
}

// --- Shared loot ---

// AddLoot stores a credential or finding.
func (r *Registry) AddLoot(lootType, host, data, operatorName string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := generateToken()[:8]
	r.loot = append(r.loot, LootEntry{
		ID:      id,
		Type:    lootType,
		Host:    host,
		Data:    data,
		AddedBy: operatorName,
		AddedAt: time.Now(),
	})
	return id
}

// ListLoot returns all loot entries.
func (r *Registry) ListLoot() []LootEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cp := make([]LootEntry, len(r.loot))
	copy(cp, r.loot)
	return cp
}

func generateToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}
