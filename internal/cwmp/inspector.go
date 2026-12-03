package cwmp

import (
	"sync"
	"sync/atomic"
	"time"

	"miniacs/internal/security"
)

// InspectorEntry represents a sanitized inbound or outbound CWMP SOAP exchange.
type InspectorEntry struct {
	Seq        uint64
	Time       time.Time
	DeviceKey  string
	Direction  string // "CPE -> ACS" or "ACS -> CPE"
	HTTPStatus int
	Method     string
	CWMPID     string
	RemoteAddr string
	Payload    string
}

// Inspector stores a bounded ring buffer of sanitized CWMP SOAP messages.
type Inspector struct {
	mu       sync.RWMutex
	entries  []InspectorEntry
	capacity int
	seq      atomic.Uint64
}

// NewInspector creates an Inspector with the given capacity (defaults to 2000).
func NewInspector(capacity int) *Inspector {
	if capacity <= 0 {
		capacity = 2000
	}
	initCap := capacity
	if initCap > 256 {
		initCap = 256
	}
	return &Inspector{
		entries:  make([]InspectorEntry, 0, initCap),
		capacity: capacity,
	}
}

// Record sanitizes payload via security.RedactXML/RedactString and appends to the ring buffer.
func (i *Inspector) Record(deviceKey, direction string, httpStatus int, method, cwmpID, remoteAddr string, rawPayload []byte) InspectorEntry {
	var redacted string
	if len(rawPayload) > 0 {
		redacted = string(security.RedactXML(rawPayload))
	}
	entry := InspectorEntry{
		Seq:        i.seq.Add(1),
		Time:       time.Now(),
		DeviceKey:  deviceKey,
		Direction:  direction,
		HTTPStatus: httpStatus,
		Method:     method,
		CWMPID:     security.RedactString(cwmpID),
		RemoteAddr: remoteAddr,
		Payload:    redacted,
	}

	i.mu.Lock()
	if len(i.entries) >= i.capacity {
		drop := i.capacity / 10
		if drop < 1 {
			drop = 1
		}
		copy(i.entries, i.entries[drop:])
		i.entries = i.entries[:len(i.entries)-drop]
	}
	i.entries = append(i.entries, entry)
	i.mu.Unlock()
	return entry
}

// List returns a copy of all stored entries in chronological order.
func (i *Inspector) List() []InspectorEntry {
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make([]InspectorEntry, len(i.entries))
	copy(out, i.entries)
	return out
}

// Clear empties the inspector buffer.
func (i *Inspector) Clear() {
	i.mu.Lock()
	i.entries = i.entries[:0]
	i.mu.Unlock()
}
