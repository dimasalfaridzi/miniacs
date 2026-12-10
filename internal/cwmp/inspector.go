package cwmp

import (
	"sync"
	"sync/atomic"
	"time"

	"miniacs/internal/security"
)

// InspectorEntry represents an inbound or outbound CWMP or USP protocol exchange.
// Payload is always redacted; RawPayload is retained in memory for explicit operator reveal.
type InspectorEntry struct {
	Seq        uint64
	Time       time.Time
	Protocol   string // "CWMP", "USP/WS", "USP/MQTT", "USP/STOMP"
	DeviceKey  string
	Direction  string // "CPE -> ACS" / "ACS -> CPE" / "Agent -> Controller" / "Controller -> Agent"
	HTTPStatus int
	Method     string
	CWMPID     string
	RemoteAddr string
	Payload    string
	RawPayload string
}

// DisplayPayload returns the raw XML when reveal is true, otherwise the redacted XML.
func (e InspectorEntry) DisplayPayload(reveal bool) string {
	if reveal && e.RawPayload != "" {
		return e.RawPayload
	}
	return e.Payload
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

// Record stores both redacted and raw CWMP SOAP payloads in the in-memory ring buffer.
// Redacted Payload is always the default view; RawPayload is only shown when reveal is toggled.
func (i *Inspector) Record(deviceKey, direction string, httpStatus int, method, cwmpID, remoteAddr string, rawPayload []byte) InspectorEntry {
	return i.RecordProtocol("CWMP", deviceKey, direction, httpStatus, method, cwmpID, remoteAddr, rawPayload)
}

// RecordProtocol stores both redacted and raw protocol payloads ("CWMP", "USP/WS", "USP/MQTT", "USP/STOMP")
// in the in-memory ring buffer.
func (i *Inspector) RecordProtocol(protocol, deviceKey, direction string, httpStatus int, method, msgID, remoteAddr string, rawPayload []byte) InspectorEntry {
	if protocol == "" {
		protocol = "CWMP"
	}
	var redacted string
	var raw string
	if len(rawPayload) > 0 {
		if protocol == "CWMP" {
			redacted = string(security.RedactXML(rawPayload))
		} else {
			redacted = string(security.RedactJSON(rawPayload))
		}
		raw = string(rawPayload)
	}
	entry := InspectorEntry{
		Seq:        i.seq.Add(1),
		Time:       time.Now(),
		Protocol:   protocol,
		DeviceKey:  deviceKey,
		Direction:  direction,
		HTTPStatus: httpStatus,
		Method:     method,
		CWMPID:     security.RedactString(msgID),
		RemoteAddr: remoteAddr,
		Payload:    redacted,
		RawPayload: raw,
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
