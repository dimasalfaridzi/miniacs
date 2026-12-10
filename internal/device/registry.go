package device

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"miniacs/internal/security"
)

// Protocol identifiers for managed CPEs and USP Agents.
const (
	ProtoCWMP     = "CWMP"
	ProtoUSPWS    = "USP/WS"
	ProtoUSPMQTT  = "USP/MQTT"
	ProtoUSPSTOMP = "USP/STOMP"
)

// DataModel represents the TR-069 / TR-369 root data model detected on a CPE.
type DataModel string

const (
	ModelUnknown DataModel = "Unknown"
	ModelTR098   DataModel = "TR-098"
	ModelTR181   DataModel = "TR-181"
)

// RootPrefix returns the management data model root path ("InternetGatewayDevice." or "Device.").
func (m DataModel) RootPrefix() string {
	switch m {
	case ModelTR098:
		return "InternetGatewayDevice."
	case ModelTR181:
		return "Device."
	default:
		return ""
	}
}

// ProvisionStatus describes the latest provisioning state for a device.
type ProvisionStatus string

const (
	ProvNone             ProvisionStatus = "None"
	ProvPending          ProvisionStatus = "Pending"
	ProvAccepted         ProvisionStatus = "Configuration accepted"
	ProvApplied          ProvisionStatus = "Configuration applied"
	ProvCommittedPending ProvisionStatus = "Committed (pending apply)"
	ProvFault            ProvisionStatus = "CWMP fault"
	ProvUnsupported      ProvisionStatus = "Unsupported parameter"
	ProvInterrupted      ProvisionStatus = "Session interrupted"
	ProvDisconnected     ProvisionStatus = "Device disconnected"
	ProvTimeout          ProvisionStatus = "Timeout"
)

// WriteOnlyPlaceholder indicates a TR-069 write-only sensitive parameter that returned empty on read.
const WriteOnlyPlaceholder = "(empty / write-only)"

// ParamEntry caches a device parameter's redacted value, in-memory raw value, type, and writability.
type ParamEntry struct {
	Value    string
	RawValue string
	Type     string
	Writable *bool
	Updated  time.Time
}

// DisplayValue returns RawValue when reveal is true, otherwise the redacted Value.
// Write-only sensitive parameters that returned empty retain the write-only indicator.
func (e ParamEntry) DisplayValue(reveal bool) string {
	if reveal {
		if e.RawValue == "" && e.Value == WriteOnlyPlaceholder {
			return WriteOnlyPlaceholder
		}
		return e.RawValue
	}
	return e.Value
}

// Device holds identity, capability, and cached parameter metadata for one CPE or USP Agent.
type Device struct {
	Key                  string
	Protocol             string // ProtoCWMP, ProtoUSPWS, ProtoUSPMQTT, ProtoUSPSTOMP
	EndpointID           string
	Manufacturer         string
	OUI                  string
	ProductClass         string
	SerialNumber         string
	HardwareVersion      string
	SoftwareVersion      string
	CWMPVersion          string
	CWMPNamespace        string
	USPVersion           string
	MTPDetails           string
	Online               bool
	SupportedCommands    []string
	IPAddress            string
	DataModel            DataModel
	ConnectionRequestURL string
	ProvisioningCode     string
	LastEvents           []string
	LastEventSummary     string
	InformCount          int
	FirstSeen            time.Time
	LastSeen             time.Time
	ProvisionStatus      ProvisionStatus
	ProvisionNote        string
	Params               map[string]ParamEntry
}

// USPAgentInfo carries normalized USP Agent identity and parameter data into the Registry.
type USPAgentInfo struct {
	EndpointID   string
	Protocol     string
	USPVersion   string
	MTPDetails   string
	Online       bool
	IPAddress    string
	Manufacturer string
	OUI          string
	ProductClass string
	SerialNumber string
	Events       []string
	Params       []ParamUpdate
	Commands     []string
	Now          time.Time
}

// InformInfo carries normalized Inform identity and parameter data into the Registry.
type InformInfo struct {
	Manufacturer  string
	OUI           string
	ProductClass  string
	SerialNumber  string
	CWMPVersion   string
	CWMPNamespace string
	IPAddress     string
	Events        []string
	Params        []ParamUpdate
	Now           time.Time
}

// ParamUpdate represents an inbound parameter name/value pair.
type ParamUpdate struct {
	Name  string
	Value string
	Type  string
}

// ParamMeta represents writability metadata learned from GetParameterNamesResponse.
type ParamMeta struct {
	Name     string
	Writable bool
}

// ConnectionRequestCreds returns any cached ConnectionRequestUsername and ConnectionRequestPassword
// retained in memory for this device.
func (d Device) ConnectionRequestCreds() (user, pass string) {
	for k, e := range d.Params {
		if strings.HasSuffix(k, ".ManagementServer.ConnectionRequestUsername") {
			user = e.RawValue
		} else if strings.HasSuffix(k, ".ManagementServer.ConnectionRequestPassword") {
			pass = e.RawValue
		}
	}
	return user, pass
}

// MakeKey constructs the canonical device identifier OUI-ProductClass-Serial.
func MakeKey(oui, productClass, serial string) string {
	o := strings.TrimSpace(oui)
	pc := strings.TrimSpace(productClass)
	sn := strings.TrimSpace(serial)
	if o == "" {
		o = "UNKNOWN"
	}
	if pc == "" {
		pc = "CPE"
	}
	if sn == "" {
		sn = "NOSERIAL"
	}
	return fmt.Sprintf("%s-%s-%s", o, pc, sn)
}

// Registry stores discovered CPE devices in memory, thread-safely.
type Registry struct {
	mu      sync.RWMutex
	devices map[string]*Device
}

// NewRegistry creates an empty in-memory device Registry.
func NewRegistry() *Registry {
	return &Registry{
		devices: make(map[string]*Device),
	}
}

// UpsertFromInform creates or updates a device entry from a parsed CWMP Inform.
// It returns a deep copy of the Device and whether this was a newly registered device.
func (r *Registry) UpsertFromInform(info InformInfo) (Device, bool) {
	now := info.Now
	if now.IsZero() {
		now = time.Now()
	}
	key := MakeKey(info.OUI, info.ProductClass, info.SerialNumber)

	r.mu.Lock()
	defer r.mu.Unlock()

	d, exists := r.devices[key]
	if !exists {
		d = &Device{
			Key:             key,
			Protocol:        ProtoCWMP,
			DataModel:       ModelUnknown,
			FirstSeen:       now,
			ProvisionStatus: ProvNone,
			Params:          make(map[string]ParamEntry),
		}
		r.devices[key] = d
	}
	if d.Protocol == "" {
		d.Protocol = ProtoCWMP
	}

	if info.Manufacturer != "" {
		d.Manufacturer = info.Manufacturer
	}
	if info.OUI != "" {
		d.OUI = info.OUI
	}
	if info.ProductClass != "" {
		d.ProductClass = info.ProductClass
	}
	if info.SerialNumber != "" {
		d.SerialNumber = info.SerialNumber
	}
	if info.CWMPVersion != "" {
		d.CWMPVersion = info.CWMPVersion
	}
	if info.CWMPNamespace != "" {
		d.CWMPNamespace = info.CWMPNamespace
	}
	if info.IPAddress != "" {
		d.IPAddress = info.IPAddress
	}
	d.LastEvents = append([]string(nil), info.Events...)
	d.LastEventSummary = strings.Join(info.Events, ", ")
	d.InformCount++
	d.LastSeen = now

	r.ingestParamsLocked(d, info.Params, now)
	return cloneDevice(d), !exists
}

// UpsertUSPAgent creates or updates a USP Agent entry keyed by EndpointID (fallback OUI-PC-SN).
func (r *Registry) UpsertUSPAgent(info USPAgentInfo) (Device, bool) {
	now := info.Now
	if now.IsZero() {
		now = time.Now()
	}
	key := strings.TrimSpace(info.EndpointID)
	if key == "" {
		key = MakeKey(info.OUI, info.ProductClass, info.SerialNumber)
	}
	proto := strings.TrimSpace(info.Protocol)
	if proto == "" {
		proto = ProtoUSPWS
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	d, exists := r.devices[key]
	if !exists {
		d = &Device{
			Key:             key,
			Protocol:        proto,
			EndpointID:      key,
			DataModel:       ModelTR181,
			FirstSeen:       now,
			ProvisionStatus: ProvNone,
			Params:          make(map[string]ParamEntry),
		}
		r.devices[key] = d
	}

	d.Protocol = proto
	if info.EndpointID != "" {
		d.EndpointID = info.EndpointID
	}
	if info.USPVersion != "" {
		d.USPVersion = info.USPVersion
	}
	if info.MTPDetails != "" {
		d.MTPDetails = info.MTPDetails
	}
	d.Online = info.Online
	if info.IPAddress != "" {
		d.IPAddress = info.IPAddress
	}
	if info.Manufacturer != "" {
		d.Manufacturer = info.Manufacturer
	}
	if info.OUI != "" {
		d.OUI = info.OUI
	}
	if info.ProductClass != "" {
		d.ProductClass = info.ProductClass
	}
	if info.SerialNumber != "" {
		d.SerialNumber = info.SerialNumber
	}
	if d.DataModel == ModelUnknown {
		d.DataModel = ModelTR181
	}
	if len(info.Events) > 0 {
		d.LastEvents = append([]string(nil), info.Events...)
		d.LastEventSummary = strings.Join(info.Events, ", ")
		d.InformCount++
	} else if !exists {
		d.LastEventSummary = "Connected (" + proto + ")"
		d.InformCount++
	}
	d.LastSeen = now
	if len(info.Commands) > 0 {
		mergeCommandsLocked(d, info.Commands)
	}
	r.ingestParamsLocked(d, info.Params, now)
	return cloneDevice(d), !exists
}

// SetUSPOnline updates a USP Agent's live connection status and MTP details.
func (r *Registry) SetUSPOnline(key string, online bool, mtpDetails string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.devices[key]
	if !ok {
		return
	}
	d.Online = online
	if mtpDetails != "" {
		d.MTPDetails = mtpDetails
	}
	if online {
		d.LastSeen = time.Now()
	}
}

// UpdateUSPCommands merges supported USP Operate command paths for a device.
func (r *Registry) UpdateUSPCommands(key string, cmds []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.devices[key]
	if !ok {
		return
	}
	mergeCommandsLocked(d, cmds)
	d.LastSeen = time.Now()
}

func mergeCommandsLocked(d *Device, cmds []string) {
	seen := make(map[string]struct{}, len(d.SupportedCommands)+len(cmds))
	for _, c := range d.SupportedCommands {
		if c != "" {
			seen[c] = struct{}{}
		}
	}
	for _, c := range cmds {
		c = strings.TrimSpace(c)
		if c != "" {
			seen[c] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	d.SupportedCommands = out
}

// UpdateParams merges GPV/Inform parameter values into the device cache, redacting secrets at ingest.
func (r *Registry) UpdateParams(key string, params []ParamUpdate, now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.devices[key]
	if !ok {
		return
	}
	r.ingestParamsLocked(d, params, now)
	d.LastSeen = now
}

// UpdateWritable merges GetParameterNames writability flags into the device cache.
func (r *Registry) UpdateWritable(key string, metas []ParamMeta, now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.devices[key]
	if !ok {
		return
	}
	for _, m := range metas {
		detectModelFromName(d, m.Name)
		entry := d.Params[m.Name]
		w := m.Writable
		entry.Writable = &w
		entry.Updated = now
		d.Params[m.Name] = entry
	}
	d.LastSeen = now
}

// SetRawParam stores a parameter value written directly by MiniACS (such as SetParameterValues),
// retaining the raw value in memory while redacting sensitive display values.
func (r *Registry) SetRawParam(key, name, value, typ string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.devices[key]
	if !ok {
		return
	}
	detectModelFromName(d, name)
	entry := d.Params[name]
	if security.IsSensitiveKey(name) {
		if value != "" {
			security.RegisterSecret(value)
			entry.RawValue = value
			entry.Value = security.RedactedPlaceholder
		} else {
			entry.RawValue = ""
			entry.Value = WriteOnlyPlaceholder
		}
	} else {
		entry.Value = security.RedactString(value)
		entry.RawValue = value
	}
	if strings.TrimSpace(typ) != "" {
		entry.Type = strings.TrimSpace(typ)
	}
	entry.Updated = now
	d.Params[name] = entry
}

// SetProvisionStatus updates the device's provisioning status and note.
func (r *Registry) SetProvisionStatus(key string, status ProvisionStatus, note string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.devices[key]
	if !ok {
		return
	}
	d.ProvisionStatus = status
	d.ProvisionNote = note
}

// DeletePrefix removes all cached parameters for key starting with prefix (used after DeleteObject).
func (r *Registry) DeletePrefix(key, prefix string) int {
	if prefix == "" {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.devices[key]
	if !ok {
		return 0
	}
	removed := 0
	for name := range d.Params {
		if strings.HasPrefix(name, prefix) {
			delete(d.Params, name)
			removed++
		}
	}
	return removed
}

// Delete removes a device from the in-memory registry.
func (r *Registry) Delete(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.devices[key]; !ok {
		return false
	}
	delete(r.devices, key)
	return true
}

// Get returns a copy of the device matching key.
func (r *Registry) Get(key string) (Device, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.devices[key]
	if !ok {
		return Device{}, false
	}
	return cloneDevice(d), true
}

// List returns copies of all registered devices ordered by LastSeen descending.
func (r *Registry) List() []Device {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Device, 0, len(r.devices))
	for _, d := range r.devices {
		out = append(out, cloneDevice(d))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// Count returns the number of registered devices.
func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.devices)
}

func (r *Registry) ingestParamsLocked(d *Device, params []ParamUpdate, now time.Time) {
	for _, p := range params {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			continue
		}
		detectModelFromName(d, name)

		entry := d.Params[name]
		val := p.Value
		rawVal := p.Value
		if security.IsSensitiveKey(name) {
			if p.Value == "" {
				if entry.RawValue != "" {
					// Preserve previously known in-memory secret when a TR-069 write-only read returns "".
					rawVal = entry.RawValue
					val = security.RedactedPlaceholder
				} else {
					rawVal = ""
					val = WriteOnlyPlaceholder
				}
			} else {
				val = security.RedactedPlaceholder
			}
		} else {
			val = security.RedactString(val)
		}

		entry.Value = val
		entry.RawValue = rawVal
		if strings.TrimSpace(p.Type) != "" {
			entry.Type = strings.TrimSpace(p.Type)
		}
		entry.Updated = now
		d.Params[name] = entry

		switch {
		case strings.HasSuffix(name, ".DeviceInfo.HardwareVersion"):
			if val != "" {
				d.HardwareVersion = val
			}
		case strings.HasSuffix(name, ".DeviceInfo.SoftwareVersion"):
			if val != "" {
				d.SoftwareVersion = val
			}
		case strings.HasSuffix(name, ".DeviceInfo.ProvisioningCode"):
			d.ProvisioningCode = val
		case strings.HasSuffix(name, ".ManagementServer.ConnectionRequestURL"):
			d.ConnectionRequestURL = val
		}
	}
}

func detectModelFromName(d *Device, name string) {
	if strings.HasPrefix(name, "InternetGatewayDevice.") {
		d.DataModel = ModelTR098
	} else if strings.HasPrefix(name, "Device.") && d.DataModel == ModelUnknown {
		d.DataModel = ModelTR181
	}
}

func cloneDevice(d *Device) Device {
	cp := *d
	cp.LastEvents = append([]string(nil), d.LastEvents...)
	cp.SupportedCommands = append([]string(nil), d.SupportedCommands...)
	cp.Params = make(map[string]ParamEntry, len(d.Params))
	for k, v := range d.Params {
		if v.Writable != nil {
			w := *v.Writable
			v.Writable = &w
		}
		cp.Params[k] = v
	}
	return cp
}
