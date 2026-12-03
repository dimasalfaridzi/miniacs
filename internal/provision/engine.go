package provision

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"miniacs/internal/config"
	"miniacs/internal/cwmp"
	"miniacs/internal/device"
	"miniacs/internal/logging"
	"miniacs/internal/queue"
	"miniacs/internal/security"
)

// PreviewRow describes one proposed parameter write for operator review prior to approval.
type PreviewRow struct {
	Path         string
	CurrentValue string
	NewValue     string
	Writable     string
}

// HistoryEntry records a completed or failed provisioning attempt in the current session.
type HistoryEntry struct {
	Time                time.Time
	TaskID              string
	DeviceKey           string
	ProfileName         string
	Status              device.ProvisionStatus
	Detail              string
	DestinationVerified bool
}

// HistoryStore holds provisioning attempt outcomes in memory.
type HistoryStore struct {
	mu      sync.RWMutex
	entries []HistoryEntry
}

func NewHistoryStore() *HistoryStore {
	return &HistoryStore{}
}

func (h *HistoryStore) Add(e HistoryEntry) {
	h.mu.Lock()
	h.entries = append(h.entries, e)
	h.mu.Unlock()
}

func (h *HistoryStore) List() []HistoryEntry {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]HistoryEntry, len(h.entries))
	copy(out, h.entries)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// BuildParams calculates the parameter writes for a given data model root and profile.
func BuildParams(root string, prof config.ProfileConfig) ([]cwmp.SetParam, error) {
	if root == "" {
		return nil, fmt.Errorf("device data model is unknown; wait for parameter discovery before provisioning")
	}
	ms := root + "ManagementServer."
	params := []cwmp.SetParam{
		{Name: ms + "URL", Value: prof.ACSURL, Type: "xsd:string"},
	}
	if prof.Username != "" {
		params = append(params, cwmp.SetParam{Name: ms + "Username", Value: prof.Username, Type: "xsd:string"})
	}
	pw, err := prof.GetPassword()
	if err != nil {
		return nil, fmt.Errorf("decrypt profile password: %w", err)
	}
	if pw != "" {
		params = append(params, cwmp.SetParam{Name: ms + "Password", Value: pw, Type: "xsd:string"})
	}
	if prof.SetPeriodicInform {
		en := "0"
		if prof.PeriodicInformEnable {
			en = "1"
		}
		params = append(params, cwmp.SetParam{Name: ms + "PeriodicInformEnable", Value: en, Type: "xsd:boolean"})
		if prof.PeriodicInformInterval > 0 {
			params = append(params, cwmp.SetParam{
				Name:  ms + "PeriodicInformInterval",
				Value: fmt.Sprintf("%d", prof.PeriodicInformInterval),
				Type:  "xsd:unsignedInt",
			})
		}
	}
	return params, nil
}

// Preview generates redacted operator-facing change rows before explicit approval.
func Preview(dev device.Device, prof config.ProfileConfig) ([]PreviewRow, error) {
	root := dev.DataModel.RootPrefix()
	if root == "" {
		return nil, fmt.Errorf("device %s data model is Unknown; wait for Inform/GPN discovery", dev.Key)
	}
	params, err := BuildParams(root, prof)
	if err != nil {
		return nil, err
	}
	rows := make([]PreviewRow, 0, len(params))
	for _, p := range params {
		cur := "(unknown)"
		writ := "Unknown"
		if entry, ok := dev.Params[p.Name]; ok {
			if entry.Value != "" {
				cur = entry.Value
			} else {
				cur = "(empty)"
			}
			if entry.Writable != nil {
				if *entry.Writable {
					writ = "Yes"
				} else {
					writ = "No (read-only)"
				}
			}
		}
		newVal := p.Value
		if security.IsSensitiveKey(p.Name) {
			newVal = security.RedactedPlaceholder
		}
		rows = append(rows, PreviewRow{
			Path:         p.Name,
			CurrentValue: cur,
			NewValue:     newVal,
			Writable:     writ,
		})
	}
	return rows, nil
}

type jobStep int

const (
	stepInit jobStep = iota
	stepAwaitGPN
	stepAwaitSPV
	stepAwaitVerifyGPV
)

// Job executes an approved provisioning task over a CPE-initiated CWMP session.
type Job struct {
	task         *queue.Task
	dev          device.Device
	step         jobStep
	root         string
	targetParams []cwmp.SetParam
	spvStatus    int
	log          *logging.Logger
	history      *HistoryStore
}

// NewJob constructs a provisioning Job for task and device.
func NewJob(task *queue.Task, dev device.Device, log *logging.Logger, history *HistoryStore) cwmp.ActiveJob {
	return &Job{
		task:    task,
		dev:     dev,
		step:    stepInit,
		log:     log,
		history: history,
	}
}

func (j *Job) Next(cwmpNS, msgID string, resp *cwmp.ParsedEnvelope) ([]byte, string, bool, cwmp.TaskOutcome) {
	if j.step == stepInit {
		if j.task.Profile == nil {
			return j.finishFail(device.ProvFault, "Missing provisioning profile")
		}
		root := j.dev.DataModel.RootPrefix()
		if root == "" {
			return j.finishFail(device.ProvUnsupported, "Device data model unknown; run GetParameterNames discovery first")
		}
		j.root = root
		params, err := BuildParams(root, *j.task.Profile)
		if err != nil {
			return j.finishFail(device.ProvFault, err.Error())
		}
		j.targetParams = params
		j.step = stepAwaitGPN
		return cwmp.BuildGetParameterNames(cwmpNS, msgID, root+"ManagementServer.", true), "GetParameterNames", false, cwmp.TaskOutcome{}
	}

	if resp == nil {
		return nil, "", true, cwmp.TaskOutcome{
			Requeue:    true,
			Result:     string(device.ProvInterrupted),
			ProvStatus: device.ProvInterrupted,
			ProvNote:   "Session interrupted before provisioning finished",
		}
	}

	if resp.Fault != nil {
		code := resp.Fault.CWMPFaultCode
		msg := resp.Fault.CWMPFaultString
		if msg == "" {
			msg = resp.Fault.FaultString
		}
		if code == 9005 || code == 9007 || code == 9008 {
			return j.finishFail(device.ProvUnsupported, fmt.Sprintf("CWMP Fault %d: %s", code, msg))
		}
		return j.finishFail(device.ProvFault, fmt.Sprintf("CWMP Fault %d: %s", code, msg))
	}

	switch j.step {
	case stepAwaitGPN:
		if resp.GetParameterNamesResp == nil {
			return j.finishFail(device.ProvFault, fmt.Sprintf("Expected GetParameterNamesResponse, got %s", resp.Method))
		}
		writMap := make(map[string]bool, len(resp.GetParameterNamesResp.ParameterList))
		for _, pi := range resp.GetParameterNamesResp.ParameterList {
			writMap[pi.Name] = pi.Writable()
		}
		var unsupported []string
		for _, p := range j.targetParams {
			w, exists := writMap[p.Name]
			if !exists {
				unsupported = append(unsupported, p.Name+" (missing)")
			} else if !w {
				unsupported = append(unsupported, p.Name+" (read-only)")
			}
		}
		if len(unsupported) > 0 {
			return j.finishFail(device.ProvUnsupported, "Unsupported or read-only parameter(s): "+strings.Join(unsupported, ", "))
		}
		j.step = stepAwaitSPV
		return cwmp.BuildSetParameterValues(cwmpNS, msgID, "miniacs-"+j.task.ID, j.targetParams), "SetParameterValues", false, cwmp.TaskOutcome{}

	case stepAwaitSPV:
		if resp.SetParameterValuesResp == nil {
			return j.finishFail(device.ProvFault, fmt.Sprintf("Expected SetParameterValuesResponse, got %s", resp.Method))
		}
		j.spvStatus = resp.SetParameterValuesResp.Status
		if j.log != nil {
			j.log.Info("Configuration accepted", "device", j.dev.Key, "status", j.spvStatus)
			j.log.Warn("Destination connectivity unverified", "device", j.dev.Key, "target_acs", j.task.Profile.ACSURL)
		}
		j.step = stepAwaitVerifyGPV
		// Read back URL only (never read back Password).
		return cwmp.BuildGetParameterValues(cwmpNS, msgID, []string{j.root + "ManagementServer.URL"}), "GetParameterValues", false, cwmp.TaskOutcome{}

	case stepAwaitVerifyGPV:
		st := device.ProvApplied
		detail := "Configuration applied (destination ACS connectivity unverified)"
		if j.spvStatus == 1 {
			st = device.ProvCommittedPending
			detail = "Configuration committed; pending application/reboot (destination ACS connectivity unverified)"
		}
		if resp.GetParameterValuesResp != nil {
			for _, pv := range resp.GetParameterValuesResp.ParameterList {
				if pv.Name == j.root+"ManagementServer.URL" && pv.Value != j.task.Profile.ACSURL {
					detail = fmt.Sprintf("%s; readback URL=%s", detail, pv.Value)
				}
			}
		}
		j.recordHistory(st, detail)
		return nil, "", true, cwmp.TaskOutcome{
			Completed:    true,
			Result:       detail,
			ProvStatus:   st,
			ProvNote:     detail,
			DestVerified: false,
		}
	}

	return j.finishFail(device.ProvFault, "Unexpected provisioning state")
}

func (j *Job) finishFail(st device.ProvisionStatus, detail string) ([]byte, string, bool, cwmp.TaskOutcome) {
	if j.log != nil {
		j.log.Warn("Provisioning unsuccessful", "device", j.dev.Key, "status", string(st), "detail", detail)
	}
	j.recordHistory(st, detail)
	return nil, "", true, cwmp.TaskOutcome{
		Completed:    false,
		Result:       detail,
		ProvStatus:   st,
		ProvNote:     detail,
		DestVerified: false,
	}
}

func (j *Job) recordHistory(st device.ProvisionStatus, detail string) {
	if j.history == nil {
		return
	}
	profName := ""
	if j.task.Profile != nil {
		profName = j.task.Profile.Name
	}
	j.history.Add(HistoryEntry{
		Time:                time.Now(),
		TaskID:              j.task.ID,
		DeviceKey:           j.dev.Key,
		ProfileName:         profName,
		Status:              st,
		Detail:              detail,
		DestinationVerified: false,
	})
}
