package provision

import (
	"strings"
	"testing"

	"miniacs/internal/config"
	"miniacs/internal/cwmp"
	"miniacs/internal/device"
	"miniacs/internal/queue"
	"miniacs/internal/security"
)

func TestPreviewMasksPassword(t *testing.T) {
	prof := config.Default().Profiles[0]
	if err := prof.SetPassword("LabSecretPW!"); err != nil {
		t.Fatal(err)
	}
	dev := device.Device{
		Key:       "001122-IGD-SN1",
		DataModel: device.ModelTR181,
		Params: map[string]device.ParamEntry{
			"Device.ManagementServer.URL": {Value: "http://old:7547/"},
		},
	}
	rows, err := Preview(dev, prof)
	if err != nil {
		t.Fatalf("Preview failed: %v", err)
	}
	for _, r := range rows {
		if strings.Contains(r.NewValue, "LabSecretPW!") {
			t.Fatalf("Preview leaked password: %+v", r)
		}
		if strings.HasSuffix(r.Path, ".Password") && r.NewValue != security.RedactedPlaceholder {
			t.Fatalf("expected redacted password in preview, got %+v", r)
		}
	}
}

func TestJobRejectsReadOnlyURLBeforeSPV(t *testing.T) {
	prof := config.Default().Profiles[0]
	task := &queue.Task{ID: "t1", DeviceKey: "001122-IGD-SN1", Profile: &prof}
	dev := device.Device{Key: "001122-IGD-SN1", DataModel: device.ModelTR181}
	hist := NewHistoryStore()
	job := NewJob(task, dev, nil, hist)

	out, method, done, _ := job.Next(cwmp.DefaultCWMPNS, "1", nil)
	if done || method != "GetParameterNames" || len(out) == 0 {
		t.Fatalf("expected GPN first, got method=%s done=%v", method, done)
	}

	// Simulate CPE reporting ManagementServer.URL as read-only (0).
	gpnResp := &cwmp.ParsedEnvelope{
		Method: "GetParameterNamesResponse",
		GetParameterNamesResp: &cwmp.GetParameterNamesResponse{
			ParameterList: []cwmp.ParameterInfoStruct{
				{Name: "Device.ManagementServer.URL", WritableRaw: "0"},
				{Name: "Device.ManagementServer.Username", WritableRaw: "1"},
			},
		},
	}
	_, _, done2, outcome := job.Next(cwmp.DefaultCWMPNS, "2", gpnResp)
	if !done2 || outcome.Completed || outcome.ProvStatus != device.ProvUnsupported {
		t.Fatalf("expected UnsupportedParameter without SPV, got done=%v outcome=%+v", done2, outcome)
	}
}

func TestJobSuccessStatus1CommittedPending(t *testing.T) {
	prof := config.Default().Profiles[0]
	prof.SetPeriodicInform = false
	task := &queue.Task{ID: "t2", DeviceKey: "001122-IGD-SN1", Profile: &prof}
	dev := device.Device{Key: "001122-IGD-SN1", DataModel: device.ModelTR181}
	hist := NewHistoryStore()
	job := NewJob(task, dev, nil, hist)

	_, _, _, _ = job.Next(cwmp.DefaultCWMPNS, "1", nil)

	gpnResp := &cwmp.ParsedEnvelope{
		Method: "GetParameterNamesResponse",
		GetParameterNamesResp: &cwmp.GetParameterNamesResponse{
			ParameterList: []cwmp.ParameterInfoStruct{
				{Name: "Device.ManagementServer.URL", WritableRaw: "1"},
				{Name: "Device.ManagementServer.Username", WritableRaw: "1"},
			},
		},
	}
	_, method, done, _ := job.Next(cwmp.DefaultCWMPNS, "2", gpnResp)
	if done || method != "SetParameterValues" {
		t.Fatalf("expected SetParameterValues, got method=%s done=%v", method, done)
	}

	spvResp := &cwmp.ParsedEnvelope{
		Method:                 "SetParameterValuesResponse",
		SetParameterValuesResp: &cwmp.SetParameterValuesResponse{Status: 1},
	}
	_, method2, done2, _ := job.Next(cwmp.DefaultCWMPNS, "3", spvResp)
	if done2 || method2 != "GetParameterValues" {
		t.Fatalf("expected readback GetParameterValues, got method=%s done=%v", method2, done2)
	}

	gpvResp := &cwmp.ParsedEnvelope{
		Method: "GetParameterValuesResponse",
		GetParameterValuesResp: &cwmp.GetParameterValuesResponse{
			ParameterList: []cwmp.ParameterValueStruct{
				{Name: "Device.ManagementServer.URL", Value: prof.ACSURL},
			},
		},
	}
	_, _, done3, outcome := job.Next(cwmp.DefaultCWMPNS, "4", gpvResp)
	if !done3 || !outcome.Completed || outcome.ProvStatus != device.ProvCommittedPending || outcome.DestVerified {
		t.Fatalf("unexpected final outcome: done=%v outcome=%+v", done3, outcome)
	}
}
