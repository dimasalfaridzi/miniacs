package cwmp

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"miniacs/internal/config"
	"miniacs/internal/device"
	"miniacs/internal/logging"
	"miniacs/internal/queue"
	"miniacs/internal/security"
)

// SessionState tracks a CPE's CWMP HTTP session progression.
type SessionState string

const (
	SessionAwaitInform   SessionState = "AwaitInform"
	SessionIdle          SessionState = "Idle"
	SessionAwaitResponse SessionState = "AwaitResponse"
	SessionClosed        SessionState = "Closed"
)

// TaskOutcome describes the completion status returned by an ActiveJob step.
type TaskOutcome struct {
	Completed    bool
	Requeue      bool
	Result       string
	ProvStatus   device.ProvisionStatus
	ProvNote     string
	DestVerified bool
}

// ActiveJob drives multi-step RPC sequences within a CWMP session.
type ActiveJob interface {
	Next(cwmpNS, msgID string, resp *ParsedEnvelope) (outbound []byte, method string, done bool, outcome TaskOutcome)
}

// JobFactory creates an ActiveJob for a queued task.
type JobFactory func(task *queue.Task, dev device.Device) ActiveJob

// Session holds per-CPE CWMP session state.
type Session struct {
	ID           string
	DeviceKey    string
	RemoteIP     string
	RemoteAddr   string
	CWMPNS       string
	CWMPVersion  string
	State        SessionState
	HoldRequests bool
	ActiveTask   *queue.Task
	ActiveJob    ActiveJob
	PendingMsgID string
	CreatedAt    time.Time
	LastActivity time.Time
}

// SessionOptions configures the SessionManager.
type SessionOptions struct {
	Registry       *device.Registry
	Queue          *queue.Queue
	Inspector      *Inspector
	JobFactory     JobFactory
	GetMode        func() config.OperatingMode
	GetACSConfig   func() config.ACSConfig
	GetQueueConfig func() config.QueueConfig
	SessionLog     *logging.Logger
	CWMPLog        *logging.Logger
	SecurityLog    *logging.Logger
	OnChange       func()
}

// SessionManager coordinates concurrent CWMP CPE sessions, device registration, and task dispatch.
type SessionManager struct {
	mu       sync.Mutex
	opts     SessionOptions
	sessions map[string]*Session
	byIP     map[string]string // remote IP -> active session ID (supports cookie-less CPEs)
	msgSeq   atomic.Uint64
}

// NewSessionManager creates a SessionManager.
func NewSessionManager(opts SessionOptions) *SessionManager {
	if opts.Inspector == nil {
		opts.Inspector = NewInspector(2000)
	}
	return &SessionManager{
		opts:     opts,
		sessions: make(map[string]*Session),
		byIP:     make(map[string]string),
	}
}

// ActiveCount returns the number of non-closed sessions.
func (m *SessionManager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, s := range m.sessions {
		if s.State != SessionClosed {
			n++
		}
	}
	return n
}

func (m *SessionManager) deleteSessionLocked(id string) {
	if s, ok := m.sessions[id]; ok {
		if cur, mapped := m.byIP[s.RemoteIP]; mapped && cur == id {
			delete(m.byIP, s.RemoteIP)
		}
		delete(m.sessions, id)
	}
}

func (m *SessionManager) resolveSessionLocked(cookieSID, remoteIP string) (*Session, bool) {
	if cookieSID != "" {
		if s, ok := m.sessions[cookieSID]; ok && s.State != SessionClosed {
			return s, true
		}
	}
	if mappedID, ok := m.byIP[remoteIP]; ok {
		if s, ok := m.sessions[mappedID]; ok && s.State != SessionClosed {
			return s, true
		}
	}
	return nil, false
}

// ReapExpired closes sessions that exceeded timeout, requeueing interrupted in-flight tasks.
func (m *SessionManager) ReapExpired(now time.Time, timeout time.Duration) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	type interruptedTask struct {
		deviceKey string
		task      *queue.Task
	}
	var interrupted []interruptedTask

	m.mu.Lock()
	expiredCount := 0
	for id, s := range m.sessions {
		if s.State == SessionClosed || now.Sub(s.LastActivity) > timeout {
			if s.ActiveTask != nil {
				interrupted = append(interrupted, interruptedTask{deviceKey: s.DeviceKey, task: s.ActiveTask})
			}
			m.deleteSessionLocked(id)
			expiredCount++
		}
	}
	m.mu.Unlock()

	for _, it := range interrupted {
		requeued := m.opts.Queue.RequeueOrFail(it.task.ID, string(device.ProvDisconnected), now)
		if !it.task.ReadOnly {
			m.opts.Registry.SetProvisionStatus(it.deviceKey, device.ProvDisconnected, "CPE timed out before completing RPC")
		}
		if m.opts.SessionLog != nil {
			m.opts.SessionLog.Warn("Session timed out with in-flight task",
				"device", it.deviceKey, "task", it.task.ID, "requeued", requeued)
		}
	}
	if expiredCount > 0 && m.opts.OnChange != nil {
		m.opts.OnChange()
	}
}

// HandleHTTP processes one CWMP HTTP POST exchange and returns HTTP status, optional cookie, and XML body.
func (m *SessionManager) HandleHTTP(r *http.Request, body []byte) (status int, setCookie string, respBody []byte) {
	now := time.Now()
	remoteIP := remoteHost(r.RemoteAddr)
	cookieSID := ""
	if c, err := r.Cookie("MiniACSSession"); err == nil && strings.TrimSpace(c.Value) != "" {
		cookieSID = strings.TrimSpace(c.Value)
	}

	// Empty HTTP POST indicates the CPE has no more requests and is ready for ACS RPCs.
	if len(strings.TrimSpace(string(body))) == 0 {
		return m.handleEmptyPost(cookieSID, remoteIP, r.RemoteAddr, now)
	}

	env, err := ParseSOAP(body)
	if err != nil {
		logKey := cookieSID
		if logKey == "" {
			logKey = "ip-" + remoteIP
		}
		m.opts.Inspector.Record(logKey, "CPE -> ACS", http.StatusBadRequest, "MalformedXML", "", r.RemoteAddr, body)
		if m.opts.CWMPLog != nil {
			m.opts.CWMPLog.Warn("Invalid SOAP payload", "remote", r.RemoteAddr, "error", err)
		}
		fault := BuildFault(DefaultCWMPNS, "", "Client", "Malformed SOAP", 8003, err.Error())
		m.opts.Inspector.Record(logKey, "ACS -> CPE", http.StatusOK, "Fault", "", r.RemoteAddr, fault)
		return http.StatusOK, "", fault
	}

	// Inform starts or resets a CPE session.
	if env.Method == "Inform" && env.Inform != nil {
		return m.handleInform(cookieSID, remoteIP, r.RemoteAddr, env, body, now)
	}

	m.mu.Lock()
	sess, ok := m.resolveSessionLocked(cookieSID, remoteIP)
	if !ok {
		m.mu.Unlock()
		logKey := cookieSID
		if logKey == "" {
			logKey = "ip-" + remoteIP
		}
		m.opts.Inspector.Record(logKey, "CPE -> ACS", http.StatusBadRequest, env.Method, env.HeaderID, r.RemoteAddr, body)
		fault := BuildFault(env.CWMPNS, env.HeaderID, "Client", "Session not initialized", 8002, "Inform required before RPCs")
		m.opts.Inspector.Record(logKey, "ACS -> CPE", http.StatusOK, "Fault", env.HeaderID, r.RemoteAddr, fault)
		return http.StatusOK, "", fault
	}
	sess.LastActivity = now
	if env.CWMPNS != "" {
		sess.CWMPNS = env.CWMPNS
	}
	if env.HoldRequests {
		sess.HoldRequests = true
	}
	sid := sess.ID
	devKey := sess.DeviceKey
	cwmpNS := sess.CWMPNS
	m.mu.Unlock()

	m.opts.Inspector.Record(devKey, "CPE -> ACS", http.StatusOK, env.Method, env.HeaderID, r.RemoteAddr, body)

	// Ingest any read-only parameter/writability info learned from responses.
	if env.GetParameterNamesResp != nil {
		metas := make([]device.ParamMeta, 0, len(env.GetParameterNamesResp.ParameterList))
		for _, p := range env.GetParameterNamesResp.ParameterList {
			metas = append(metas, device.ParamMeta{Name: p.Name, Writable: p.Writable()})
		}
		m.opts.Registry.UpdateWritable(devKey, metas, now)
	}
	if env.GetParameterValuesResp != nil {
		updates := make([]device.ParamUpdate, 0, len(env.GetParameterValuesResp.ParameterList))
		for _, p := range env.GetParameterValuesResp.ParameterList {
			updates = append(updates, device.ParamUpdate{Name: p.Name, Value: p.Value, Type: p.Type})
		}
		m.opts.Registry.UpdateParams(devKey, updates, now)
	}

	// CPE-initiated requests during session:
	switch env.Method {
	case "GetRPCMethods":
		out := BuildGetRPCMethodsResponse(cwmpNS, env.HeaderID, []string{"Inform", "GetRPCMethods", "TransferComplete"})
		m.opts.Inspector.Record(devKey, "ACS -> CPE", http.StatusOK, "GetRPCMethodsResponse", env.HeaderID, r.RemoteAddr, out)
		return http.StatusOK, "", out
	case "TransferComplete":
		if env.TransferComplete != nil && m.opts.CWMPLog != nil {
			m.opts.CWMPLog.Info("TransferComplete received",
				"device", devKey,
				"command_key", env.TransferComplete.CommandKey,
				"fault_code", env.TransferComplete.FaultCode,
				"fault_string", env.TransferComplete.FaultString,
			)
		}
		out := BuildTransferCompleteResponse(cwmpNS, env.HeaderID)
		m.opts.Inspector.Record(devKey, "ACS -> CPE", http.StatusOK, "TransferCompleteResponse", env.HeaderID, r.RemoteAddr, out)
		return http.StatusOK, "", out
	}

	// Otherwise this is a response (or Fault) to an ACS-initiated RPC.
	return m.advanceSession(sid, env, r.RemoteAddr, now)
}

func (m *SessionManager) handleEmptyPost(cookieSID, remoteIP, remoteAddr string, now time.Time) (int, string, []byte) {
	m.mu.Lock()
	sess, ok := m.resolveSessionLocked(cookieSID, remoteIP)
	if !ok {
		m.mu.Unlock()
		logKey := cookieSID
		if logKey == "" {
			logKey = "ip-" + remoteIP
		}
		m.opts.Inspector.Record(logKey, "CPE -> ACS", http.StatusNoContent, "(Empty POST - no session)", "", remoteAddr, nil)
		return http.StatusNoContent, "", nil
	}
	sess.LastActivity = now
	sess.HoldRequests = false
	sid := sess.ID
	devKey := sess.DeviceKey
	activeJob := sess.ActiveJob
	activeTask := sess.ActiveTask
	if activeJob != nil && activeTask != nil {
		sess.ActiveJob = nil
		sess.ActiveTask = nil
		sess.State = SessionClosed
		m.deleteSessionLocked(sid)
	}
	m.mu.Unlock()

	m.opts.Inspector.Record(devKey, "CPE -> ACS", http.StatusOK, "(Empty POST)", "", remoteAddr, nil)

	// If CPE sent an empty POST while we were awaiting a response to an RPC, treat as interrupted.
	if activeJob != nil && activeTask != nil {
		requeued := m.opts.Queue.RequeueOrFail(activeTask.ID, string(device.ProvInterrupted), now)
		if !activeTask.ReadOnly {
			m.opts.Registry.SetProvisionStatus(devKey, device.ProvInterrupted, "CPE sent empty POST while RPC response was pending")
		}
		if m.opts.SessionLog != nil {
			m.opts.SessionLog.Warn("Unexpected empty POST during active RPC", "device", devKey, "requeued", requeued)
		}
		m.opts.Inspector.Record(devKey, "ACS -> CPE", http.StatusNoContent, "HTTP 204", "", remoteAddr, nil)
		return http.StatusNoContent, "", nil
	}

	return m.advanceSession(sid, nil, remoteAddr, now)
}

func (m *SessionManager) handleInform(cookieSID, remoteIP, remoteAddr string, env *ParsedEnvelope, raw []byte, now time.Time) (int, string, []byte) {
	inf := env.Inform
	devKey := device.MakeKey(inf.DeviceId.OUI, inf.DeviceId.ProductClass, inf.DeviceId.SerialNumber)
	m.opts.Inspector.Record(devKey, "CPE -> ACS", http.StatusOK, "Inform", env.HeaderID, remoteAddr, raw)

	acsCfg := config.ACSConfig{AutoReadManagementServer: true}
	if m.opts.GetACSConfig != nil {
		acsCfg = m.opts.GetACSConfig()
	}

	// Enforce optional serial allow-list before registering or answering.
	if acsCfg.AllowListEnabled {
		allowed := false
		for _, s := range acsCfg.AllowListSerials {
			if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(inf.DeviceId.SerialNumber)) {
				allowed = true
				break
			}
		}
		if !allowed {
			if m.opts.SecurityLog != nil {
				m.opts.SecurityLog.Warn("Rejected unlisted CPE Inform", "serial", inf.DeviceId.SerialNumber, "ip", remoteIP)
			}
			m.opts.Inspector.Record(devKey, "ACS -> CPE", http.StatusForbidden, "HTTP 403 Forbidden", env.HeaderID, remoteAddr, nil)
			return http.StatusForbidden, "", nil
		}
	}

	// Cancel/requeue any stale session for this same device that had an in-flight task.
	var interruptedTasks []*queue.Task
	m.mu.Lock()
	for oldID, old := range m.sessions {
		if old.DeviceKey == devKey && old.State != SessionClosed {
			if old.ActiveTask != nil {
				interruptedTasks = append(interruptedTasks, old.ActiveTask)
			}
			m.deleteSessionLocked(oldID)
		}
	}

	sid := cookieSID
	newCookie := ""
	if sid == "" {
		sid = newSessionID()
		newCookie = fmt.Sprintf("MiniACSSession=%s; Path=/; HttpOnly", sid)
	}

	sess := &Session{
		ID:           sid,
		DeviceKey:    devKey,
		RemoteIP:     remoteIP,
		RemoteAddr:   remoteIP,
		CWMPNS:       env.CWMPNS,
		CWMPVersion:  env.CWMPVersion,
		State:        SessionIdle,
		HoldRequests: env.HoldRequests,
		CreatedAt:    now,
		LastActivity: now,
	}
	m.sessions[sid] = sess
	m.byIP[remoteIP] = sid
	m.mu.Unlock()

	for _, t := range interruptedTasks {
		m.opts.Queue.RequeueOrFail(t.ID, string(device.ProvInterrupted), now)
		if !t.ReadOnly {
			m.opts.Registry.SetProvisionStatus(devKey, device.ProvInterrupted, "New Inform arrived before previous RPC finished")
		}
	}

	events := make([]string, 0, len(inf.Event))
	for _, ev := range inf.Event {
		events = append(events, ev.EventCode)
	}
	params := make([]device.ParamUpdate, 0, len(inf.ParameterList))
	for _, p := range inf.ParameterList {
		params = append(params, device.ParamUpdate{Name: p.Name, Value: p.Value, Type: p.Type})
	}

	dev, isNew := m.opts.Registry.UpsertFromInform(device.InformInfo{
		Manufacturer:  inf.DeviceId.Manufacturer,
		OUI:           inf.DeviceId.OUI,
		ProductClass:  inf.DeviceId.ProductClass,
		SerialNumber:  inf.DeviceId.SerialNumber,
		CWMPVersion:   env.CWMPVersion,
		CWMPNamespace: env.CWMPNS,
		IPAddress:     remoteIP,
		Events:        events,
		Params:        params,
		Now:           now,
	})

	if m.opts.CWMPLog != nil {
		m.opts.CWMPLog.Info("Inform received", "device", devKey, "ip", remoteIP, "events", strings.Join(events, ","), "cwmp", env.CWMPVersion)
	}
	if isNew && m.opts.SessionLog != nil {
		m.opts.SessionLog.Info("Device registered", "device", devKey, "model", string(dev.DataModel))
	}

	// Automatic read-only discovery tasks when needed (safe in both Monitor and Provisioning modes).
	qCfg := config.QueueConfig{ExpirationMinutes: 60, MaxRetries: 3}
	if m.opts.GetQueueConfig != nil {
		qCfg = m.opts.GetQueueConfig()
	}
	expMin := qCfg.ExpirationMinutes
	if expMin < 1 {
		expMin = 1
	}
	exp := now.Add(time.Duration(expMin) * time.Minute)
	if dev.DataModel == device.ModelUnknown {
		_, _ = m.opts.Queue.Enqueue(queue.Task{
			DeviceKey:  devKey,
			Kind:       queue.KindGetParameterNames,
			ReadOnly:   true,
			ParamPath:  "",
			NextLevel:  true,
			MaxRetries: qCfg.MaxRetries,
			ExpiresAt:  exp,
			DedupKey:   queue.ComputeDedupKey(devKey, queue.KindGetParameterNames, "root-nextlevel"),
		}, now)
	} else {
		root := dev.DataModel.RootPrefix()
		isBoot := false
		for _, ev := range events {
			if ev == "0 BOOTSTRAP" || ev == "1 BOOT" {
				isBoot = true
				break
			}
		}
		if acsCfg.AutoDiscoverTree && (isNew || (isBoot && len(dev.Params) < 20)) {
			_, _ = m.opts.Queue.Enqueue(queue.Task{
				DeviceKey:  devKey,
				Kind:       queue.KindGetParameterNames,
				ReadOnly:   true,
				ParamPath:  root,
				NextLevel:  false,
				MaxRetries: qCfg.MaxRetries,
				ExpiresAt:  exp,
				DedupKey:   queue.ComputeDedupKey(devKey, queue.KindGetParameterNames, "auto-tree:"+root),
			}, now)
			_, _ = m.opts.Queue.Enqueue(queue.Task{
				DeviceKey:  devKey,
				Kind:       queue.KindGetParameterValues,
				ReadOnly:   true,
				ParamNames: []string{root},
				MaxRetries: qCfg.MaxRetries,
				ExpiresAt:  exp,
				DedupKey:   queue.ComputeDedupKey(devKey, queue.KindGetParameterValues, "auto-tree:"+root),
			}, now)
		} else if acsCfg.AutoReadManagementServer {
			if _, ok := dev.Params[root+"ManagementServer.URL"]; !ok {
				_, _ = m.opts.Queue.Enqueue(queue.Task{
					DeviceKey:  devKey,
					Kind:       queue.KindGetParameterNames,
					ReadOnly:   true,
					ParamPath:  root + "ManagementServer.",
					NextLevel:  true,
					MaxRetries: qCfg.MaxRetries,
					ExpiresAt:  exp,
					DedupKey:   queue.ComputeDedupKey(devKey, queue.KindGetParameterNames, root+"ManagementServer."),
				}, now)
				_, _ = m.opts.Queue.Enqueue(queue.Task{
					DeviceKey:  devKey,
					Kind:       queue.KindGetParameterValues,
					ReadOnly:   true,
					ParamNames: []string{root + "ManagementServer."},
					MaxRetries: qCfg.MaxRetries,
					ExpiresAt:  exp,
					DedupKey:   queue.ComputeDedupKey(devKey, queue.KindGetParameterValues, root+"ManagementServer."),
				}, now)
			}
		}
	}

	if m.opts.OnChange != nil {
		m.opts.OnChange()
	}

	resp := BuildInformResponse(env.CWMPNS, env.HeaderID, 1)
	m.opts.Inspector.Record(devKey, "ACS -> CPE", http.StatusOK, "InformResponse", env.HeaderID, remoteAddr, resp)
	return http.StatusOK, newCookie, resp
}

func (m *SessionManager) advanceSession(sid string, env *ParsedEnvelope, remoteAddr string, now time.Time) (int, string, []byte) {
	m.mu.Lock()
	sess, ok := m.sessions[sid]
	if !ok || sess.State == SessionClosed {
		m.mu.Unlock()
		return http.StatusNoContent, "", nil
	}
	devKey := sess.DeviceKey
	cwmpNS := sess.CWMPNS
	hold := sess.HoldRequests
	activeJob := sess.ActiveJob
	activeTask := sess.ActiveTask
	m.mu.Unlock()

	if activeJob != nil && activeTask != nil {
		msgID := m.nextMsgID()
		out, method, done, outcome := activeJob.Next(cwmpNS, msgID, env)
		if !done && len(out) > 0 {
			m.mu.Lock()
			if s, ok := m.sessions[sid]; ok {
				s.State = SessionAwaitResponse
				s.PendingMsgID = msgID
				s.LastActivity = now
			}
			m.mu.Unlock()
			m.opts.Inspector.Record(devKey, "ACS -> CPE", http.StatusOK, method, msgID, remoteAddr, out)
			return http.StatusOK, "", out
		}

		// Task finished (completed, failed, or requeue).
		m.mu.Lock()
		if s, ok := m.sessions[sid]; ok {
			s.ActiveJob = nil
			s.ActiveTask = nil
			s.State = SessionIdle
		}
		m.mu.Unlock()

		if outcome.Completed {
			m.opts.Queue.Complete(activeTask.ID, outcome.Result, outcome.DestVerified, now)
		} else if outcome.Requeue {
			m.opts.Queue.RequeueOrFail(activeTask.ID, outcome.Result, now)
		} else {
			m.opts.Queue.Fail(activeTask.ID, outcome.Result, now)
		}
		if outcome.ProvStatus != "" {
			m.opts.Registry.SetProvisionStatus(devKey, outcome.ProvStatus, outcome.ProvNote)
		}
		if m.opts.OnChange != nil {
			m.opts.OnChange()
		}
	}

	if hold {
		return http.StatusNoContent, "", nil
	}

	mode := config.ModeMonitor
	if m.opts.GetMode != nil {
		mode = m.opts.GetMode()
	}

	nextTask := m.opts.Queue.NextDeliverable(devKey, mode, now)
	if nextTask == nil {
		m.mu.Lock()
		if s, ok := m.sessions[sid]; ok {
			s.State = SessionClosed
			m.deleteSessionLocked(sid)
		}
		m.mu.Unlock()
		m.opts.Inspector.Record(devKey, "ACS -> CPE", http.StatusNoContent, "HTTP 204", "", remoteAddr, nil)
		return http.StatusNoContent, "", nil
	}

	dev, _ := m.opts.Registry.Get(devKey)
	var job ActiveJob
	if m.opts.JobFactory != nil {
		job = m.opts.JobFactory(nextTask, dev)
	}
	if job == nil {
		job = m.newBuiltinJob(nextTask)
	}
	if job == nil {
		m.opts.Queue.Fail(nextTask.ID, "No job handler available", now)
		m.mu.Lock()
		if s, ok := m.sessions[sid]; ok {
			s.State = SessionClosed
			m.deleteSessionLocked(sid)
		}
		m.mu.Unlock()
		return http.StatusNoContent, "", nil
	}

	msgID := m.nextMsgID()
	out, method, done, outcome := job.Next(cwmpNS, msgID, nil)
	if done {
		if outcome.Completed {
			m.opts.Queue.Complete(nextTask.ID, outcome.Result, outcome.DestVerified, now)
		} else {
			m.opts.Queue.Fail(nextTask.ID, outcome.Result, now)
		}
		if outcome.ProvStatus != "" {
			m.opts.Registry.SetProvisionStatus(devKey, outcome.ProvStatus, outcome.ProvNote)
		}
		m.mu.Lock()
		if s, ok := m.sessions[sid]; ok {
			s.State = SessionClosed
			m.deleteSessionLocked(sid)
		}
		m.mu.Unlock()
		return http.StatusNoContent, "", nil
	}

	m.mu.Lock()
	if s, ok := m.sessions[sid]; ok {
		s.ActiveTask = nextTask
		s.ActiveJob = job
		s.State = SessionAwaitResponse
		s.PendingMsgID = msgID
		s.LastActivity = now
	}
	m.mu.Unlock()

	m.opts.Inspector.Record(devKey, "ACS -> CPE", http.StatusOK, method, msgID, remoteAddr, out)
	return http.StatusOK, "", out
}

func (m *SessionManager) nextMsgID() string {
	return fmt.Sprintf("miniacs-%d", m.msgSeq.Add(1))
}

func remoteHost(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

func newSessionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type readOnlyJob struct {
	task *queue.Task
	sent bool
}

func newReadOnlyJob(t *queue.Task) ActiveJob {
	if t == nil || !t.ReadOnly {
		return nil
	}
	return &readOnlyJob{task: t}
}

func (j *readOnlyJob) Next(cwmpNS, msgID string, resp *ParsedEnvelope) ([]byte, string, bool, TaskOutcome) {
	if !j.sent {
		j.sent = true
		switch j.task.Kind {
		case queue.KindGetRPCMethods:
			return BuildGetRPCMethods(cwmpNS, msgID), "GetRPCMethods", false, TaskOutcome{}
		case queue.KindGetParameterNames:
			return BuildGetParameterNames(cwmpNS, msgID, j.task.ParamPath, j.task.NextLevel), "GetParameterNames", false, TaskOutcome{}
		case queue.KindGetParameterValues:
			names := j.task.ParamNames
			if len(names) == 0 && j.task.ParamPath != "" {
				names = []string{j.task.ParamPath}
			}
			return BuildGetParameterValues(cwmpNS, msgID, names), "GetParameterValues", false, TaskOutcome{}
		default:
			return nil, "", true, TaskOutcome{Result: "Unsupported read-only task"}
		}
	}
	if resp == nil {
		return nil, "", true, TaskOutcome{Requeue: true, Result: "Session interrupted"}
	}
	if resp.Fault != nil {
		return nil, "", true, TaskOutcome{
			Result: fmt.Sprintf("CWMP Fault %d: %s", resp.Fault.CWMPFaultCode, resp.Fault.CWMPFaultString),
		}
	}
	return nil, "", true, TaskOutcome{Completed: true, Result: "OK"}
}

func (m *SessionManager) newBuiltinJob(t *queue.Task) ActiveJob {
	if t == nil {
		return nil
	}
	switch t.Kind {
	case queue.KindSetParameterValues:
		return newSetParamJob(t, m.opts.Registry)
	case queue.KindAddObject:
		return &addObjectJob{task: t, reg: m.opts.Registry}
	case queue.KindDeleteObject:
		return &deleteObjectJob{task: t, reg: m.opts.Registry}
	case queue.KindReboot:
		return &rebootJob{task: t}
	case queue.KindFactoryReset:
		return &factoryResetJob{task: t}
	case queue.KindDownload:
		return &downloadJob{task: t}
	default:
		return newReadOnlyJob(t)
	}
}

type addObjectJob struct {
	task         *queue.Task
	reg          *device.Registry
	step         int // 0=AddObject, 1=awaitAddResp->GPN, 2=awaitGPN->GPV, 3=awaitGPV->done
	instancePath string
	addStatus    int
}

func (j *addObjectJob) Next(cwmpNS, msgID string, resp *ParsedEnvelope) ([]byte, string, bool, TaskOutcome) {
	if j.step == 0 {
		j.step = 1
		return BuildAddObject(cwmpNS, msgID, j.task.ParamPath, "miniacs-"+j.task.ID), "AddObject", false, TaskOutcome{}
	}
	if resp == nil {
		return nil, "", true, TaskOutcome{Requeue: true, Result: "Session interrupted"}
	}
	if resp.Fault != nil {
		return nil, "", true, TaskOutcome{
			Result: fmt.Sprintf("CWMP Fault %d: %s", resp.Fault.CWMPFaultCode, resp.Fault.CWMPFaultString),
		}
	}
	switch j.step {
	case 1:
		if resp.AddObjectResp == nil {
			return nil, "", true, TaskOutcome{Result: fmt.Sprintf("Expected AddObjectResponse, got %s", resp.Method)}
		}
		j.addStatus = resp.AddObjectResp.Status
		j.instancePath = fmt.Sprintf("%s%d.", j.task.ParamPath, resp.AddObjectResp.InstanceNumber)
		j.step = 2
		return BuildGetParameterNames(cwmpNS, msgID, j.instancePath, false), "GetParameterNames", false, TaskOutcome{}
	case 2:
		j.step = 3
		return BuildGetParameterValues(cwmpNS, msgID, []string{j.instancePath}), "GetParameterValues", false, TaskOutcome{}
	default:
		msg := fmt.Sprintf("Created %s (status=%d)", j.instancePath, j.addStatus)
		return nil, "", true, TaskOutcome{Completed: true, Result: msg}
	}
}

type deleteObjectJob struct {
	task *queue.Task
	reg  *device.Registry
	sent bool
}

func (j *deleteObjectJob) Next(cwmpNS, msgID string, resp *ParsedEnvelope) ([]byte, string, bool, TaskOutcome) {
	if !j.sent {
		j.sent = true
		return BuildDeleteObject(cwmpNS, msgID, j.task.ParamPath, "miniacs-"+j.task.ID), "DeleteObject", false, TaskOutcome{}
	}
	if resp == nil {
		return nil, "", true, TaskOutcome{Requeue: true, Result: "Session interrupted"}
	}
	if resp.Fault != nil {
		return nil, "", true, TaskOutcome{
			Result: fmt.Sprintf("CWMP Fault %d: %s", resp.Fault.CWMPFaultCode, resp.Fault.CWMPFaultString),
		}
	}
	if resp.DeleteObjectResp == nil {
		return nil, "", true, TaskOutcome{Result: fmt.Sprintf("Expected DeleteObjectResponse, got %s", resp.Method)}
	}
	if j.reg != nil {
		j.reg.DeletePrefix(j.task.DeviceKey, j.task.ParamPath)
	}
	return nil, "", true, TaskOutcome{
		Completed: true,
		Result:    fmt.Sprintf("Deleted %s (status=%d)", j.task.ParamPath, resp.DeleteObjectResp.Status),
	}
}

type rebootJob struct {
	task *queue.Task
	sent bool
}

func (j *rebootJob) Next(cwmpNS, msgID string, resp *ParsedEnvelope) ([]byte, string, bool, TaskOutcome) {
	if !j.sent {
		j.sent = true
		return BuildReboot(cwmpNS, msgID, "miniacs-reboot-"+j.task.ID), "Reboot", false, TaskOutcome{}
	}
	if resp == nil {
		return nil, "", true, TaskOutcome{Requeue: true, Result: "Session interrupted"}
	}
	if resp.Fault != nil {
		return nil, "", true, TaskOutcome{
			Result: fmt.Sprintf("CWMP Fault %d: %s", resp.Fault.CWMPFaultCode, resp.Fault.CWMPFaultString),
		}
	}
	return nil, "", true, TaskOutcome{Completed: true, Result: "Reboot accepted"}
}

type factoryResetJob struct {
	task *queue.Task
	sent bool
}

func (j *factoryResetJob) Next(cwmpNS, msgID string, resp *ParsedEnvelope) ([]byte, string, bool, TaskOutcome) {
	if !j.sent {
		j.sent = true
		return BuildFactoryReset(cwmpNS, msgID), "FactoryReset", false, TaskOutcome{}
	}
	if resp == nil {
		return nil, "", true, TaskOutcome{Requeue: true, Result: "Session interrupted"}
	}
	if resp.Fault != nil {
		return nil, "", true, TaskOutcome{
			Result: fmt.Sprintf("CWMP Fault %d: %s", resp.Fault.CWMPFaultCode, resp.Fault.CWMPFaultString),
		}
	}
	return nil, "", true, TaskOutcome{Completed: true, Result: "FactoryReset accepted"}
}

type downloadJob struct {
	task *queue.Task
	sent bool
}

func (j *downloadJob) Next(cwmpNS, msgID string, resp *ParsedEnvelope) ([]byte, string, bool, TaskOutcome) {
	if !j.sent {
		if j.task.Download == nil {
			return nil, "", true, TaskOutcome{Result: "Missing Download specification"}
		}
		j.sent = true
		return BuildDownload(cwmpNS, msgID, DownloadRequest{
			CommandKey:     "miniacs-dl-" + j.task.ID,
			FileType:       j.task.Download.FileType,
			URL:            j.task.Download.URL,
			FileSize:       j.task.Download.FileSize,
			TargetFileName: j.task.Download.TargetFileName,
			DelaySeconds:   0,
		}), "Download", false, TaskOutcome{}
	}
	if resp == nil {
		return nil, "", true, TaskOutcome{Requeue: true, Result: "Session interrupted"}
	}
	if resp.Fault != nil {
		return nil, "", true, TaskOutcome{
			Result: fmt.Sprintf("CWMP Fault %d: %s", resp.Fault.CWMPFaultCode, resp.Fault.CWMPFaultString),
		}
	}
	if resp.DownloadResp == nil {
		return nil, "", true, TaskOutcome{Result: fmt.Sprintf("Expected DownloadResponse, got %s", resp.Method)}
	}
	return nil, "", true, TaskOutcome{
		Completed: true,
		Result:    fmt.Sprintf("Download accepted (status=%d)", resp.DownloadResp.Status),
	}
}

type setParamJob struct {
	task      *queue.Task
	reg       *device.Registry
	step      int // 0=init, 1=awaitSPV, 2=awaitReadback
	spvStatus int
	readNames []string
}

func newSetParamJob(t *queue.Task, reg *device.Registry) ActiveJob {
	if t == nil || t.Kind != queue.KindSetParameterValues || len(t.SetParams) == 0 {
		return nil
	}
	return &setParamJob{task: t, reg: reg}
}

func (j *setParamJob) Next(cwmpNS, msgID string, resp *ParsedEnvelope) ([]byte, string, bool, TaskOutcome) {
	if j.step == 0 {
		params := make([]SetParam, 0, len(j.task.SetParams))
		for _, p := range j.task.SetParams {
			typ := p.Type
			if typ == "" {
				typ = "xsd:string"
			}
			params = append(params, SetParam{Name: p.Name, Value: p.Value, Type: typ})
			if !security.IsSensitiveKey(p.Name) {
				j.readNames = append(j.readNames, p.Name)
			}
		}
		j.step = 1
		return BuildSetParameterValues(cwmpNS, msgID, "miniacs-"+j.task.ID, params), "SetParameterValues", false, TaskOutcome{}
	}

	if resp == nil {
		return nil, "", true, TaskOutcome{Requeue: true, Result: "Session interrupted"}
	}
	if resp.Fault != nil {
		return nil, "", true, TaskOutcome{
			Result: fmt.Sprintf("CWMP Fault %d: %s", resp.Fault.CWMPFaultCode, resp.Fault.CWMPFaultString),
		}
	}

	if j.step == 1 {
		if resp.SetParameterValuesResp == nil {
			return nil, "", true, TaskOutcome{Result: fmt.Sprintf("Expected SetParameterValuesResponse, got %s", resp.Method)}
		}
		j.spvStatus = resp.SetParameterValuesResp.Status
		if j.reg != nil {
			for _, p := range j.task.SetParams {
				j.reg.SetRawParam(j.task.DeviceKey, p.Name, p.Value, p.Type)
			}
		}
		if len(j.readNames) > 0 {
			j.step = 2
			return BuildGetParameterValues(cwmpNS, msgID, j.readNames), "GetParameterValues", false, TaskOutcome{}
		}
		msg := "Applied (status=0)"
		if j.spvStatus == 1 {
			msg = "Committed pending apply/reboot (status=1)"
		}
		return nil, "", true, TaskOutcome{Completed: true, Result: msg}
	}

	msg := "Applied (status=0)"
	if j.spvStatus == 1 {
		msg = "Committed pending apply/reboot (status=1)"
	}
	return nil, "", true, TaskOutcome{Completed: true, Result: msg}
}
