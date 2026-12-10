package queue

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"miniacs/internal/config"
)

var (
	ErrDuplicate    = errors.New("duplicate active or already-completed task")
	ErrTaskNotFound = errors.New("task not found")
	ErrCannotCancel = errors.New("task cannot be cancelled in current state")
)

// TaskKind identifies the type of queued CWMP work.
type TaskKind string

const (
	KindGetRPCMethods      TaskKind = "GetRPCMethods"
	KindGetParameterNames  TaskKind = "GetParameterNames"
	KindGetParameterValues TaskKind = "GetParameterValues"
	KindSetParameterValues TaskKind = "SetParameterValues"
	KindAddObject          TaskKind = "AddObject"
	KindDeleteObject       TaskKind = "DeleteObject"
	KindReboot             TaskKind = "Reboot"
	KindFactoryReset       TaskKind = "FactoryReset"
	KindDownload           TaskKind = "Download"
	KindProvisionProfile   TaskKind = "ProvisionProfile"
	KindUSPOperate         TaskKind = "USPOperate"
	KindTR469Check         TaskKind = "TR469Check"
)

// SetParamItem describes a single parameter write for KindSetParameterValues tasks.
type SetParamItem struct {
	Name  string
	Value string
	Type  string
}

// DownloadSpec describes a file transfer for KindDownload tasks.
type DownloadSpec struct {
	FileType       string
	URL            string
	FileSize       int64
	TargetFileName string
}

// TaskStatus tracks the lifecycle of an asynchronous queued task.
type TaskStatus string

const (
	StatusPending    TaskStatus = "Pending"
	StatusInProgress TaskStatus = "InProgress"
	StatusCompleted  TaskStatus = "Completed"
	StatusFailed     TaskStatus = "Failed"
	StatusCancelled  TaskStatus = "Cancelled"
	StatusExpired    TaskStatus = "Expired"
)

// Task represents a single unit of queued CWMP work associated with one CPE.
type Task struct {
	ID                  string
	DeviceKey           string
	Kind                TaskKind
	ReadOnly            bool
	Approved            bool
	ParamPath           string
	NextLevel           bool
	ParamNames          []string
	SetParams           []SetParamItem
	Download            *DownloadSpec
	Profile             *config.ProfileConfig
	Command             string
	CommandArgs         map[string]string
	CreatedAt           time.Time
	ExpiresAt           time.Time
	UpdatedAt           time.Time
	Status              TaskStatus
	Retries             int
	MaxRetries          int
	Result              string
	DestinationVerified bool
	DedupKey            string
	History             []string
}

// Queue manages per-device FIFO CWMP tasks in memory.
type Queue struct {
	mu    sync.Mutex
	tasks []*Task
	byID  map[string]*Task
}

// NewQueue initializes an empty RPC task queue.
func NewQueue() *Queue {
	return &Queue{
		byID: make(map[string]*Task),
	}
}

// ComputeDedupKey generates a stable deduplication key without exposing plaintext secrets.
func ComputeDedupKey(deviceKey string, kind TaskKind, detail string) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s", deviceKey, kind, detail)))
	return hex.EncodeToString(h[:16])
}

// ComputeProfileDedupKey hashes non-secret and encrypted profile attributes for duplicate prevention.
func ComputeProfileDedupKey(deviceKey string, p config.ProfileConfig) string {
	detail := fmt.Sprintf("%s|%s|%s|%s|%v|%v|%d",
		p.ID, p.ACSURL, p.Username, p.PasswordDPAPI,
		p.SetPeriodicInform, p.PeriodicInformEnable, p.PeriodicInformInterval)
	return ComputeDedupKey(deviceKey, KindProvisionProfile, detail)
}

// Enqueue adds a new task if no active or already-completed task has the same DedupKey.
func (q *Queue) Enqueue(t Task, now time.Time) (Task, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if t.ID == "" {
		t.ID = newTaskID()
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	t.UpdatedAt = now
	t.Status = StatusPending
	if t.ExpiresAt.IsZero() {
		t.ExpiresAt = now.Add(60 * time.Minute)
	}
	if t.DedupKey == "" {
		t.DedupKey = ComputeDedupKey(t.DeviceKey, t.Kind, fmt.Sprintf("%s|%v|%s", t.ParamPath, t.NextLevel, strings.Join(t.ParamNames, ",")))
	}
	t.History = append(t.History, fmt.Sprintf("%s queued", now.Format("15:04:05")))

	q.mu.Lock()
	defer q.mu.Unlock()

	for _, existing := range q.tasks {
		if existing.DeviceKey == t.DeviceKey && existing.DedupKey == t.DedupKey {
			if existing.Status == StatusPending || existing.Status == StatusInProgress {
				return Task{}, ErrDuplicate
			}
			if t.Kind == KindProvisionProfile && existing.Status == StatusCompleted {
				return Task{}, ErrDuplicate
			}
		}
	}

	cp := cloneTask(&t)
	q.tasks = append(q.tasks, &cp)
	q.byID[cp.ID] = &cp
	return cloneTask(&cp), nil
}

// NextDeliverable expires stale tasks and pops the next eligible Pending task for deviceKey.
// In Monitor mode only ReadOnly tasks are eligible; in Provisioning mode approved write tasks are also eligible.
func (q *Queue) NextDeliverable(deviceKey string, mode config.OperatingMode, now time.Time) *Task {
	if now.IsZero() {
		now = time.Now()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.expireLocked(now)

	for _, t := range q.tasks {
		if t.DeviceKey != deviceKey || t.Status != StatusPending {
			continue
		}
		if !t.ReadOnly {
			if mode != config.ModeProvisioning || !t.Approved {
				continue
			}
		}
		t.Status = StatusInProgress
		t.UpdatedAt = now
		t.History = append(t.History, fmt.Sprintf("%s dispatched", now.Format("15:04:05")))
		cp := cloneTask(t)
		return &cp
	}
	return nil
}

// Complete marks an InProgress task as Completed.
func (q *Queue) Complete(id, result string, destVerified bool, now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	t, ok := q.byID[id]
	if !ok {
		return
	}
	t.Status = StatusCompleted
	t.Result = result
	t.DestinationVerified = destVerified
	t.UpdatedAt = now
	t.History = append(t.History, fmt.Sprintf("%s completed: %s", now.Format("15:04:05"), result))
}

// Fail marks a task as permanently Failed without retrying.
func (q *Queue) Fail(id, result string, now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	t, ok := q.byID[id]
	if !ok {
		return
	}
	t.Status = StatusFailed
	t.Result = result
	t.UpdatedAt = now
	t.History = append(t.History, fmt.Sprintf("%s failed: %s", now.Format("15:04:05"), result))
}

// RequeueOrFail increments retry count and either re-queues the task as Pending or marks it Failed.
func (q *Queue) RequeueOrFail(id, reason string, now time.Time) (requeued bool) {
	if now.IsZero() {
		now = time.Now()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	t, ok := q.byID[id]
	if !ok {
		return false
	}
	t.Retries++
	t.UpdatedAt = now
	t.Result = reason
	if t.Retries <= t.MaxRetries && now.Before(t.ExpiresAt) {
		t.Status = StatusPending
		t.History = append(t.History, fmt.Sprintf("%s requeued (retry %d/%d): %s", now.Format("15:04:05"), t.Retries, t.MaxRetries, reason))
		return true
	}
	if !now.Before(t.ExpiresAt) {
		t.Status = StatusExpired
		t.History = append(t.History, fmt.Sprintf("%s expired: %s", now.Format("15:04:05"), reason))
	} else {
		t.Status = StatusFailed
		t.History = append(t.History, fmt.Sprintf("%s failed after %d retries: %s", now.Format("15:04:05"), t.Retries-1, reason))
	}
	return false
}

// Cancel cancels a Pending task.
func (q *Queue) Cancel(id string, now time.Time) error {
	if now.IsZero() {
		now = time.Now()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	t, ok := q.byID[id]
	if !ok {
		return ErrTaskNotFound
	}
	if t.Status != StatusPending {
		return ErrCannotCancel
	}
	t.Status = StatusCancelled
	t.Result = "Cancelled by operator"
	t.UpdatedAt = now
	t.History = append(t.History, fmt.Sprintf("%s cancelled", now.Format("15:04:05")))
	return nil
}

// Retry enqueues a fresh Pending copy of a failed, expired, or cancelled task.
func (q *Queue) Retry(id string, now, expiresAt time.Time) (Task, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if expiresAt.IsZero() {
		expiresAt = now.Add(60 * time.Minute)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	orig, ok := q.byID[id]
	if !ok {
		return Task{}, ErrTaskNotFound
	}
	if orig.Status != StatusFailed && orig.Status != StatusExpired && orig.Status != StatusCancelled {
		return Task{}, fmt.Errorf("task %s in state %s cannot be retried", id, orig.Status)
	}
	cp := cloneTask(orig)
	cp.ID = newTaskID()
	cp.CreatedAt = now
	cp.UpdatedAt = now
	cp.ExpiresAt = expiresAt
	cp.Status = StatusPending
	cp.Retries = 0
	cp.Result = ""
	cp.DestinationVerified = false
	cp.DedupKey = ComputeDedupKey(cp.DeviceKey, cp.Kind, fmt.Sprintf("retry|%s|%d", orig.ID, now.UnixNano()))
	cp.History = []string{fmt.Sprintf("%s retried from %s", now.Format("15:04:05"), orig.ID)}

	q.tasks = append(q.tasks, &cp)
	q.byID[cp.ID] = &cp
	return cloneTask(&cp), nil
}

// CancelDevice cancels all Pending tasks for a specific device (used when removing a device).
func (q *Queue) CancelDevice(deviceKey string, now time.Time) int {
	if now.IsZero() {
		now = time.Now()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for _, t := range q.tasks {
		if t.DeviceKey == deviceKey && t.Status == StatusPending {
			t.Status = StatusCancelled
			t.Result = "Device removed by operator"
			t.UpdatedAt = now
			t.History = append(t.History, fmt.Sprintf("%s cancelled (device removed)", now.Format("15:04:05")))
			n++
		}
	}
	return n
}

// Expire sweeps Pending tasks whose ExpiresAt has elapsed.
func (q *Queue) Expire(now time.Time) int {
	if now.IsZero() {
		now = time.Now()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.expireLocked(now)
}

func (q *Queue) expireLocked(now time.Time) int {
	count := 0
	for _, t := range q.tasks {
		if t.Status == StatusPending && !t.ExpiresAt.IsZero() && now.After(t.ExpiresAt) {
			t.Status = StatusExpired
			t.Result = "Timeout (expired before CPE session)"
			t.UpdatedAt = now
			t.History = append(t.History, fmt.Sprintf("%s expired", now.Format("15:04:05")))
			count++
		}
	}
	return count
}

// List returns copies of all tasks sorted newest first.
func (q *Queue) List() []Task {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]Task, 0, len(q.tasks))
	for _, t := range q.tasks {
		out = append(out, cloneTask(t))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// PendingCount returns the count of Pending or InProgress tasks.
func (q *Queue) PendingCount() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for _, t := range q.tasks {
		if t.Status == StatusPending || t.Status == StatusInProgress {
			n++
		}
	}
	return n
}

func cloneTask(t *Task) Task {
	cp := *t
	cp.ParamNames = append([]string(nil), t.ParamNames...)
	cp.SetParams = append([]SetParamItem(nil), t.SetParams...)
	cp.History = append([]string(nil), t.History...)
	if t.Download != nil {
		d := *t.Download
		cp.Download = &d
	}
	if t.Profile != nil {
		p := *t.Profile
		cp.Profile = &p
	}
	if len(t.CommandArgs) > 0 {
		cp.CommandArgs = make(map[string]string, len(t.CommandArgs))
		for k, v := range t.CommandArgs {
			cp.CommandArgs[k] = v
		}
	}
	return cp
}

func newTaskID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
