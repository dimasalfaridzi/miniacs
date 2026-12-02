package queue

import (
	"errors"
	"testing"
	"time"

	"miniacs/internal/config"
)

func TestQueueModesDeduplicationAndExpiration(t *testing.T) {
	q := NewQueue()
	now := time.Now()

	// Enqueue write task and read-only task.
	prof := config.Default().Profiles[0]
	writeTask, err := q.Enqueue(Task{
		DeviceKey:  "001122-IGD-SN1",
		Kind:       KindProvisionProfile,
		ReadOnly:   false,
		Approved:   true,
		Profile:    &prof,
		MaxRetries: 1,
		ExpiresAt:  now.Add(10 * time.Minute),
		DedupKey:   ComputeProfileDedupKey("001122-IGD-SN1", prof),
	}, now)
	if err != nil {
		t.Fatalf("enqueue write: %v", err)
	}

	// Duplicate active task must be rejected.
	_, err = q.Enqueue(Task{
		DeviceKey: "001122-IGD-SN1",
		Kind:      KindProvisionProfile,
		DedupKey:  ComputeProfileDedupKey("001122-IGD-SN1", prof),
	}, now)
	if !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}

	// Monitor mode must NOT pop write task.
	if got := q.NextDeliverable("001122-IGD-SN1", config.ModeMonitor, now); got != nil {
		t.Fatalf("monitor mode unexpectedly dispatched write task: %+v", got)
	}

	// Provisioning mode pops approved write task.
	got := q.NextDeliverable("001122-IGD-SN1", config.ModeProvisioning, now)
	if got == nil || got.ID != writeTask.ID {
		t.Fatalf("expected write task in provisioning mode, got %+v", got)
	}

	// Requeue once, then fail on second attempt.
	if !q.RequeueOrFail(got.ID, "interrupted", now.Add(time.Second)) {
		t.Fatalf("expected first requeue to succeed")
	}
	got2 := q.NextDeliverable("001122-IGD-SN1", config.ModeProvisioning, now.Add(2*time.Second))
	if got2 == nil {
		t.Fatalf("expected requeued task")
	}
	q.Complete(got2.ID, "Applied", false, now.Add(3*time.Second))

	// Completed task must not be duplicated.
	_, err = q.Enqueue(Task{
		DeviceKey: "001122-IGD-SN1",
		Kind:      KindProvisionProfile,
		DedupKey:  ComputeProfileDedupKey("001122-IGD-SN1", prof),
	}, now.Add(4*time.Second))
	if !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate for already-completed task, got %v", err)
	}

	// Expiration test.
	expTask, err := q.Enqueue(Task{
		DeviceKey: "001122-IGD-SN2",
		Kind:      KindGetParameterValues,
		ReadOnly:  true,
		ParamPath: "Device.",
		ExpiresAt: now.Add(5 * time.Second),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if n := q.Expire(now.Add(10 * time.Second)); n != 1 {
		t.Fatalf("expected 1 expired task, got %d", n)
	}
	for _, tk := range q.List() {
		if tk.ID == expTask.ID && tk.Status != StatusExpired {
			t.Fatalf("expected StatusExpired, got %s", tk.Status)
		}
	}
}
