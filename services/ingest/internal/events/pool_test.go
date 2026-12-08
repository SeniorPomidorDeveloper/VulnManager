package events

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vulnmanager/services/ingest/internal/jobs"
)

type blockingLane struct {
	release  <-chan struct{}
	inFlight *atomic.Int32
	peak     *atomic.Int32
	closed   atomic.Bool
}

func (l *blockingLane) Publish(ctx context.Context, _ jobs.Event) error {
	now := l.inFlight.Add(1)
	defer l.inFlight.Add(-1)
	for {
		seen := l.peak.Load()
		if now <= seen || l.peak.CompareAndSwap(seen, now) {
			break
		}
	}
	select {
	case <-l.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *blockingLane) Close() error {
	l.closed.Store(true)
	return nil
}

func lanes(n int, release <-chan struct{}) ([]Lane, *atomic.Int32) {
	var inFlight, peak atomic.Int32
	out := make([]Lane, n)
	for i := range out {
		out[i] = &blockingLane{release: release, inFlight: &inFlight, peak: &peak}
	}
	return out, &peak
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPool_PublishesInParallelUpToLanes(t *testing.T) {
	release := make(chan struct{})
	all, peak := lanes(3, release)
	pool, err := NewPool(all)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- pool.Publish(context.Background(), jobs.Event{})
		}()
	}
	waitFor(t, func() bool { return peak.Load() == 3 })
	close(release)
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("publish: %v", err)
		}
	}
	if got := peak.Load(); got != 3 {
		t.Fatalf("peak in-flight publishes = %d, want 3 (one per lane)", got)
	}
}

func TestPool_WaitingForLaneHonoursContext(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	all, peak := lanes(1, release)
	pool, err := NewPool(all)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = pool.Publish(context.Background(), jobs.Event{}) }()
	waitFor(t, func() bool { return peak.Load() == 1 })

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err = pool.Publish(ctx, jobs.Event{})

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want deadline exceeded while waiting for a lane", err)
	}
}

func TestPool_CloseClosesEveryLane(t *testing.T) {
	all, _ := lanes(2, nil)
	pool, err := NewPool(all)
	if err != nil {
		t.Fatal(err)
	}

	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}

	for i, lane := range all {
		if !lane.(*blockingLane).closed.Load() {
			t.Fatalf("lane %d not closed", i)
		}
	}
}

func TestNewPool_RejectsEmpty(t *testing.T) {
	if _, err := NewPool(nil); !errors.Is(err, ErrEmptyPool) {
		t.Fatalf("got %v, want ErrEmptyPool", err)
	}
}
