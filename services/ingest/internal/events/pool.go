package events

import (
	"context"
	"errors"
	"fmt"

	"vulnmanager/services/ingest/internal/jobs"
)

var ErrEmptyPool = errors.New("events: publisher pool needs at least one lane")

type Pool struct {
	idle  chan Lane
	lanes []Lane
}

type Lane interface {
	jobs.Publisher
	Close() error
}

func NewPool(lanes []Lane) (*Pool, error) {
	if len(lanes) == 0 {
		return nil, ErrEmptyPool
	}
	p := &Pool{idle: make(chan Lane, len(lanes)), lanes: lanes}
	for _, lane := range lanes {
		p.idle <- lane
	}
	return p, nil
}

func DialPool(cfg Config, size int) (*Pool, error) {
	lanes := make([]Lane, 0, size)
	for range size {
		lane, err := NewAMQPPublisher(cfg)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("publisher lane %d: %w", len(lanes), err), closeLanes(lanes))
		}
		lanes = append(lanes, lane)
	}
	return NewPool(lanes)
}

func (p *Pool) Publish(ctx context.Context, event jobs.Event) error {
	select {
	case lane := <-p.idle:
		defer func() { p.idle <- lane }()
		return lane.Publish(ctx, event)
	case <-ctx.Done():
		return fmt.Errorf("wait for publisher lane: %w", ctx.Err())
	}
}

func (p *Pool) Close() error {
	return closeLanes(p.lanes)
}

func closeLanes(lanes []Lane) error {
	var errs []error
	for _, lane := range lanes {
		errs = append(errs, lane.Close())
	}
	return errors.Join(errs...)
}
