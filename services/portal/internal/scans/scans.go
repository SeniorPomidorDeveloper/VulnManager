package scans

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/auth"
)

var (
	ErrNotFound      = errors.New("scans: scan not found")
	ErrInvalidCursor = errors.New("scans: cursor is invalid")
	ErrInvalidFilter = errors.New("scans: filter is invalid")
)

const (
	defaultPageLimit = 50
	maxPageLimit     = 100
)

type Status string

const (
	StatusRunning   Status = "running"
	StatusCompleted Status = "completed"
	StatusFailed    Status = "failed"
	StatusPartial   Status = "partial"
)

func validStatus(raw string) bool {
	switch Status(raw) {
	case StatusRunning, StatusCompleted, StatusFailed, StatusPartial:
		return true
	default:
		return false
	}
}

type ProcessingStatus string

const (
	ProcessingPending   ProcessingStatus = "pending"
	ProcessingCompleted ProcessingStatus = "completed"
)

type Completeness string

const (
	CompletenessFull    Completeness = "full"
	CompletenessPartial Completeness = "partial"
)

type Diagnostic struct {
	Level   string
	Code    string
	Message string
	Count   int
}

type Scan struct {
	ID               uuid.UUID
	ScannerScanID    string
	ContextID        string
	Tool             string
	Status           Status
	Completeness     Completeness
	ProcessingStatus ProcessingStatus
	StartedAt        time.Time
	FinishedAt       *time.Time
	FindingCount     *int
	Stats            map[string]any
	Diagnostics      []Diagnostic
}

func (s Scan) InProgress() bool {
	return s.Status == StatusRunning
}

type Filter struct {
	Tool    string
	Context string
	Status  string
}

type Page struct {
	Items      []Scan
	NextCursor string
}

type Store interface {
	ListScans(ctx context.Context, tenant, productID string, filter Filter, after Cursor, limit int) ([]Scan, error)
	Scan(ctx context.Context, tenant, productID string, id uuid.UUID) (Scan, bool, error)
	ScanDiagnostics(ctx context.Context, tenant string, id uuid.UUID) ([]Diagnostic, error)
}

type Service struct {
	store Store
}

func New(st Store) *Service {
	return &Service{store: st}
}

func (s *Service) List(ctx context.Context, sess auth.Session, productID, cursor string, filter Filter, limit int) (Page, error) {
	if err := ValidateFilter(filter); err != nil {
		return Page{}, err
	}
	after, err := DecodeCursor(cursor)
	if err != nil {
		return Page{}, err
	}
	limit = clampLimit(limit)
	items, err := s.store.ListScans(ctx, sess.TenantID, productID, filter, after, limit+1)
	if err != nil {
		return Page{}, fmt.Errorf("list scans: %w", err)
	}
	page := Page{}
	if len(items) > limit {
		items = items[:limit]
		page.NextCursor = EncodeCursor(items[len(items)-1])
	}
	page.Items = items
	return page, nil
}

func (s *Service) Get(ctx context.Context, sess auth.Session, productID string, id uuid.UUID) (Scan, error) {
	scan, found, err := s.store.Scan(ctx, sess.TenantID, productID, id)
	if err != nil {
		return Scan{}, fmt.Errorf("read scan: %w", err)
	}
	if !found {
		return Scan{}, ErrNotFound
	}
	diagnostics, err := s.store.ScanDiagnostics(ctx, sess.TenantID, id)
	if err != nil {
		return Scan{}, fmt.Errorf("read scan diagnostics: %w", err)
	}
	scan.Diagnostics = mergeRunDiagnostics(scan.Stats, diagnostics)
	return scan, nil
}

func mergeRunDiagnostics(stats map[string]any, found []Diagnostic) []Diagnostic {
	diagnostics := found
	if reason, ok := stats["error"].(string); ok && reason != "" {
		diagnostics = append([]Diagnostic{{
			Level:   "error",
			Code:    "run_failed",
			Message: reason,
			Count:   1,
		}}, diagnostics...)
	}
	return diagnostics
}

func clampLimit(limit int) int {
	if limit <= 0 {
		return defaultPageLimit
	}
	if limit > maxPageLimit {
		return maxPageLimit
	}
	return limit
}

type Cursor struct {
	StartedAt time.Time
	ID        uuid.UUID
}

func EncodeCursor(scan Scan) string {
	raw := "s|" + scan.StartedAt.UTC().Format(time.RFC3339Nano) + "|" + scan.ID.String()
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func DecodeCursor(cursor string) (Cursor, error) {
	if cursor == "" {
		return Cursor{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return Cursor{}, ErrInvalidCursor
	}
	parts := strings.SplitN(strings.TrimPrefix(string(raw), "s|"), "|", 2)
	if len(parts) != 2 {
		return Cursor{}, ErrInvalidCursor
	}
	startedAt, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return Cursor{}, ErrInvalidCursor
	}
	id, err := uuid.Parse(parts[1])
	if err != nil {
		return Cursor{}, ErrInvalidCursor
	}
	return Cursor{StartedAt: startedAt, ID: id}, nil
}

func ValidateFilter(filter Filter) error {
	if filter.Status != "" && !validStatus(filter.Status) {
		return fmt.Errorf("%w: unknown status %q", ErrInvalidFilter, filter.Status)
	}
	return nil
}
