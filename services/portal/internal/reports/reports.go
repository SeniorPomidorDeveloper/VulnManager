package reports

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/auth"
)

var (
	ErrNotFound             = errors.New("reports: report not found")
	ErrUnavailable          = errors.New("reports: report storage is unavailable")
	ErrStorageNotConfigured = errors.New("reports: report storage is not configured")
)

type Reader interface {
	Open(ctx context.Context, key string) (io.ReadCloser, int64, error)
}

type ScanReport struct {
	Key  string
	Tool string
	Scan string
}

type Store interface {
	ScanReport(ctx context.Context, tenant, productID string, scanID uuid.UUID) (ScanReport, bool, error)
	FindingRaw(ctx context.Context, tenant, productID string, findingID uuid.UUID) ([]byte, bool, error)
}

type Report struct {
	Body     io.ReadCloser
	Size     int64
	Filename string
}

type Service struct {
	store  Store
	reader Reader
}

func New(st Store, reader Reader) *Service {
	return &Service{store: st, reader: reader}
}

func (s *Service) RawFinding(ctx context.Context, sess auth.Session, productID string, id uuid.UUID) ([]byte, error) {
	raw, found, err := s.store.FindingRaw(ctx, sess.TenantID, productID, id)
	if err != nil {
		return nil, fmt.Errorf("read raw finding: %w", err)
	}
	if !found || len(raw) == 0 {
		return nil, ErrNotFound
	}
	return raw, nil
}

func (s *Service) ScanReport(ctx context.Context, sess auth.Session, productID string, scanID uuid.UUID) (Report, error) {
	ref, found, err := s.store.ScanReport(ctx, sess.TenantID, productID, scanID)
	if err != nil {
		return Report{}, fmt.Errorf("read scan report reference: %w", err)
	}
	if !found {
		return Report{}, ErrNotFound
	}
	if s.reader == nil {
		return Report{}, ErrStorageNotConfigured
	}
	body, size, err := s.reader.Open(ctx, ref.Key)
	if err != nil {
		return Report{}, err
	}
	return Report{
		Body:     body,
		Size:     size,
		Filename: filename(ref),
	}, nil
}

func filename(ref ScanReport) string {
	tool := ref.Tool
	if tool == "" {
		tool = "report"
	}
	scan := ref.Scan
	if scan == "" {
		scan = "scan"
	}
	return tool + "-" + scan + ".json"
}
