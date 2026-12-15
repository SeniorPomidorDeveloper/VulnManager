package findings

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/auth"
)

var (
	ErrNotFound      = errors.New("findings: finding not found")
	ErrInvalidCursor = errors.New("findings: cursor is invalid")
	ErrInvalidFilter = errors.New("findings: filter is invalid")
)

const (
	defaultPageLimit = 50
	maxPageLimit     = 100
	maxQueryLength   = 200
)

type Sort string

const (
	SortDetectedDesc Sort = "detected_at_desc"
	SortDetectedAsc  Sort = "detected_at_asc"
	SortSeverityDesc Sort = "severity_desc"
	SortSeverityAsc  Sort = "severity_asc"
)

func ParseSort(raw string) (Sort, error) {
	if raw == "" {
		return SortDetectedDesc, nil
	}
	switch Sort(raw) {
	case SortDetectedDesc, SortDetectedAsc, SortSeverityDesc, SortSeverityAsc:
		return Sort(raw), nil
	default:
		return "", fmt.Errorf("%w: unknown sort %q", ErrInvalidFilter, raw)
	}
}

type Filter struct {
	ScanID         *uuid.UUID
	Context        string
	Tool           string
	Kind           string
	Severity       string
	CWE            string
	Vulnerability  string
	RuleID         string
	Path           string
	PackageName    string
	PackageVersion string
	PURL           string
	CVSSMin        *float64
	CVSSMax        *float64
	DetectedFrom   *time.Time
	DetectedTo     *time.Time
	Query          string
}

type Rating struct {
	Source  string
	Scheme  string
	Version string
	Vector  string
	Score   float64
}

type Component struct {
	PURL      string
	Type      string
	Namespace string
	Name      string
	Version   string
}

type Enrichment struct {
	Source        string
	SourceVersion string
	LookupID      string
	ObservedAt    time.Time
	Matches       []map[string]any
}

type Finding struct {
	ID            uuid.UUID
	ScanID        uuid.UUID
	ToolFindingID string
	ContextID     string
	Kind          string
	Title         string
	Description   string
	Severity      string
	SeverityRaw   string
	RuleID        *string
	VulnSource    *string
	VulnID        *string
	CWE           []string
	Component     *Component
	Ratings       []Rating
	Location      map[string]any
	Tool          string
	ToolVersion   string
	DetectedAt    time.Time
	AlgoVersion   string
	Diagnostics   []map[string]any
	ClusterID     *uuid.UUID
	Enrichments   []Enrichment
}

type Page struct {
	Items      []Finding
	NextCursor string
}

type Cursor struct {
	Sort         Sort
	DetectedAt   time.Time
	SeverityRank int16
	ID           uuid.UUID
}

func (c Cursor) Empty() bool {
	return c.ID == uuid.Nil
}

func EncodeCursor(sort Sort, finding Finding) string {
	var raw string
	if sort == SortSeverityAsc || sort == SortSeverityDesc {
		raw = "f|s|" + strconv.Itoa(int(SeverityRank(finding.Severity))) + "|" + finding.ID.String()
	} else {
		raw = "f|d|" + finding.DetectedAt.UTC().Format(time.RFC3339Nano) + "|" + finding.ID.String()
	}
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func DecodeCursor(raw string, sort Sort) (Cursor, error) {
	if raw == "" {
		return Cursor{}, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return Cursor{}, ErrInvalidCursor
	}
	parts := strings.Split(string(decoded), "|")
	if len(parts) != 4 || parts[0] != "f" {
		return Cursor{}, ErrInvalidCursor
	}
	cursor := Cursor{Sort: sort}
	switch parts[1] {
	case "d":
		detectedAt, err := time.Parse(time.RFC3339Nano, parts[2])
		if err != nil {
			return Cursor{}, ErrInvalidCursor
		}
		if sort != SortDetectedAsc && sort != SortDetectedDesc {
			return Cursor{}, ErrInvalidCursor
		}
		cursor.DetectedAt = detectedAt
	case "s":
		rank, err := strconv.ParseInt(parts[2], 10, 16)
		if err != nil {
			return Cursor{}, ErrInvalidCursor
		}
		if sort != SortSeverityAsc && sort != SortSeverityDesc {
			return Cursor{}, ErrInvalidCursor
		}
		cursor.SeverityRank = int16(rank)
	default:
		return Cursor{}, ErrInvalidCursor
	}
	id, err := uuid.Parse(parts[3])
	if err != nil {
		return Cursor{}, ErrInvalidCursor
	}
	cursor.ID = id
	return cursor, nil
}

func SeverityRank(severity string) int16 {
	switch severity {
	case "info":
		return 1
	case "unknown":
		return 2
	case "low":
		return 3
	case "medium":
		return 4
	case "high":
		return 5
	case "critical":
		return 6
	default:
		return 0
	}
}

func validKind(kind string) bool {
	switch kind {
	case "unknown", "sast", "dast", "sca", "secret", "iac", "container":
		return true
	default:
		return false
	}
}

func validSeverity(severity string) bool {
	switch severity {
	case "unknown", "info", "low", "medium", "high", "critical":
		return true
	default:
		return false
	}
}

func validate(filter Filter) error {
	if filter.Kind != "" && !validKind(filter.Kind) {
		return fmt.Errorf("%w: unknown kind %q", ErrInvalidFilter, filter.Kind)
	}
	if filter.Severity != "" && !validSeverity(filter.Severity) {
		return fmt.Errorf("%w: unknown severity %q", ErrInvalidFilter, filter.Severity)
	}
	if utf8.RuneCountInString(filter.Query) > maxQueryLength {
		return fmt.Errorf("%w: query is too long", ErrInvalidFilter)
	}
	if filter.CVSSMin != nil && (*filter.CVSSMin < 0 || *filter.CVSSMin > 10) {
		return fmt.Errorf("%w: cvss_min is out of range", ErrInvalidFilter)
	}
	if filter.CVSSMax != nil && (*filter.CVSSMax < 0 || *filter.CVSSMax > 10) {
		return fmt.Errorf("%w: cvss_max is out of range", ErrInvalidFilter)
	}
	if filter.CVSSMin != nil && filter.CVSSMax != nil && *filter.CVSSMin > *filter.CVSSMax {
		return fmt.Errorf("%w: cvss_min is greater than cvss_max", ErrInvalidFilter)
	}
	if filter.DetectedFrom != nil && filter.DetectedTo != nil && !filter.DetectedFrom.Before(*filter.DetectedTo) {
		return fmt.Errorf("%w: detected_from must be before detected_to", ErrInvalidFilter)
	}
	return nil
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

type Store interface {
	ListFindingIDs(ctx context.Context, tenant, productID string, filter Filter, sort Sort, after Cursor, limit int) ([]uuid.UUID, error)
	FindingsByIDs(ctx context.Context, tenant, productID string, ids []uuid.UUID) ([]Finding, error)
}

type Service struct {
	store Store
}

func New(st Store) *Service {
	return &Service{store: st}
}

func (s *Service) List(ctx context.Context, sess auth.Session, productID string, filter Filter, sort Sort, cursor string, limit int) (Page, error) {
	if err := validate(filter); err != nil {
		return Page{}, err
	}
	after, err := DecodeCursor(cursor, sort)
	if err != nil {
		return Page{}, err
	}
	limit = clampLimit(limit)

	ids, err := s.store.ListFindingIDs(ctx, sess.TenantID, productID, filter, sort, after, limit+1)
	if err != nil {
		return Page{}, fmt.Errorf("list finding ids: %w", err)
	}

	page := Page{}
	hasNext := len(ids) > limit
	if hasNext {
		ids = ids[:limit]
	}
	if len(ids) == 0 {
		return page, nil
	}

	findings, err := s.store.FindingsByIDs(ctx, sess.TenantID, productID, ids)
	if err != nil {
		return Page{}, fmt.Errorf("read findings: %w", err)
	}
	ordered := orderByIDs(findings, ids)
	page.Items = ordered
	if hasNext {
		page.NextCursor = EncodeCursor(sort, ordered[len(ordered)-1])
	}
	return page, nil
}

func (s *Service) Get(ctx context.Context, sess auth.Session, productID string, id uuid.UUID) (Finding, error) {
	items, err := s.store.FindingsByIDs(ctx, sess.TenantID, productID, []uuid.UUID{id})
	if err != nil {
		return Finding{}, fmt.Errorf("read finding: %w", err)
	}
	if len(items) == 0 {
		return Finding{}, ErrNotFound
	}
	return items[0], nil
}

func orderByIDs(findings []Finding, ids []uuid.UUID) []Finding {
	byID := make(map[uuid.UUID]Finding, len(findings))
	for _, finding := range findings {
		byID[finding.ID] = finding
	}
	ordered := make([]Finding, 0, len(ids))
	for _, id := range ids {
		if finding, ok := byID[id]; ok {
			ordered = append(ordered, finding)
		}
	}
	return ordered
}
