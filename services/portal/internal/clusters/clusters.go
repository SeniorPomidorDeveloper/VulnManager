package clusters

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
	ErrNotFound      = errors.New("clusters: cluster not found")
	ErrInvalidCursor = errors.New("clusters: cursor is invalid")
)

const (
	defaultPageLimit = 50
	maxPageLimit     = 100
)

type Member struct {
	FindingID   uuid.UUID
	Confidence  float64
	Reasons     []map[string]any
	AlgoVersion string
	DecidedAt   time.Time
	DecidedBy   string
}

type Cluster struct {
	ID          uuid.UUID
	AlgoVersion string
	CreatedAt   time.Time
	Members     []Member
	NextCursor  string
}

type Store interface {
	GetCluster(ctx context.Context, tenant, productID string, id uuid.UUID) (Cluster, bool, error)
	ListClusterMembers(ctx context.Context, tenant, productID string, clusterID uuid.UUID, after uuid.UUID, limit int) ([]Member, error)
}

type Service struct {
	store Store
}

func New(st Store) *Service {
	return &Service{store: st}
}

func (s *Service) Get(ctx context.Context, sess auth.Session, productID string, id uuid.UUID, cursor string, limit int) (Cluster, error) {
	cluster, found, err := s.store.GetCluster(ctx, sess.TenantID, productID, id)
	if err != nil {
		return Cluster{}, fmt.Errorf("read cluster: %w", err)
	}
	if !found {
		return Cluster{}, ErrNotFound
	}
	after, err := decodeCursor(cursor)
	if err != nil {
		return Cluster{}, err
	}
	limit = clampLimit(limit)

	members, err := s.store.ListClusterMembers(ctx, sess.TenantID, productID, id, after, limit+1)
	if err != nil {
		return Cluster{}, fmt.Errorf("list cluster members: %w", err)
	}
	if len(members) > limit {
		members = members[:limit]
		cluster.NextCursor = encodeCursor(members[len(members)-1].FindingID)
	}
	cluster.Members = members
	return cluster, nil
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

func encodeCursor(id uuid.UUID) string {
	return base64.RawURLEncoding.EncodeToString([]byte("c|" + id.String()))
}

func decodeCursor(cursor string) (uuid.UUID, error) {
	if cursor == "" {
		return uuid.Nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return uuid.Nil, ErrInvalidCursor
	}
	value, ok := strings.CutPrefix(string(raw), "c|")
	if !ok {
		return uuid.Nil, ErrInvalidCursor
	}
	id, err := uuid.Parse(value)
	if err != nil {
		return uuid.Nil, ErrInvalidCursor
	}
	return id, nil
}
