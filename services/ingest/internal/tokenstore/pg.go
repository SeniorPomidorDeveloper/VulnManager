package tokenstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"vulnmanager/modules/model"
	"vulnmanager/services/ingest/gen/db"
	"vulnmanager/services/ingest/internal/ingesthttp"
)

type Store struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) Tenant(ctx context.Context, token string) (model.TenantID, error) {
	tenantID, err := db.New(s.pool).GetTenantToken(ctx, Hash(token))
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ingesthttp.ErrUnauthorized
	}
	if err != nil {
		return "", fmt.Errorf("query tenant token: %w", err)
	}
	return model.TenantID(tenantID), nil
}

func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
