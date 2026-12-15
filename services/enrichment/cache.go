package main

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

func cacheKey(namespace, version, id string) string {
	return namespace + ":bdu:v1:" + version + ":" + id
}

func (s *service) lookup(ctx context.Context, tx pgx.Tx, version string, ids []string) (map[string]json.RawMessage, error) {
	out := make(map[string]json.RawMessage, len(ids))
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = cacheKey(s.config.cacheNamespace, version, id)
	}
	cacheCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	values, cacheErr := s.cache.MGet(cacheCtx, keys...).Result()
	cancel()
	if cacheErr != nil {
		s.metrics.cache.WithLabelValues("error").Inc()
	}
	missing := make([]string, 0, len(ids))
	for i, id := range ids {
		if cacheErr == nil {
			if value, ok := values[i].(string); ok && len(value) > 0 && value[0] == '[' && json.Valid([]byte(value)) {
				out[id] = json.RawMessage(value)
				s.metrics.cache.WithLabelValues("hit").Inc()
				continue
			}
		}
		missing = append(missing, id)
		s.metrics.cache.WithLabelValues("miss").Inc()
		out[id] = json.RawMessage("[]")
	}
	if len(missing) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, "SELECT identifier, matches FROM bdu_lookup WHERE identifier = ANY($1::text[])", missing)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var data []byte
		if err := rows.Scan(&id, &data); err != nil {
			return nil, err
		}
		out[id] = data
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cacheErr == nil {
		writeCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()
		pipe := s.cache.Pipeline()
		for _, id := range missing {
			pipe.Set(writeCtx, cacheKey(s.config.cacheNamespace, version, id), []byte(out[id]), s.config.cacheTTL)
		}
		if _, err := pipe.Exec(writeCtx); err != nil {
			s.metrics.cache.WithLabelValues("error").Inc()
		}
	}
	return out, nil
}
