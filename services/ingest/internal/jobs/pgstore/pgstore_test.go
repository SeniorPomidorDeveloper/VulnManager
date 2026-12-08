package pgstore

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"vulnmanager/services/ingest/internal/jobs"
)

func TestClassify(t *testing.T) {
	cases := map[string]struct {
		err         error
		unavailable bool
	}{
		"too many connections": {err: fmt.Errorf("acquire: %w", &pgconn.PgError{Code: "53300"}), unavailable: true},
		"cannot connect now":   {err: &pgconn.PgError{Code: "57P03"}, unavailable: true},
		"unique violation":     {err: &pgconn.PgError{Code: "23505"}},
		"other":                {err: errors.New("boom")},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := classify(tc.err)

			if errors.Is(got, jobs.ErrUnavailable) != tc.unavailable {
				t.Fatalf("classify(%v) = %v, unavailable want %v", tc.err, got, tc.unavailable)
			}
			if !errors.Is(got, tc.err) {
				t.Fatalf("classify lost the original error: %v", got)
			}
		})
	}
}

func TestClassifyKeepsNil(t *testing.T) {
	if err := classify(nil); err != nil {
		t.Fatalf("classify(nil) = %v", err)
	}
}
