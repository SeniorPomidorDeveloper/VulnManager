package store

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"vulnmanager/modules/model"
	"vulnmanager/services/processing/gen/db"
)

type copyRecorder struct {
	tables []string
	rows   [][]any
}

func (r *copyRecorder) Exec(context.Context, string, ...interface{}) (pgconn.CommandTag, error) {
	panic("unexpected exec")
}

func (r *copyRecorder) Query(context.Context, string, ...interface{}) (pgx.Rows, error) {
	panic("unexpected query")
}

func (r *copyRecorder) QueryRow(context.Context, string, ...interface{}) pgx.Row {
	panic("unexpected query row")
}

func (r *copyRecorder) CopyFrom(_ context.Context, table pgx.Identifier, _ []string, rows pgx.CopyFromSource) (int64, error) {
	r.tables = append(r.tables, table[0])
	count := 0
	for rows.Next() {
		values, err := rows.Values()
		if err != nil {
			return 0, err
		}
		r.rows = append(r.rows, values)
		count++
	}
	return int64(count), nil
}

func TestCreateClustersWritesOneCopy(t *testing.T) {
	recorder := &copyRecorder{}
	scope, err := model.NewScope("acme", "payments", "prod")
	if err != nil {
		t.Fatal(err)
	}

	ids, err := tx{queries: db.New(recorder), newID: uuid.New}.CreateClusters(context.Background(), scope, "algo-1", 3)
	if err != nil {
		t.Fatal(err)
	}

	if len(ids) != 3 || len(recorder.tables) != 1 || recorder.tables[0] != "cluster" || len(recorder.rows) != 3 {
		t.Fatalf("ids = %v, copies = %v, rows = %d", ids, recorder.tables, len(recorder.rows))
	}
	for i, row := range recorder.rows {
		if row[0].(uuid.UUID).String() != string(ids[i]) || row[1] != "acme" || row[3] != "algo-1" {
			t.Fatalf("row %d = %v, id %s", i, row, ids[i])
		}
	}
}

func TestCreateClustersWithoutNewClustersWritesNothing(t *testing.T) {
	recorder := &copyRecorder{}

	ids, err := tx{queries: db.New(recorder), newID: uuid.New}.CreateClusters(context.Background(), model.Scope{}, "algo-1", 0)

	if err != nil || len(ids) != 0 || len(recorder.tables) != 0 {
		t.Fatalf("ids = %v, err = %v, copies = %v", ids, err, recorder.tables)
	}
}
