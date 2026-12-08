package store

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"vulnmanager/modules/model"
	"vulnmanager/services/normalize/gen/db"
)

type copyCall struct {
	table string
	rows  int
}

type recordingDB struct {
	calls []copyCall
	execs int
}

func (r *recordingDB) Exec(context.Context, string, ...interface{}) (pgconn.CommandTag, error) {
	r.execs++
	return pgconn.CommandTag{}, nil
}

func (r *recordingDB) Query(context.Context, string, ...interface{}) (pgx.Rows, error) {
	panic("unexpected query")
}

func (r *recordingDB) QueryRow(context.Context, string, ...interface{}) pgx.Row {
	panic("unexpected query row")
}

func (r *recordingDB) CopyFrom(_ context.Context, table pgx.Identifier, _ []string, rows pgx.CopyFromSource) (int64, error) {
	count := 0
	for rows.Next() {
		count++
	}
	r.calls = append(r.calls, copyCall{table: table[0], rows: count})
	return int64(count), nil
}

func newRecordingTx(batchSize int) (*Tx, *recordingDB) {
	recorder := &recordingDB{}
	s := &Store{newID: uuid.New, batchSize: batchSize}
	return s.newTx(db.New(recorder), db.New(recorder)), recorder
}

func batchFinding(runID model.ImportRunID, cwes ...model.CWEName) model.Finding {
	return model.Finding{
		ImportRunID: runID,
		Scope:       model.Scope{TenantID: "acme", ProductID: "payments", ContextID: "prod"},
		Provenance:  model.Provenance{Tool: "trivy"},
		CWE:         cwes,
		CVSS: []model.CVSSScore{
			{Source: "nvd", Version: "3.1", Vector: "CVSS:3.1/AV:N", BaseScore: 9.8},
			{Source: "nvd", Version: "3.1", Vector: "CVSS:3.1/AV:N", BaseScore: 7.5},
		},
	}
}

func TestTx_FlushesFindingsInBatchesAndOnComplete(t *testing.T) {
	tx, recorder := newRecordingTx(2)
	runID := model.ImportRunID(uuid.NewString())
	ctx := context.Background()

	for range 3 {
		if err := tx.AddFinding(ctx, batchFinding(runID, "CWE-79")); err != nil {
			t.Fatal(err)
		}
	}
	afterAdds := len(recorder.calls)
	if err := tx.CompleteRun(ctx, runID, 3); err != nil {
		t.Fatal(err)
	}

	want := []copyCall{
		{"finding", 2},
		{"finding_cwe", 2},
		{"finding_rating", 2},
		{"finding", 1},
		{"finding_cwe", 1},
		{"finding_rating", 1},
	}
	if afterAdds != 3 || len(recorder.calls) != len(want) {
		t.Fatalf("copies after adds = %d, all = %+v", afterAdds, recorder.calls)
	}
	for i, call := range want {
		if recorder.calls[i] != call {
			t.Fatalf("copy %d = %+v, want %+v (all %+v)", i, recorder.calls[i], call, recorder.calls)
		}
	}
	if recorder.execs != 1 {
		t.Fatalf("complete import run executed %d times, want 1", recorder.execs)
	}
}

func TestTx_DropsDuplicateCWEsAndRatingsOfOneFinding(t *testing.T) {
	tx, _ := newRecordingTx(10)

	err := tx.AddFinding(context.Background(), batchFinding(model.ImportRunID(uuid.NewString()), "CWE-79", "CWE-79", "CWE-89"))
	if err != nil {
		t.Fatal(err)
	}

	if len(tx.batch.cwes) != 2 || len(tx.batch.ratings) != 1 {
		t.Fatalf("cwes = %+v, ratings = %+v", tx.batch.cwes, tx.batch.ratings)
	}
	if tx.batch.ratings[0].Score != 9.8 {
		t.Fatalf("kept score %v, want the first one 9.8", tx.batch.ratings[0].Score)
	}
}

func TestTx_GivesEveryFindingItsOwnID(t *testing.T) {
	tx, _ := newRecordingTx(10)
	runID := model.ImportRunID(uuid.NewString())

	for range 2 {
		if err := tx.AddFinding(context.Background(), batchFinding(runID, "CWE-79")); err != nil {
			t.Fatal(err)
		}
	}

	first, second := tx.batch.findings[0].ID, tx.batch.findings[1].ID
	if first == second || tx.batch.cwes[0].FindingID != first || tx.batch.cwes[1].FindingID != second {
		t.Fatalf("findings %v %v, cwes %+v", first, second, tx.batch.cwes)
	}
}
