package reports

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"

	"vulnmanager/services/portal/internal/auth"
)

type fakeStore struct {
	report   ScanReport
	found    bool
	raw      []byte
	rawFound bool
	err      error
	gotID    uuid.UUID
}

func (f *fakeStore) ScanReport(_ context.Context, _, _ string, id uuid.UUID) (ScanReport, bool, error) {
	f.gotID = id
	return f.report, f.found, f.err
}

func (f *fakeStore) FindingRaw(_ context.Context, _, _ string, id uuid.UUID) ([]byte, bool, error) {
	f.gotID = id
	return f.raw, f.rawFound, f.err
}

type fakeReader struct {
	body   io.ReadCloser
	size   int64
	err    error
	gotKey string
}

func (f *fakeReader) Open(_ context.Context, key string) (io.ReadCloser, int64, error) {
	f.gotKey = key
	if f.err != nil {
		return nil, 0, f.err
	}
	return f.body, f.size, nil
}

func session() auth.Session {
	return auth.Session{TenantID: "acme", UserID: uuid.New()}
}

func TestRawFindingReturnsStoredJSON(t *testing.T) {
	store := &fakeStore{raw: []byte(`{"scanner":"trivy"}`), rawFound: true}

	raw, err := New(store, nil, nil).RawFinding(context.Background(), session(), "shop", uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"scanner":"trivy"}` {
		t.Fatalf("raw = %s", raw)
	}
}

func TestRawFindingNotFound(t *testing.T) {
	for _, store := range []*fakeStore{{rawFound: false}, {rawFound: true, raw: nil}} {
		if _, err := New(store, nil, nil).RawFinding(context.Background(), session(), "shop", uuid.New()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("error = %v, want ErrNotFound", err)
		}
	}
}

func TestRawFindingPropagatesStorageError(t *testing.T) {
	boom := errors.New("db down")
	_, err := New(&fakeStore{err: boom}, nil, nil).RawFinding(context.Background(), session(), "shop", uuid.New())

	if !errors.Is(err, boom) || errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v", err)
	}
}

func TestScanReportStreamsStoredObject(t *testing.T) {
	store := &fakeStore{found: true, report: ScanReport{Key: "acme/scan-1/hash", Tool: "trivy", Scan: "scan-1"}}
	body := io.NopCloser(strings.NewReader(`{"results":[]}`))
	reader := &fakeReader{body: body, size: 13}

	report, err := New(store, reader, nil).ScanReport(context.Background(), session(), "shop", uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if reader.gotKey != "acme/scan-1/hash" {
		t.Fatalf("key = %q", reader.gotKey)
	}
	if report.Size != 13 || report.Filename != "trivy-scan-1.json" {
		t.Fatalf("report = %+v", report)
	}
	defer func() { _ = report.Body.Close() }()
	content, err := io.ReadAll(report.Body)
	if err != nil || string(content) != `{"results":[]}` {
		t.Fatalf("content = %s, error = %v", content, err)
	}
}

func TestScanReportNotFound(t *testing.T) {
	reader := &fakeReader{}

	_, err := New(&fakeStore{found: false}, reader, nil).ScanReport(context.Background(), session(), "shop", uuid.New())

	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
	if reader.gotKey != "" {
		t.Fatalf("storage must not be touched when the scan is missing")
	}
}

func TestScanReportWithoutStorageIsUnavailable(t *testing.T) {
	store := &fakeStore{found: true, report: ScanReport{Key: "acme/scan-1/hash"}}

	_, err := New(store, nil, nil).ScanReport(context.Background(), session(), "shop", uuid.New())

	if !errors.Is(err, ErrStorageNotConfigured) {
		t.Fatalf("error = %v, want ErrStorageNotConfigured", err)
	}
}

func TestScanReportPropagatesReaderErrors(t *testing.T) {
	boom := errors.Join(ErrUnavailable, errors.New("dial tcp: refused"))
	store := &fakeStore{found: true, report: ScanReport{Key: "k"}}

	_, err := New(store, &fakeReader{err: boom}, nil).ScanReport(context.Background(), session(), "shop", uuid.New())

	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error = %v, want ErrUnavailable", err)
	}
}

func TestFilenameFallsBack(t *testing.T) {
	if got := filename(ScanReport{}); got != "report-scan.json" {
		t.Fatalf("filename = %q", got)
	}
}

func TestUnavailableMapsMissingKeyToNotFound(t *testing.T) {
	if err := unavailable(minio.ErrorResponse{Code: "NoSuchKey", StatusCode: 404}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v", err)
	}
}

func TestUnavailableKeepsStorageFailures(t *testing.T) {
	err := unavailable(minio.ErrorResponse{Code: "InternalError", StatusCode: 500})

	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v", err)
	}
}

type fakeUploader struct {
	accepted Accepted
	err      error
	got      Upload
	body     string
	calls    int
}

func (f *fakeUploader) Upload(_ context.Context, report Upload) (Accepted, error) {
	f.calls++
	f.got = report
	content, _ := io.ReadAll(report.Body)
	f.body = string(content)
	return f.accepted, f.err
}

func TestUploadWithoutIngestIsNotConfigured(t *testing.T) {
	_, err := New(&fakeStore{}, nil, nil).Upload(context.Background(), "shop", "trivy", "main", "", strings.NewReader("report"), 6)

	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("error = %v, want ErrNotConfigured", err)
	}
}

func TestUploadComposesScopeAndForwards(t *testing.T) {
	uploader := &fakeUploader{accepted: Accepted{ScanID: "scan-1", SHA256: "abc"}}

	accepted, err := New(&fakeStore{}, nil, uploader).Upload(context.Background(), "shop", "trivy", "main", "client-scan", strings.NewReader("report"), 6)
	if err != nil {
		t.Fatal(err)
	}
	if accepted.ScanID != "scan-1" || accepted.SHA256 != "abc" {
		t.Fatalf("accepted = %+v", accepted)
	}
	if uploader.got.Scope != "shop/main" || uploader.got.Tool != "trivy" || uploader.got.ScanID != "client-scan" {
		t.Fatalf("upload = %+v", uploader.got)
	}
	if uploader.got.Size != 6 || uploader.body != "report" {
		t.Fatalf("body = %q, size = %d", uploader.body, uploader.got.Size)
	}
}

func TestUploadWithoutContextUsesProductScope(t *testing.T) {
	uploader := &fakeUploader{}

	if _, err := New(&fakeStore{}, nil, uploader).Upload(context.Background(), "shop", "trivy", "", "", strings.NewReader("x"), 1); err != nil {
		t.Fatal(err)
	}
	if uploader.got.Scope != "shop" {
		t.Fatalf("scope = %q", uploader.got.Scope)
	}
}

func TestUploadPropagatesErrors(t *testing.T) {
	boom := errors.Join(ErrUnavailable, errors.New("dial tcp: refused"))

	_, err := New(&fakeStore{}, nil, &fakeUploader{err: boom}).Upload(context.Background(), "shop", "trivy", "", "", strings.NewReader("x"), 1)

	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error = %v", err)
	}
}
