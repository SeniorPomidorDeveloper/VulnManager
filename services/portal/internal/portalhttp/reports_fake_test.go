package portalhttp

import (
	"context"
	"io"
	"strings"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/reports"
)

type fakeReports struct {
	raw    []byte
	report reports.Report
	err    error
	gotID  openapi_types.UUID
	called string
}

func (f *fakeReports) RawFinding(_ context.Context, _ auth.Session, _ string, id openapi_types.UUID) ([]byte, error) {
	f.called = "raw"
	f.gotID = id
	return f.raw, f.err
}

func (f *fakeReports) ScanReport(_ context.Context, _ auth.Session, _ string, id openapi_types.UUID) (reports.Report, error) {
	f.called = "report"
	f.gotID = id
	if f.err != nil {
		return reports.Report{}, f.err
	}
	report := f.report
	if report.Body == nil {
		report.Body = io.NopCloser(strings.NewReader("report"))
	}
	return report, nil
}
