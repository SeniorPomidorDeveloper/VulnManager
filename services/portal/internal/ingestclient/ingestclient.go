package ingestclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"vulnmanager/services/portal/internal/reports"
)

type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

func New(baseURL, token string) *Client {
	return &Client{
		baseURL: strings.TrimSuffix(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: 60 * time.Second},
	}
}

func (c *Client) Upload(ctx context.Context, report reports.Upload) (reports.Accepted, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/reports", report.Body)
	if err != nil {
		return reports.Accepted{}, fmt.Errorf("%w: build request: %w", reports.ErrUnavailable, err)
	}
	if report.Size > 0 {
		request.ContentLength = report.Size
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("X-Tool", report.Tool)
	request.Header.Set("X-Scope", report.Scope)
	if report.ScanID != "" {
		request.Header.Set("X-Scan-Id", report.ScanID)
	}

	response, err := c.http.Do(request)
	if err != nil {
		return reports.Accepted{}, fmt.Errorf("%w: %w", reports.ErrUnavailable, err)
	}
	defer func() { _ = response.Body.Close() }()

	switch response.StatusCode {
	case http.StatusAccepted:
		var accepted struct {
			ScanID string `json:"scan_id"`
			SHA256 string `json:"sha256"`
		}
		if err := json.NewDecoder(response.Body).Decode(&accepted); err != nil {
			return reports.Accepted{}, fmt.Errorf("%w: decode response: %w", reports.ErrUnavailable, err)
		}
		return reports.Accepted{ScanID: accepted.ScanID, SHA256: accepted.SHA256}, nil
	case http.StatusBadRequest:
		return reports.Accepted{}, fmt.Errorf("%w: %s", reports.ErrInvalid, detail(response.Body))
	case http.StatusUnauthorized:
		return reports.Accepted{}, fmt.Errorf("%w: ingest rejected the service token: %s", reports.ErrUnavailable, detail(response.Body))
	case http.StatusRequestEntityTooLarge:
		return reports.Accepted{}, fmt.Errorf("%w: %s", reports.ErrTooLarge, detail(response.Body))
	case http.StatusServiceUnavailable:
		return reports.Accepted{}, fmt.Errorf("%w: %s", reports.ErrUnavailable, detail(response.Body))
	default:
		return reports.Accepted{}, fmt.Errorf("%w: unexpected status %d", reports.ErrUnavailable, response.StatusCode)
	}
}

func detail(body io.Reader) string {
	var problem struct {
		Detail string `json:"detail"`
		Title  string `json:"title"`
	}
	if err := json.NewDecoder(body).Decode(&problem); err != nil {
		return "ingest returned an error"
	}
	if problem.Detail != "" {
		return problem.Detail
	}
	return problem.Title
}
