package portalhttp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/gen/api"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/findings"
)

type FindingService interface {
	List(ctx context.Context, sess auth.Session, productID string, filter findings.Filter, sort findings.Sort, cursor string, limit int) (findings.Page, error)
	Get(ctx context.Context, sess auth.Session, productID string, id openapi_types.UUID) (findings.Finding, error)
}

type Findings struct {
	service FindingService
	card    FindingCardService
	log     *slog.Logger
}

func NewFindings(service FindingService, log *slog.Logger) *Findings {
	return &Findings{service: service, log: log, card: service}
}

func (h *Findings) List(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.ListFindingsParams) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		fail(w, h.log, unauthorized("session is not established"))
		return
	}

	filter, err := findingFilter(params)
	if err != nil {
		fail(w, h.log, badRequest(err.Error()))
		return
	}
	sort, err := findings.ParseSort(sortValue(params.Sort))
	if err != nil {
		fail(w, h.log, badRequest(err.Error()))
		return
	}

	page, err := h.service.List(r.Context(), sess, projectID, filter, sort, valueOrEmpty(params.Cursor), limitOf(params.Limit))
	if h.failed(w, err, "list project findings") {
		return
	}
	writeJSON(w, h.log, http.StatusOK, "application/json", api.FindingPage{
		Items:      findingModels(page.Items),
		NextCursor: cursorOrNil(page.NextCursor),
	})
}

func (h *Findings) failed(w http.ResponseWriter, err error, op string) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, findings.ErrInvalidCursor), errors.Is(err, findings.ErrInvalidFilter):
		fail(w, h.log, badRequest(err.Error()))
	case errors.Is(err, findings.ErrNotFound):
		fail(w, h.log, notFound("finding is not found"))
	default:
		fail(w, h.log, internal(op, err))
	}
	return true
}

func findingFilter(params api.ListFindingsParams) (findings.Filter, error) {
	filter := findings.Filter{
		Context:        stringValue(params.Context),
		Tool:           stringValue(params.Tool),
		Kind:           planKind(params.Kind),
		Severity:       stringValue((*string)(params.Severity)),
		CWE:            stringValue(params.Cwe),
		Vulnerability:  stringValue(params.VulnerabilityId),
		RuleID:         stringValue(params.RuleId),
		Path:           stringValue(params.Path),
		PackageName:    stringValue(params.PackageName),
		PackageVersion: stringValue(params.PackageVersion),
		PURL:           stringValue(params.Purl),
		Query:          stringValue(params.Q),
		CVSSMin:        float64Value(params.CvssMin),
		CVSSMax:        float64Value(params.CvssMax),
		DetectedFrom:   params.DetectedFrom,
		DetectedTo:     params.DetectedTo,
	}
	if params.ScanId != nil {
		filter.ScanID = params.ScanId
	}
	return filter, nil
}

func planKind(kind *api.FindingKind) string {
	if kind == nil {
		return ""
	}
	return string(*kind)
}

func sortValue(sort *api.ListFindingsParamsSort) string {
	if sort == nil {
		return ""
	}
	return string(*sort)
}

func float64Value(value *float32) *float64 {
	if value == nil {
		return nil
	}
	converted := float64(*value)
	return &converted
}

func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func findingModels(items []findings.Finding) []api.Finding {
	models := make([]api.Finding, 0, len(items))
	for _, item := range items {
		models = append(models, findingModel(item))
	}
	return models
}

func findingModel(finding findings.Finding) api.Finding {
	model := api.Finding{
		Id:            finding.ID,
		ScanId:        finding.ScanID,
		ToolFindingId: &finding.ToolFindingID,
		Context:       finding.ContextID,
		Kind:          api.FindingKind(finding.Kind),
		Title:         finding.Title,
		Description:   finding.Description,
		Severity:      api.Severity(finding.Severity),
		SeverityRaw:   &finding.SeverityRaw,
		RuleId:        finding.RuleID,
		Cwe:           finding.CWE,
		Tool:          finding.Tool,
		DetectedAt:    finding.DetectedAt,
		Diagnostics:   finding.Diagnostics,
		ClusterId:     finding.ClusterID,
	}
	if finding.ToolVersion != "" {
		model.ToolVersion = &finding.ToolVersion
	}
	if finding.AlgoVersion != "" {
		model.AlgoVersion = &finding.AlgoVersion
	}
	if finding.VulnID != nil && finding.VulnSource != nil {
		model.Vulnerability = &api.VulnerabilityId{Source: *finding.VulnSource, Value: *finding.VulnID}
	}
	if finding.Component != nil {
		model.Component = &api.Component{
			Purl:      finding.Component.PURL,
			Type:      finding.Component.Type,
			Namespace: finding.Component.Namespace,
			Name:      finding.Component.Name,
			Version:   finding.Component.Version,
		}
	}
	if finding.Location != nil {
		model.Location = &finding.Location
	}
	ratings := make([]api.Rating, 0, len(finding.Ratings))
	for _, rating := range finding.Ratings {
		ratings = append(ratings, api.Rating{
			Source:  rating.Source,
			Scheme:  rating.Scheme,
			Version: rating.Version,
			Vector:  rating.Vector,
			Score:   float32(rating.Score),
		})
	}
	model.Ratings = ratings
	enrichments := enrichmentModels(finding.Enrichments)
	model.Enrichments = &enrichments
	return model
}

func enrichmentModels(items []findings.Enrichment) []api.Enrichment {
	models := make([]api.Enrichment, 0, len(items))
	for _, item := range items {
		matches := make([]api.EnrichmentMatch, 0, len(item.Matches))
		for _, match := range item.Matches {
			models := api.EnrichmentMatch{Id: matchID(match)}
			if title, ok := match["title"].(string); ok {
				models.Title = &title
			}
			if severity, ok := match["severity"].(string); ok {
				models.Severity = &severity
			}
			if cves := stringSlice(match["cves"]); len(cves) > 0 {
				models.Cves = &cves
			}
			if cvss := objectSlice(match["cvss"]); len(cvss) > 0 {
				models.Cvss = &cvss
			}
			matches = append(matches, models)
		}
		models = append(models, api.Enrichment{
			Source:        api.EnrichmentSource(item.Source),
			SourceVersion: item.SourceVersion,
			LookupId:      item.LookupID,
			ObservedAt:    item.ObservedAt,
			Matches:       matches,
		})
	}
	return models
}

func matchID(match map[string]any) string {
	if id, ok := match["id"].(string); ok {
		return id
	}
	return ""
}

func stringSlice(value any) []string {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	result := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok {
			result = append(result, text)
		}
	}
	return result
}

func objectSlice(value any) []map[string]any {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	result := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if object, ok := item.(map[string]any); ok {
			result = append(result, object)
		}
	}
	return result
}
