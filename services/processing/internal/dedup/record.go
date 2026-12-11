package dedup

import (
	"encoding/json"
	"strings"

	"vulnmanager/modules/model"
	"vulnmanager/services/processing/internal/fingerprint"
)

type Record struct {
	Finding   model.FindingID
	Kind      model.Kind
	Severity  model.Severity
	Rule      model.RuleID
	Vuln      model.VulnID
	Component model.Component
	CWE       []model.CWEName
	Path      string
	Code      string
	Line      int
	ToolUID   string
	Call      string
}

func RecordOf(finding model.Finding) Record {
	path, code := fingerprint.PlaceOf(finding)
	uid, _ := fingerprint.ToolUID{}.Fingerprint(finding)
	return Record{
		Finding:   finding.ID,
		Kind:      finding.Kind,
		Severity:  finding.Severity,
		Rule:      finding.RuleID,
		Vuln:      finding.VulnID,
		Component: finding.Component,
		CWE:       finding.CWE,
		Path:      path,
		Code:      code,
		Line:      fingerprint.LineOf(finding),
		ToolUID:   string(uid.Value),
		Call:      spotbugsCall(finding),
	}
}

func spotbugsCall(finding model.Finding) string {
	if finding.Kind != model.KindSAST || finding.Provenance.Tool != "spotbugs" {
		return ""
	}
	var result struct {
		Message struct {
			Arguments []string `json:"arguments"`
		} `json:"message"`
	}
	if json.Unmarshal(finding.Raw, &result) != nil || len(result.Message.Arguments) != 1 {
		return ""
	}
	call := result.Message.Arguments[0]
	if !strings.Contains(call, ".<init>(") || !strings.HasSuffix(call, ")V") {
		return ""
	}
	return call
}
