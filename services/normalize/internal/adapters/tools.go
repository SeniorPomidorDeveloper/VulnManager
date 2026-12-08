package adapters

import "vulnmanager/modules/model"

func registered() map[model.ToolName]factory {
	return map[model.ToolName]factory{
		"trivy":    trivy,
		"semgrep":  semgrep,
		"spotbugs": spotbugs,
	}
}

func fallback() factory {
	return generic
}
