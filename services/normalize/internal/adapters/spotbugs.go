package adapters

import (
	"vulnmanager/services/normalize/internal/normalizers/blocks"
	"vulnmanager/services/normalize/internal/parsers"
)

func spotbugs() (Adapter, error) {
	severity := blocks.SeverityByPriority(blocks.SARIFLevelScale(), nil, blocks.SeverityFromLabel)
	normalizer := blocks.Compose(blocks.Severity(severity), blocks.CWE, blocks.Path("uri"))
	return adapterOf(parsers.NewSARIF(), normalizer)()
}
