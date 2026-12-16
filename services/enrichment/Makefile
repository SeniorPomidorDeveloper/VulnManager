SQLC ?= go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1

VERSION ?= 0.0.1
DEB = vulnmanager-enrichment_$(VERSION)_amd64.deb

.PHONY: generate binary package ci

generate:
	$(SQLC) generate

binary: generate
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o bin/enrichment .

package:
	dpkg-buildpackage -us -uc -b -d
	mkdir -p dist
	mv ../$(DEB) dist/

ci: generate
	test -z "$$(gofmt -l $$(find . -name '*.go'))"
	go vet ./...
	go test -race ./...
