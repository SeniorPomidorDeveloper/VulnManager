VERSION ?= 0.0.1
DEB = vulnmanager-enrichment_$(VERSION)_amd64.deb

.PHONY: binary package ci

binary:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o bin/enrichment .

package:
	dpkg-buildpackage -us -uc -b
	mkdir -p dist
	mv ../$(DEB) dist/

ci:
	test -z "$$(gofmt -l $$(find . -name '*.go'))"
	go vet ./...
	go test -race ./...
