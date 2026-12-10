# DigitalOcean's metrics agent, deployed to a node as a background service.
# ghost deploy, run in this folder, runs make ghost-build, which builds bin/app
# from this pinned release of the agent's source, then signs it and puts it on
# a node.

VERSION ?= 3.18.17
SHA256 ?= b5f3af1678ae4456ff5bddeb68aebe0fc49f4b1478f54929067a1ff0b253d0b2
ARCHIVE = build/do-agent-$(VERSION).tar.gz
SOURCE = build/do-agent-$(VERSION)

.PHONY: ghost-build clean

ghost-build: bin/app

$(ARCHIVE):
	mkdir -p build
	curl -fsSL --retry 3 -o "$@.part" "https://github.com/digitalocean/do-agent/archive/refs/tags/$(VERSION).tar.gz"
	printf '%s  %s\n' "$(SHA256)" "$@.part" | shasum -a 256 -c -
	mv "$@.part" "$@"

bin/app: $(ARCHIVE)
	rm -rf "$(SOURCE)"
	mkdir -p "$(SOURCE)" build/tmp bin
	tar -xzf "$(ARCHIVE)" -C "$(SOURCE)" --strip-components 1
	cd "$(SOURCE)" && GOTMPDIR="$(CURDIR)/build/tmp" GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
		go build -trimpath -buildvcs=false -ldflags='-s -w -X main.version=$(VERSION)' -o "$(CURDIR)/bin/app.tmp" ./cmd/do-agent
	mv bin/app.tmp bin/app

clean:
	rm -rf build bin
