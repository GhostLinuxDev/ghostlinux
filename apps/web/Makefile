.PHONY: ghost-build
ghost-build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -ldflags='-s -w' -o bin/app .

# Reload localhost:8080 (or PORT) for page and style edits. Restart for Go changes.
.PHONY: run
run:
	LIVE_FILES=. go run .
