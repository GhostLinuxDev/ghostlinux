# ghost build and ghost deploy run make ghost-build, which writes the site as a
# static Linux executable to bin/app.
.PHONY: ghost-build
ghost-build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -ldflags='-s -w' -o bin/app .

# make run serves the site on this machine at http://localhost:8080, or on
# the port in PORT, until Ctrl-C. Reload the browser to see an edit to a page,
# post or style. An edit to Go code needs a restart.
.PHONY: run
run:
	LIVE_FILES=. go run .
