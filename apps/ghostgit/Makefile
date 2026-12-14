# ghost build and ghost deploy run make ghost-build, which writes the git app
# as a static Linux executable to bin/app.
.PHONY: ghost-build
ghost-build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o bin/app .
