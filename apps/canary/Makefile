# ghost build and ghost deploy run make ghost-build, which writes the canary
# as a static Linux executable to bin/app. make build-app at the root of the
# repository runs it too, for the initramfs of make check.
.PHONY: ghost-build
ghost-build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o bin/app .
