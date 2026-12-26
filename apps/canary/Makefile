# The diskless boot checks also use this static canary build.
.PHONY: ghost-build
ghost-build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o bin/app .
