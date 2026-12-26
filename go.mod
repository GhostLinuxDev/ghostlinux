module github.com/ghostlinuxdev/ghostlinux

go 1.27.0

toolchain go1.27.5

require (
	github.com/yuin/goldmark v1.8.8
	golang.org/x/crypto v0.60.0
)

require (
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

// Skip build output and restricted secrets directories in ./... searches.
ignore (
	./output
	secrets
)
