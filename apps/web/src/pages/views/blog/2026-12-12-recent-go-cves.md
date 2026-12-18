---
title: Go CVEs
link: Go CVEs, and why to keep Go up to date
description: The Go CVEs that apply to Ghost Linux compared with the same code built with Go 1.27.1.
---

<p class="tagline">December 2026, from Go 1.27.1 to Go 1.27.5.</p>

Ghost Linux has no C library and no OpenSSL. What a node runs on top of the kernel is GoHost and its proxy, written in Go, and your app, which can be any static binary, such as one written in Go or Rust. That moves the code that handles the network out of C libraries and into Go's standard library, which has its own CVEs. Since Go 1.27.1, four point releases have fixed **34** of them. This page counts the ones that apply to the same code built with Go 1.27.1, with Go 1.27.4, and with Go 1.27.5, the release Ghost Linux is built with now.

|                                 | Go 1.27.1 | Go 1.27.4 | Ghost Linux, Go 1.27.5 |
|---------------------------------|-----------|-----------|------------------------|
| Standard library CVEs           |        21 |         6 |                      0 |
| Standard library CVEs reached   |        19 |         6 |                      0 |
| Toolchain CVEs                  |        13 |         0 |                      0 |
| Toolchain CVEs applicable       |         2 |         0 |                      0 |
| **Total CVEs**                  |    **34** |     **6** |                  **0** |
| **Total reached or applicable** |    **21** |     **6** |                  **0** |

## What the rows count

Standard library CVEs
: The bug is in a standard library package Go 1.27 ships, in the version the code was built with. Go links the standard library into every binary, so a binary keeps the bug until it is built again with a release that fixes it.

Reached
: [govulncheck](https://go.dev/doc/security/vuln/) finds a call from Ghost Linux's own code, GoHost, its proxy, the `ghost` command and the Go apps in its repository, to a function with the bug.

Toolchain CVEs
: The bug is in the `go` command, the compiler or the linker, and is hit while building rather than in the binary that is built.

Toolchain CVEs applicable
: The bug can be hit by a Ghost Linux build. Eleven of the thirteen need cgo, and Ghost Linux builds everything with `CGO_ENABLED=0`: a node has no C library, so `ghost deploy` refuses a binary that is linked dynamically. The other two need a malicious project and a malicious module proxy that the person building has chosen to use.

Go 1.27.1 was the current release until 8 October. A Go app built with it then, and deployed without being built again, carries all 21 of the standard library's bugs today. Go 1.27.4 is a month old, and still has six.

## Keep Go up to date

A fix in Go reaches a binary only when the binary is built again. Ghost Linux depends on Go more than most systems do, because Go replaces the C libraries a Debian server would update for you. So we build GoHost with each Go point release, and a Ghost Linux release follows it. Nodes update to each release themselves, within a week, in their update window: you need do nothing for GoHost to get Go's fixes. Your app is yours to build again, and nothing on the node can do it for you. If it is written in Go, when Go makes a point release:

- Install it, and set the `go` or `toolchain` line in your app's `go.mod` to it.
- Run `govulncheck ./...` to see what your code reaches, and update any `golang.org/x` module it names. Some fixes, such as those to `golang.org/x/net`, ship in a module rather than in Go.
- Run `ghost deploy` from your app's folder, so that the node runs the new build.

The [golang-announce](https://groups.google.com/g/golang-announce) list says when a release is coming and what it fixes. An app in another language needs the same care with its own toolchain and libraries: for Rust, update the toolchain and your crates, check them with `cargo audit`, and deploy a new build.

## Examples that Go 1.27.1 has

Each of these applies to Ghost Linux built with Go 1.27.1: govulncheck finds a call to each of the library bugs, and a build can hit the toolchain bug. Each is fixed in the release named.

<div class="examples">

- [CVE-2026-94439](https://pkg.go.dev/vuln/GO-2026-6613), net/http, fixed in 1.27.2. An HTTP/1 server can lose track of where one request ends and the next begins after it accepts a CONNECT, so a client can smuggle a request past a proxy.
- [CVE-2026-97032](https://pkg.go.dev/vuln/GO-2026-6617), net/http, fixed in 1.27.2. A race in the HTTP/2 server's header compression can crash it.
- [CVE-2026-78659](https://pkg.go.dev/vuln/GO-2026-6603), net/http, fixed in 1.27.2. An HTTP/2 client can make a server hold any amount of memory by sending trailers.
- [CVE-2026-94448](https://pkg.go.dev/vuln/GO-2026-6599), html/template, fixed in 1.27.2. Templates can lose track of their context between expressions and escape a value for the wrong one, which can let a page run script it was given as data.
- [CVE-2026-97031](https://pkg.go.dev/vuln/GO-2026-6607), crypto/tls, fixed in 1.27.2. A malformed Encrypted Client Hello is accepted when it should be refused.
- [CVE-2026-97054](https://pkg.go.dev/vuln/GO-2026-6859), net/http, fixed in 1.27.4. An HTTP/1 server that limits request bodies with MaxBytesReader can crash when a handler reads the body while it writes the response.
- [CVE-2026-97048](https://pkg.go.dev/vuln/GO-2026-7037), net/http and mime/multipart, fixed in 1.27.5. A Content-Type header full of unused parameters makes form parsing allocate far more memory than the request holds.
- [CVE-2026-97050](https://pkg.go.dev/vuln/GO-2026-7038), encoding/json, fixed in 1.27.5. A crafted document makes decoding build a great many error values, using memory and time out of proportion to its size.
- [CVE-2026-94447](https://pkg.go.dev/vuln/GO-2026-6602), go command, fixed in 1.27.2. Inside a malicious project, and through a malicious module proxy the person building has chosen to use, the `go` command can accept a fake Go toolchain without checking it against the checksum database.

</div>

## Sources

CVEs, the packages they affect and the releases that fix them come from the [Go vulnerability database](https://pkg.go.dev/vuln/), as of 12 December. Which bugs Ghost Linux's code reaches comes from govulncheck 1.11.0, run on the Ghost Linux repository for Linux with Go 1.27.1, 1.27.4 and 1.27.5. Go 1.27.5 also needed `golang.org/x/net` 0.64.0, for the fix to [CVE-2026-97044](https://pkg.go.dev/vuln/GO-2026-7051) that GoHost reaches through its certificate code.
