# GoHost on a node

GoHost runs your app on a Ghost Linux node. When you deploy from your machine, the [`ghost` CLI](../ghost) talks to the manager. When a visitor opens your site, the proxy forwards the request to your app. [Init](init/src/app/node.go) supervises the manager, proxy and app independently, so the site can keep serving requests while the manager restarts.

The [node diagram](../docs/architecture/overview.svg) shows how these processes communicate. Linux starts `/init`, a symlink to `/gohost`, as PID 1.

| Source | Executable | UID | Responsibilities |
| --- | --- | --- | --- |
| [init](init) | `/gohost` | 0 | Boot, networking, mounts, privileged listeners, confinement, child supervision, app activation, boot files and power |
| [manager](manager) | `/manager` | 65532 | Deploy API and unlock on 44678, settings, releases, health checks, rollback, service policy and system updates |
| [proxy](proxy) | `/proxy` | 65533 | HTTPS on 443, optional HTTP on 80, certificates, request limits and forwarding |

The app runs as UID 65534. Background services each have a UID in the 20000–29999 range. Each child runs with an empty supplementary group list, a private mount namespace and `no_new_privs`. The [sandbox](init/src/sandbox/root.go) sets up each release's filesystem and mounts its data volume if configured.

## Follow a deploy through the code

1. [`ghost deploy`](../ghost/src/app/deploy.go) uploads a signed release. The manager's [deploy API](../src/lib/gohost/deploy/doc.go) verifies and stores it while the current app keeps serving traffic.
2. The [manager](manager/src/live/apps.go) asks init to start the new release alongside the current app. If the health check fails, the manager stops the new app. If it passes, the manager saves the selection and sends init an [`activate` request](../src/lib/initcontact/protocol.go) with the new app's supervisor ID and request limits.
3. [Init](init/src/app/workload.go) checks that the ID belongs to a live app that is not retiring, validates the limits and looks up the loopback port it assigned at launch. It sends the [route](../src/lib/route/route.go) to the [proxy](proxy/src/proxy/router.go) over a one-way pipe and schedules the old app for retirement.

The proxy reads the backend, body limit and timeout together for each request. Requests already in progress keep the old app and its limits. Init sends SIGTERM after **30 seconds**, even if the old app is idle, and allows another five seconds before SIGKILL. Long requests can be interrupted. The proxy sends no acknowledgements or request counts.

If the active app exits, init immediately sends a zero port. The proxy returns HTTP 503 until a new app is active. This also works while the manager is down.

## Worker restarts

Init retains the web listeners and restarts either worker independently. Each [proxy](init/src/app/proxy.go) receives a fresh read-only pipe on file descriptor 3, HTTPS on 4 and optional HTTP on 5. It reads the current route before serving, then waits for updates. Writes are non-blocking. If the pipe fills, init restarts the stalled proxy with the latest route.

A [new manager](manager/src/app/node.go) receives the active app ID and list of live processes from [init](init/src/app/manager.go). It [adopts matching workloads](manager/src/app/adopt.go) by comparing launch specifications with the releases selected on disk. If two apps match, it prefers the active one. A new deploy always starts a fresh candidate. Init keeps retirement timers across manager failures and excludes retiring processes from adoption.

Init also keeps the rollback deadline and counts exits of the active app. If a newly deployed app crashes three times in its first minute, the manager tries the previous release, even if the manager restarted during that minute. A node reboot clears this history.

## Privilege boundaries

Only the manager inherits the private request and response pipes to init. Requests name operations such as starting a release or staging a boot pair. Init chooses the executable, user and mount paths. The manager's writable store excludes the boot tree and TLS cache. Init protects the trusted key list and checks enrolment, key rotation, upgrade authorization, signatures and file hashes before changing protected state. The manager schedules downloads and decides when to try or confirm a release.

The proxy obtains and renews certificates for public hostnames through Let's Encrypt. Init supplies the public settings at launch. The proxy alone can reach its writable TLS cache. It has no access to deployment credentials or the manager's control pipes. The management API still accepts IP addresses and uses its own certificate.

The processes share the host network and loopback. The manager and proxy share no routing files or direct control channel. The proxy logs web events and server errors to the console. It suppresses individual TLS handshake failures. Only the manager has the credentials to forward management events off the node.

## Build and tests

The [Makefile](../Makefile) builds the three executables and [packages them](../src/build) in the initramfs. Unit tests live beside the code. Start with [`TestFailedActivationKeepsActiveApp`](manager/src/live/apps_test.go) to see what happens when a deploy fails. [`TestBoundary`](../src/lib/route/boundary_test.go) checks which packages each executable can import.

The [QEMU checks](../tests) exercise a whole node. Diskless boot checks use the built-in [canary app](../apps/canary).

For offline checks, `make qemu-images` seeds the normal certificate cache in disposable copies of the boot disks with a certificate for `app.localhost`. Only the QEMU clients trust that certificate. The build never adds the test identity to the release images or initramfs.
