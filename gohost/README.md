# GoHost on a node

The build puts three executables in the initramfs. Linux starts `/init`, a symlink to `/gohost`. Each worker runs with an empty supplementary group list, a private mount namespace and `no_new_privs`.

| Source | Executable | UID | Responsibilities |
| --- | --- | --- | --- |
| [init](init) | `/gohost` | 0 | Boot, networking, mounts, privileged listeners, confinement, child supervision, app activation, boot files and power |
| [manager](manager) | `/manager` | 65532 | Deploy API and unlock on 44678, settings, releases, health checks, rollback, service policy and system updates |
| [proxy](proxy) | `/proxy` | 65533 | HTTPS on 443, optional HTTP on 80, certificates, request limits and forwarding |

The app runs as UID 65534. Background services keep their own UIDs in the 20000–29999 range. The app and services keep their existing release roots and volume rules. Diskless boot checks use the built-in canary.

## Switching releases

The manager verifies the candidate, checks its health and persists the selection. It sends init an `activate` request with the app's supervisor ID and request limits. Init checks that the ID belongs to a live app that is not retiring, validates the limits and looks up the loopback port it assigned at launch.

Init sends the port and limits to the proxy over a one-way pipe and schedules the previous app for retirement in the same operation. The proxy switches new requests to the new app. Requests already in progress keep their original upstream. Init sends SIGTERM after **30 seconds**, even if the old app is idle, and allows another five seconds before SIGKILL. Long requests can be interrupted. The proxy sends no acknowledgements or request counts.

If the active app exits, init immediately sends a zero port. The proxy returns HTTP 503 until a new app is active. This also works while the manager is down.

## Worker restarts

Init retains the web listeners and restarts either worker independently. Each proxy receives a fresh read-only pipe on file descriptor 3, HTTPS on 4 and optional HTTP on 5. It reads the current route before serving, then waits for updates. Writes are non-blocking. If the pipe fills, init restarts the stalled proxy with the latest route.

A new manager receives the active app ID and the list of live processes from init. It compares launch specifications with the releases selected on disk and adopts matching workloads. Init keeps retirement timers across manager failures and excludes retiring processes from adoption.

## Privilege boundaries

Only the manager inherits the private request and response pipes to init. Requests name operations such as starting a release or staging a boot pair. Init chooses the executable, user and mount paths. The manager's writable store excludes the boot tree and TLS cache. Init protects the trusted key list and checks enrolment, key rotation, upgrade authorization, signatures and file hashes before changing protected state. The manager schedules downloads and decides when to try or confirm a release.

The proxy obtains and renews certificates for public hostnames through Let's Encrypt. Init supplies the public settings at launch. The proxy alone can reach its writable TLS cache. It has no access to deployment credentials or the manager's control pipes. The management API still accepts IP addresses and uses its own certificate.

For offline checks, `make qemu-images` seeds the normal certificate cache in disposable copies of the boot disks with a certificate for `app.localhost`. Only the QEMU clients trust that certificate. The build never adds the test identity to the release images or initramfs.

The processes share the host network and loopback. The manager and proxy share no routing files or direct control channel. The proxy logs web events and server errors to the console. It suppresses individual TLS handshake failures. Only the manager has the credentials to forward management events off the node.
