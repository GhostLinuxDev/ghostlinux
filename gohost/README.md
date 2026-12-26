# GoHost on a node

The build puts three executables in the initramfs. Linux starts `/init`, a symlink to `/gohost`. Each worker runs with an empty supplementary group list, a private mount namespace and `no_new_privs`.

| Source | Executable | UID | Responsibilities |
| --- | --- | --- | --- |
| [init](init) | `/gohost` | 0 | Boot, networking, mounts, privileged listeners, confinement, child supervision, boot files and power |
| [manager](manager) | `/manager` | 65532 | Deploy API and unlock on 44678, settings, releases, health checks, rollback, service policy and system updates |
| [proxy](proxy) | `/proxy` | 65533 | HTTPS on 443, optional HTTP on 80, certificates, request limits and forwarding |

The app runs as UID 65534. Background services keep their own UIDs in the 20000–29999 range. The app and services keep their existing release roots and volume rules. Diskless boot checks use the built-in canary.

## Switching releases

The manager verifies the candidate, checks its health, persists the selection and atomically replaces `/run/routing/route.json`. The file contains a loopback port and optional request limits. The proxy has a read-only mount of the directory and reads the file at startup and every 100 ms. A missing or invalid route or a zero port returns HTTP 503. Requests already in progress keep their original upstream.

After publishing, the manager asks init to retire the previous app. Init sends SIGTERM after **30 seconds**, even if the app is idle, and allows another five seconds before SIGKILL. A request lasting beyond the grace period may be interrupted. Deployment does not wait for retirement. The proxy sends no acknowledgements or request counts.

Init retains the listeners and restarts either worker independently. The proxy reads the latest route on restart. A new manager receives live process IDs scoped to the supervisor, compares launch specifications with the releases selected on disk and adopts matching workloads. Init keeps the retirement timers across manager failures.

## Privilege boundaries

Only the manager inherits the private request and response pipes to init. Requests name operations such as starting a release or staging a boot pair. Init chooses the executable, user and mount paths. The manager's writable store excludes the boot tree and TLS cache. Init protects the trusted key list and checks enrolment, key rotation, upgrade authorization, signatures and file hashes before changing protected state. The manager schedules downloads and decides when to try or confirm a release.

The proxy obtains and renews certificates for public hostnames through Let's Encrypt. Init supplies the public settings at launch. The proxy alone can reach its writable TLS cache. It has no access to deployment credentials or the manager's control pipes. The management API still accepts IP addresses and uses its own certificate.

For offline checks, `make qemu-images` seeds the normal certificate cache in disposable copies of the boot disks with a certificate for `app.localhost`. Only the QEMU clients trust that certificate. The build never adds the test identity to the release images or initramfs.

The processes share the host network and loopback. The route file is the only direct manager-to-proxy interface. Web events and TLS errors go to the console. Only the manager has the credentials to forward management events off the node.
