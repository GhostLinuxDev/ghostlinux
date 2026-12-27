# GoHost init

Linux starts [`/gohost` as PID 1](src/app/app.go). It runs as root, mounts the boot disk and sets up networking, then starts the manager, proxy, app and background services under separate users.

Init [supervises each process](src/app/node.go) independently. If the [manager](src/app/manager.go) crashes, init restarts it while the [proxy](src/app/proxy.go) and app keep serving requests.

During a deploy, the manager tells init which app to activate. [Init checks the app is running](src/app/workload.go), sends its port to the proxy and gives the old app 30 seconds to finish requests before asking it to stop.
