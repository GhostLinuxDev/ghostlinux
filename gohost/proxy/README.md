# GoHost proxy

The proxy [serves HTTPS on port 443](src/proxy/run.go). It [obtains and renews certificates](src/certs/certs.go) through Let's Encrypt, enforces request limits and forwards requests to the active app over HTTP on the node's loopback interface.

Init tells the proxy which port the active app is listening on. When a deploy changes that port, the [router](src/proxy/router.go) sends new requests to the new app. Requests already in progress stay with the old app until they finish or the old app stops.

If the active app exits, init withdraws the route. The proxy returns HTTP 503 until another app is ready.
