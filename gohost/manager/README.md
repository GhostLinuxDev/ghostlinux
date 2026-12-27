# GoHost manager

The manager runs the [management API](src/app/management.go) that the `ghost` CLI connects to on port 44678. It manages app releases, background services and node settings.

At [startup](src/app/node.go) the manager [reuses processes](src/app/adopt.go) that match the selected releases. It keeps the management API available if the app fails to start.

When you run `ghost deploy`, the manager verifies the signed release and asks init to start it alongside the current app. It [checks the new app over HTTP](src/live/apps.go) before asking init to switch traffic. If the check fails, the current app keeps serving requests.

The manager also [downloads system updates](src/app/updates.go) and asks init to verify and install them during the node's update window.
