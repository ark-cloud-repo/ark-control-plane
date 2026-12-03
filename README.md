# ark-control-plane

Ark Go control plane server implementing ConnectRPC APIs, embedded bare `state.git` GitOps engine, 3-stage transaction validator, async watchdog, single-node/multi-node Talos upgrade manager, and WebSocket console proxy.

## Build & Run

```powershell
go test -v ./...
go build ./cmd/apiserver
./apiserver.exe --addr :8080 --data-dir ./.ark-data --single-node=true
```
