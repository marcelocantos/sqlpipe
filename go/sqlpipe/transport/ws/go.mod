module github.com/marcelocantos/sqlpipe/go/sqlpipe/transport/ws

go 1.25.7

toolchain go1.27.5

require (
	github.com/coder/websocket v1.8.15
	github.com/marcelocantos/sqlpipe/go/sqlpipe v0.50.0
)

require github.com/pierrec/lz4/v4 v4.1.25 // indirect

// In this repository the core is the tree beside this module. A consumer
// ignores this line and gets the version required above, which a release
// sets to the version being released (scripts/check-go-modules.py).
replace github.com/marcelocantos/sqlpipe/go/sqlpipe => ../..
