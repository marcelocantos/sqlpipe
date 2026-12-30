module github.com/marcelocantos/sqlpipe/tools/blobbench

go 1.25.7

toolchain go1.27.5

require (
	github.com/marcelocantos/sqlpipe/go/sqlpipe v0.51.0
	github.com/marcelocantos/sqlpipe/go/sqlpipe/transport/ws v0.0.0
)

require (
	github.com/coder/websocket v1.8.15 // indirect
	github.com/pierrec/lz4/v4 v4.1.25 // indirect
)

replace github.com/marcelocantos/sqlpipe/go/sqlpipe => ../../go/sqlpipe

replace github.com/marcelocantos/sqlpipe/go/sqlpipe/transport/ws => ../../go/sqlpipe/transport/ws
