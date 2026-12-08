module wg-turn-client

go 1.26.0

toolchain go1.26.11

require (
	github.com/pion/transport/v4 v4.1.0
	golang.org/x/crypto v0.60.0
	golang.org/x/net v0.63.0
	golang.zx2c4.com/wireguard v0.0.0-20260522210424-ecfc5a8d5446
	wdtt.local/proto v0.0.0
)

require (
	golang.org/x/sys v0.50.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
)

replace wdtt.local/proto => ./proto
