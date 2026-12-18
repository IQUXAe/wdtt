module cake-net/server

go 1.26.0

require (
	cake-net/proto v0.0.0
	github.com/pion/transport/v4 v4.1.0
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.50.0
)

require golang.org/x/crypto v0.60.0 // indirect

replace cake-net/proto => ./proto
