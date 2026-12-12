module interop

go 1.25.0

require github.com/jedisct1/go-minisign v0.0.0

require (
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
)

replace github.com/jedisct1/go-minisign => ../go-minisign
