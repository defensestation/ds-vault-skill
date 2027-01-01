module vaults.local/format

go 1.26.0

require (
	github.com/cloudflare/circl v1.6.3 // indirect
	golang.org/x/crypto v0.57.0 // indirect
)

require golang.org/x/sys v0.48.0 // indirect

require vaults.local/fixtures v0.0.0

replace vaults.local/fixtures => ../conformance/fixtures
