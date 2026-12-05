module example.com/replaced

go 1.24

require (
	golang.org/x/crypto v0.31.0
	github.com/golang-jwt/jwt/v5 v5.2.1
	github.com/cloudflare/circl v1.6.1
	filippo.io/age v1.2.1
	golang.org/x/net v0.28.0 // indirect
)

replace github.com/cloudflare/circl v1.5.0 => github.com/cloudflare/circl v1.6.0

replace golang.org/x/crypto => golang.org/x/crypto v0.40.0
replace (
	github.com/golang-jwt/jwt/v5 => github.com/fork/jwt/v5 v5.3.0
	filippo.io/age => ../age
	golang.org/x/net v0.28.0 => golang.org/x/net v0.30.0
	golang.org/x/net => golang.org/x/net v0.29.0
)
