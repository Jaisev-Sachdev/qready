// Code with //line directives (yacc, cgo, templating) must be reported at
// its physical line in the scanned file, not at the directive's line.
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
//line grammar.y:500
	rsa.GenerateKey(rand.Reader, 2048)
	rsa.EncryptPKCS1v15(rand.Reader, nil, nil)
	/*line other.y:7:3*/ rsa.EncryptOAEP(nil, rand.Reader, nil, nil, nil)
}
