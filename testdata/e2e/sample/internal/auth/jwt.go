package auth

import "github.com/golang-jwt/jwt/v5"

func Sign(key any, sub string) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": sub})
	return t.SignedString(key)
}
