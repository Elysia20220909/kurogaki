package server

// signJWT issues a token for tests that run without a configured password.
func signJWT(key []byte) (string, error) {
	return signSessionJWT(key, "")
}

// verifyJWT reports whether tokenStr has a valid signature and expiry.
func verifyJWT(tokenStr string, key []byte) bool {
	_, ok := parseSessionJWT(tokenStr, key)
	return ok
}
