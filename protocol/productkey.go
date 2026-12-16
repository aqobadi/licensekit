package protocol

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

// ProductKey identifies a product's signing key (spec §2): the SHA-256 of
// its hybrid public key. Apps write it in their source as a key string such
// as "zk1-7M2QK4…"; every license carries the full public key, which must
// hash to it.
type ProductKey [32]byte

// productKeyPrefix starts every key string. A new prefix would mean a new
// way of naming keys.
const productKeyPrefix = "zk1-"

// ProductKeyChars is the length of a key string after its prefix.
const ProductKeyChars = (32*8 + 4) / 5

const domainProductKey = "ZURVAN/PRODUCT-KEY/5\x00"

// KeyOf returns the ProductKey of a public key.
func KeyOf(pub PublicKey) ProductKey {
	return ProductKey(sha256.Sum256(append([]byte(domainProductKey), pub...)))
}

// Matches reports whether pub is the public key k names.
func (k ProductKey) Matches(pub PublicKey) bool {
	return len(pub) == PublicKeySize && KeyOf(pub) == k
}

// String returns the key string, "zk1-" and 52 Crockford Base32 characters.
func (k ProductKey) String() string { return productKeyPrefix + encode(k[:]) }

// ParseProductKey parses a key string exactly as String writes it. It is
// copied into source code, never typed, so it allows no variations.
func ParseProductKey(s string) (ProductKey, error) {
	var k ProductKey
	rest, ok := strings.CutPrefix(s, productKeyPrefix)
	if !ok || len(rest) != ProductKeyChars || strings.Trim(rest, Alphabet) != "" {
		return k, fmt.Errorf("protocol: a product key is %q and %d characters from the product's page", productKeyPrefix, ProductKeyChars)
	}
	b, ok := decodeChars(rest, len(k))
	if !ok {
		return k, fmt.Errorf("protocol: the product key %q is damaged; copy it again from the product's page", clip(s))
	}
	copy(k[:], b)
	return k, nil
}

func clip(s string) string {
	if len(s) > 24 {
		return s[:24] + "…"
	}
	return s
}

// CheckServerURL accepts an https origin with an optional path, or http on
// a loopback host for development. (It parses by hand: protocol imports no
// net/* package, not even net/url.)
func CheckServerURL(s string) error {
	bad := fmt.Errorf("server URL %q must be an https address such as https://activate.example.com", s)
	rest, ok := strings.CutPrefix(s, "https://")
	loopbackOnly := false
	if !ok {
		if rest, ok = strings.CutPrefix(s, "http://"); !ok {
			return bad
		}
		loopbackOnly = true
	}
	host, _, _ := strings.Cut(rest, "/")
	if host == "" || strings.ContainsAny(s, " ,?#@\\\t\r\n") {
		return bad
	}
	if loopbackOnly {
		name := host
		if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
			name = host[:i]
		}
		if name != "localhost" && name != "127.0.0.1" && name != "[::1]" {
			return bad
		}
	}
	return nil
}
