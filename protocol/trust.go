package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// MaxKeys is the most publisher keys a build trusts.
const MaxKeys = 16

// Trust is the set of publisher keys an application build trusts (spec §2).
// LicenseKit compiles it in; nothing at run time can change it.
type Trust struct {
	Keys map[uint8]PublicKey // by key number (1..255)
}

// Key returns trusted key n, or an Untrusted error.
func (t *Trust) Key(n uint8) (PublicKey, error) {
	if t == nil {
		return nil, &Error{Kind: Untrusted}
	}
	k, ok := t.Keys[n]
	if !ok || len(k) != PublicKeySize {
		return nil, &Error{Kind: Untrusted}
	}
	return k, nil
}

// KeyFingerprint is a short, stable name for a publisher public key: the
// first 16 hex digits of SHA-256("ZURVAN/PUBLISHER-KEY/4\0" ‖ key).
func KeyFingerprint(pub PublicKey) string {
	h := sha256.Sum256(append([]byte("ZURVAN/PUBLISHER-KEY/4\x00"), pub...))
	return hex.EncodeToString(h[:8])
}

// ParseTrust parses a trust value: a comma-separated list of
// "k<N>:<hex public key>" items (spec §2).
func ParseTrust(s string) (*Trust, error) {
	t := &Trust{Keys: map[uint8]PublicKey{}}
	for item := range strings.SplitSeq(strings.TrimSpace(s), ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		num, key, ok := strings.Cut(item, ":")
		n, err := strconv.ParseUint(strings.TrimPrefix(num, "k"), 10, 8)
		pub, herr := hex.DecodeString(key)
		if !ok || !strings.HasPrefix(num, "k") || err != nil || n == 0 || herr != nil ||
			len(pub) != PublicKeySize || key != strings.ToLower(key) {
			return nil, fmt.Errorf("trust: bad publisher key %q", clip(item))
		}
		if _, dup := t.Keys[uint8(n)]; dup {
			return nil, fmt.Errorf("trust: key %d listed twice", n)
		}
		t.Keys[uint8(n)] = PublicKey(pub)
	}
	if len(t.Keys) == 0 {
		return nil, errors.New("trust: no publisher keys")
	}
	if len(t.Keys) > MaxKeys {
		return nil, fmt.Errorf("trust: more than %d publisher keys", MaxKeys)
	}
	return t, nil
}

func clip(s string) string {
	if len(s) > 24 {
		return s[:24] + "…"
	}
	return s
}

// Numbers returns the trusted key numbers in ascending order.
func (t *Trust) Numbers() []uint8 {
	var out []uint8
	for n := range t.Keys {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// String returns the canonical trust value, keys in ascending order.
func (t *Trust) String() string {
	var items []string
	for _, n := range t.Numbers() {
		items = append(items, fmt.Sprintf("k%d:%s", n, hex.EncodeToString(t.Keys[n])))
	}
	return strings.Join(items, ",")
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
