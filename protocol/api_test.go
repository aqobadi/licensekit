package protocol

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// r spells out invisible characters by code point.
func r(points ...rune) string { return string(points) }

func TestCleanComputerName(t *testing.T) {
	var (
		rlo     = r(0x202e) // right-to-left override
		zwsp    = r(0x200b) // zero-width space
		bom     = r(0xfeff)
		zwnj    = r(0x200c) // zero-width non-joiner, needed in Persian
		persian = r(0x0634, 0x0639, 0x0628, 0x0647) + zwnj + r(0x06cc)
		eAcute  = r(0x00e9)
	)
	for in, want := range map[string]string{
		"":                            "",
		"  \t\n ":                     "",
		"BR2-SRV01":                   "BR2-SRV01",
		"  front   desk\tpc \r\n":     "front desk pc",
		"a\x00b\x1bc":                 "a b c",
		"evil" + rlo + "gpj.exe":      "evilgpj.exe",
		"zero" + zwsp + "width" + bom: "zerowidth",
		persian:                       persian,
		"bad\xffutf8":                 "badutf8",
		strings.Repeat("x", 100):      strings.Repeat("x", MaxComputerName),
		strings.Repeat(eAcute, 70):    strings.Repeat(eAcute, MaxComputerName),
	} {
		got := CleanComputerName(in)
		if got != want {
			t.Errorf("CleanComputerName(%q) = %q, want %q", in, got, want)
		}
		if !utf8.ValidString(got) || utf8.RuneCountInString(got) > MaxComputerName || CleanComputerName(got) != got {
			t.Errorf("CleanComputerName(%q) = %q is not clean", in, got)
		}
	}
}

func FuzzCleanComputerName(f *testing.F) {
	f.Add("front desk" + r(0x202e) + "\x00pc")
	f.Fuzz(func(t *testing.T, in string) {
		got := CleanComputerName(in)
		if !utf8.ValidString(got) || utf8.RuneCountInString(got) > MaxComputerName || CleanComputerName(got) != got ||
			strings.TrimSpace(got) != got {
			t.Fatalf("CleanComputerName(%q) = %q", in, got)
		}
	})
}
