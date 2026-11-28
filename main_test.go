package main

import (
	"bytes"
	"crypto/rand"
	"math/bits"
	"slices"
	"strings"
	"testing"
)

func TestBIP39Vectors(t *testing.T) {
	cases := map[byte]string{ // official BIP39 test vectors, 256-bit entropy
		0x00: strings.Repeat("abandon ", 23) + "art",
		0xff: strings.Repeat("zoo ", 23) + "vote",
		0x7f: strings.Repeat("legal winner thank year wave sausage worth useful ", 2) + "legal winner thank year wave sausage worth title",
	}
	for b, want := range cases {
		e := bytes.Repeat([]byte{b}, 32)
		if got := toWords(e); got != want {
			t.Fatalf("%x: got %q", b, got)
		}
		if back, err := toEntropy(strings.Fields(want)); err != nil || !bytes.Equal(back, e) {
			t.Fatalf("%x: round trip failed: %v", b, err)
		}
	}
	if _, err := toEntropy(strings.Fields(strings.Repeat("abandon ", 24))); err == nil {
		t.Fatal("bad checksum accepted")
	}
}

func TestShamirAllSubsets(t *testing.T) {
	for _, p := range []int{3, 5, 7, 9} {
		secret := make([]byte, 32)
		rand.Read(secret)
		k := p/2 + 1
		shares := split(secret, p, k)
		for mask := 1; mask < 1<<p; mask++ {
			var xs []byte
			var ys [][]byte
			for i := range p {
				if mask&(1<<i) != 0 {
					xs, ys = append(xs, byte(i+1)), append(ys, shares[i])
				}
			}
			ok := slices.Equal(combine(xs, ys), secret)
			if n := bits.OnesCount(uint(mask)); ok != (n >= k) {
				t.Fatalf("p=%d mask=%b: recovered=%v with %d shares", p, mask, ok, n)
			}
		}
	}
}
