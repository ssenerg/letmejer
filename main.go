// letmejer splits a 24-word BIP39 phrase into p Shamir shares (any p/2+1 recover it).
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
)

//go:embed english.txt
var wordlist string

var words = strings.Fields(wordlist)

var wordIndex = func() map[string]int64 {
	m := make(map[string]int64, len(words))
	for i, w := range words {
		m[w] = int64(i)
	}
	return m
}()

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	// secrets come from stdin, never argv, so they stay out of shell history
	in := bufio.NewScanner(os.Stdin)
	in.Split(bufio.ScanWords)
	var err error
	switch os.Args[1] {
	case "split":
		fs := flag.NewFlagSet("split", flag.ExitOnError)
		p := fs.Int("p", 7, "number of people (odd, 3..255)")
		fs.Parse(os.Args[2:])
		err = runSplit(in, *p)
	case "recover":
		err = runRecover(in)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage:\n  letmejer split [-p 7]   reads 24 words from stdin, prints p shares\n  letmejer recover        reads p/2+1 shares from stdin, prints the 24 words")
	os.Exit(2)
}

func validP(p int) bool { return p >= 3 && p <= 255 && p%2 == 1 }

func runSplit(in *bufio.Scanner, p int) error {
	if !validP(p) {
		return errors.New("p must be odd, between 3 and 255")
	}
	fmt.Fprintln(os.Stderr, "enter your 24 words:")
	secret, err := toEntropy(readWords(in, 24))
	if err != nil {
		return err
	}
	k := p/2 + 1
	shares := split(secret, p, k)
	xs := make([]byte, k)
	for i := range xs {
		xs[i] = byte(i + 1)
	}
	if !slices.Equal(combine(xs, shares[:k]), secret) {
		return errors.New("self-check failed, shares not printed")
	}
	for i, s := range shares {
		fmt.Printf("%d/%d %s\n", i+1, p, toWords(s))
	}
	return nil
}

func runRecover(in *bufio.Scanner) error {
	fmt.Fprintln(os.Stderr, "enter shares (each: x/p then 24 words):")
	var xs []byte
	var ys [][]byte
	p := 0
	for in.Scan() {
		var x, n int
		if _, err := fmt.Sscanf(in.Text(), "%d/%d", &x, &n); err != nil {
			return fmt.Errorf("expected a share header like 2/7, got %q", in.Text())
		}
		if p == 0 {
			p = n
		}
		if n != p || !validP(p) || x < 1 || x > p || slices.Contains(xs, byte(x)) {
			return fmt.Errorf("bad or duplicate share header %q", in.Text())
		}
		y, err := toEntropy(readWords(in, 24))
		if err != nil {
			return fmt.Errorf("share %d/%d: %w", x, n, err)
		}
		xs, ys = append(xs, byte(x)), append(ys, y)
		if len(xs) == p/2+1 {
			fmt.Println(toWords(combine(xs, ys)))
			return nil
		}
	}
	return fmt.Errorf("not enough shares: got %d", len(xs))
}

func readWords(in *bufio.Scanner, n int) []string {
	var ws []string
	for len(ws) < n && in.Scan() {
		ws = append(ws, strings.ToLower(in.Text()))
	}
	return ws
}

// toEntropy decodes 24 BIP39 words to 32 bytes, rejecting unknown words and bad checksums.
func toEntropy(ws []string) ([]byte, error) {
	if len(ws) != 24 {
		return nil, fmt.Errorf("need 24 words, got %d", len(ws))
	}
	n := new(big.Int)
	for _, w := range ws {
		i, ok := wordIndex[w]
		if !ok {
			return nil, fmt.Errorf("%q is not a BIP39 word", w)
		}
		n.Lsh(n, 11).Or(n, big.NewInt(i))
	}
	b := n.FillBytes(make([]byte, 33))
	if sha256.Sum256(b[:32])[0] != b[32] {
		return nil, errors.New("checksum mismatch, check for a typo or wrong word order")
	}
	return b[:32:32], nil
}

func toWords(entropy []byte) string {
	sum := sha256.Sum256(entropy)
	n := new(big.Int).SetBytes(append(entropy[:32:32], sum[0]))
	mask := big.NewInt(0x7ff)
	out := make([]string, 24)
	for i := 23; i >= 0; i-- {
		out[i] = words[new(big.Int).And(n, mask).Int64()]
		n.Rsh(n, 11)
	}
	return strings.Join(out, " ")
}

// Shamir over GF(2^8), AES polynomial; share i has x = i+1.
func split(secret []byte, n, k int) [][]byte {
	shares := make([][]byte, n)
	for i := range shares {
		shares[i] = make([]byte, len(secret))
	}
	coef := make([]byte, k)
	for j, s := range secret {
		coef[0] = s
		rand.Read(coef[1:]) // crypto/rand never returns an error since Go 1.24
		for i := range shares {
			var y byte
			for c := k - 1; c >= 0; c-- {
				y = mul(y, byte(i+1)) ^ coef[c]
			}
			shares[i][j] = y
		}
	}
	clear(coef)
	return shares
}

// combine is Lagrange interpolation at x=0; subtraction in GF(2^8) is xor.
func combine(xs []byte, ys [][]byte) []byte {
	secret := make([]byte, len(ys[0]))
	for i := range xs {
		l := byte(1)
		for j := range xs {
			if j != i {
				l = mul(l, mul(xs[j], inv(xs[j]^xs[i])))
			}
		}
		for b := range secret {
			secret[b] ^= mul(l, ys[i][b])
		}
	}
	return secret
}

func mul(a, b byte) byte {
	var p byte
	for ; b > 0; b >>= 1 {
		if b&1 == 1 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b
		}
	}
	return p
}

func inv(a byte) byte { // a^254 = a^-1
	r := byte(1)
	for range 254 {
		r = mul(r, a)
	}
	return r
}
