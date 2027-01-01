package blake3_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"os"
	"testing"

	"lukechampine.com/blake3"
	"lukechampine.com/blake3/guts"
)

func toHex(data []byte) string { return hex.EncodeToString(data) }

var testVectors = func() (vecs struct {
	Key   string
	Cases []struct {
		InputLen  int    `json:"input_len"`
		Hash      string `json:"hash"`
		KeyedHash string `json:"keyed_hash"`
		DeriveKey string `json:"derive_key"`
	}
}) {
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(data, &vecs); err != nil {
		panic(err)
	}
	return
}()

var testInput = func() []byte {
	input := make([]byte, 1e6)
	for i := range input {
		input[i] = byte(i % 251)
	}
	return input
}()

func TestVectors(t *testing.T) {
	for _, vec := range testVectors.Cases {
		in := testInput[:vec.InputLen]

		// regular
		h := blake3.New(len(vec.Hash)/2, nil)
		h.Write(in)
		if out := toHex(h.Sum(nil)); out != vec.Hash {
			t.Errorf("output did not match test vector:\n\texpected: %v...\n\t     got: %v...", vec.Hash[:10], out[:10])
		}

		// keyed
		h = blake3.New(len(vec.KeyedHash)/2, []byte(testVectors.Key))
		h.Write(in)
		if out := toHex(h.Sum(nil)); out != vec.KeyedHash {
			t.Errorf("output did not match test vector:\n\texpected: %v...\n\t     got: %v...", vec.KeyedHash[:10], out[:10])
		}

		// derive key
		const ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context"
		subKey := make([]byte, len(vec.DeriveKey)/2)
		blake3.DeriveKey(subKey, ctx, in)
		if out := toHex(subKey); out != vec.DeriveKey {
			t.Errorf("output did not match test vector:\n\texpected: %v...\n\t     got: %v...", vec.DeriveKey[:10], out[:10])
		}
	}
}

func TestXOF(t *testing.T) {
	for _, vec := range testVectors.Cases {
		in := testInput[:vec.InputLen]

		// XOF should produce same output as Sum, even when outputting 7 bytes at a time
		h := blake3.New(len(vec.Hash)/2, nil)
		h.Write(in)
		var xofBuf bytes.Buffer
		io.CopyBuffer(&xofBuf, io.LimitReader(h.XOF(), int64(len(vec.Hash)/2)), make([]byte, 7))
		if out := toHex(xofBuf.Bytes()); out != vec.Hash {
			t.Errorf("XOF output did not match test vector:\n\texpected: %v...\n\t     got: %v...", vec.Hash[:10], out[:10])
		}

		// Should be able to Seek around in the output stream without affecting correctness
		seeks := []struct {
			offset int64
			whence int
		}{
			{0, io.SeekStart},
			{17, io.SeekCurrent},
			{-5, io.SeekCurrent},
			{int64(h.Size()), io.SeekStart},
			{int64(h.Size()), io.SeekCurrent},
		}
		xof := h.XOF()
		outR := bytes.NewReader(xofBuf.Bytes())
		for _, s := range seeks {
			outRead := make([]byte, 10)
			xofRead := make([]byte, 10)
			offset, _ := outR.Seek(s.offset, s.whence)
			n, _ := outR.Read(outRead)
			xof.Seek(s.offset, s.whence)
			xof.Read(xofRead[:n])
			if !bytes.Equal(outRead[:n], xofRead[:n]) {
				t.Errorf("XOF output did not match test vector at offset %v:\n\texpected: %x...\n\t     got: %x...", offset, outRead[:10], xofRead[:10])
			}
		}
	}

	{
		// test multiple-buffer output
		golden := make([]byte, 1<<20)
		n := guts.CompressSlice(nil, &guts.IV, 0, 0)
		n.Flags |= guts.FlagRoot
		for i := 0; i < len(golden); i += 64 {
			block := guts.WordsToBytes(guts.CompressNode(n))
			copy(golden[i:], block[:])
			n.Counter++
		}
		got := make([]byte, 1<<20)
		blake3.New(0, nil).XOF().Read(got)
		if !bytes.Equal(golden, got) {
			t.Error("XOF output did not match golden output")
		}
	}

	// test behavior at end of stream
	xof := blake3.New(0, nil).XOF()
	buf := make([]byte, 1024)
	xof.Seek(-1000, io.SeekEnd)
	n, err := xof.Read(buf)
	if n != 1000 || err != nil {
		t.Errorf("expected (1000, nil) when reading near end of stream, got (%v, %v)", n, err)
	}
	n, err = xof.Read(buf)
	if n != 0 || err != io.EOF {
		t.Errorf("expected (0, EOF) when reading past end of stream, got (%v, %v)", n, err)
	}

	// test invalid seek offsets
	_, err = xof.Seek(-1, io.SeekStart)
	if err == nil {
		t.Error("expected invalid offset error, got nil")
	}
	xof.Seek(0, io.SeekStart)
	_, err = xof.Seek(-1, io.SeekCurrent)
	if err == nil {
		t.Error("expected invalid offset error, got nil")
	}
	// Seeking beyond the end of the stream (2^64-1 bytes) must not wrap
	// around to the beginning.
	if _, err = xof.Seek(1, io.SeekEnd); err == nil {
		t.Error("expected invalid offset error, got nil")
	}
	xof.Seek(-10, io.SeekEnd)
	if _, err = xof.Seek(20, io.SeekCurrent); err == nil {
		t.Error("expected invalid offset error, got nil")
	}
	// A failed seek must not move the position: the 10 remaining bytes
	// are still readable, followed by EOF.
	if n, err := xof.Read(buf); n != 10 || err != nil {
		t.Errorf("expected (10, nil) after failed seek, got (%v, %v)", n, err)
	}
	if n, err := xof.Read(buf); n != 0 || err != io.EOF {
		t.Errorf("expected (0, EOF) after failed seek, got (%v, %v)", n, err)
	}

	// test invalid seek whence
	didPanic := func() (p bool) {
		defer func() { p = recover() != nil }()
		xof.Seek(0, 17)
		return
	}()
	if !didPanic {
		t.Error("expected panic when seeking with invalid whence")
	}
}

func TestSum(t *testing.T) {
	for _, vec := range testVectors.Cases {
		in := testInput[:vec.InputLen]

		var exp256 [32]byte
		h := blake3.New(32, nil)
		h.Write(in)
		h.Sum(exp256[:0])
		if got256 := blake3.Sum256(in); exp256 != got256 {
			t.Errorf("Sum256 output did not match Sum output:\n\texpected: %x...\n\t     got: %x...", exp256[:5], got256[:5])
		}

		var exp512 [64]byte
		h = blake3.New(64, nil)
		h.Write(in)
		h.Sum(exp512[:0])
		if got512 := blake3.Sum512(in); exp512 != got512 {
			t.Errorf("Sum512 output did not match Sum output:\n\texpected: %x...\n\t     got: %x...", exp512[:5], got512[:5])
		}
	}
}

func TestReset(t *testing.T) {
	for _, vec := range testVectors.Cases {
		in := testInput[:vec.InputLen]

		h := blake3.New(32, nil)
		h.Write(in)
		out1 := h.Sum(nil)
		h.Reset()
		h.Write(in)
		out2 := h.Sum(nil)
		if !bytes.Equal(out1, out2) {
			t.Error("Reset did not reset Hasher state properly")
		}
	}

	// gotta have 100% test coverage...
	if blake3.New(0, nil).BlockSize() != 64 {
		t.Error("incorrect block size")
	}
}

func TestEigentrees(t *testing.T) {
	for i := uint64(0); i < 64; i++ {
		for j := uint64(0); j < 64; j++ {
			x := i
			for tree := range guts.Eigentrees(i, j) {
				x += 1 << tree
			}
			if x != i+j {
				t.Errorf("Wrong eigentrees for %v, %v", i, j)
			}
		}
	}
}

func TestSplitWrite(t *testing.T) {
	in := make([]byte, 2048)
	for i := range in {
		in[i] = byte(i)
	}
	exp := blake3.Sum256(in)
	for i := range in {
		h := blake3.New(32, nil)
		h.Write(in[:i])
		h.Write(in[i:])
		if !bytes.Equal(h.Sum(nil), exp[:]) {
			t.Fatalf("split write failed at position %v", i)
		}
	}
}

type nopReader struct{}

func (nopReader) Read(p []byte) (int, error) { return len(p), nil }

func BenchmarkWrite(b *testing.B) {
	b.ReportAllocs()
	b.SetBytes(1024)
	io.CopyN(blake3.New(0, nil), nopReader{}, int64(b.N*1024))
}

func BenchmarkXOF(b *testing.B) {
	for _, size := range []int64{64, 1024, 65536, 1048576} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(size)
			buf := make([]byte, size)
			xof := blake3.New(0, nil).XOF()
			for i := 0; i < b.N; i++ {
				xof.Seek(0, 0)
				xof.Read(buf)
			}
		})
	}
}

func BenchmarkSum256(b *testing.B) {
	for _, size := range []int64{64, 1024, 65536, 1048576} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(size)
			buf := make([]byte, size)
			for i := 0; i < b.N; i++ {
				blake3.Sum256(buf)
			}
		})
	}
}

func TestWriteSizes(t *testing.T) {
	// hash inputs around every buffer boundary, in one call and in pieces, and
	// check that the results agree with hashing one chunk at a time
	r := rand.New(rand.NewSource(1))
	input := make([]byte, 100*guts.MaxSIMD*guts.ChunkSize)
	r.Read(input)
	var lens []int
	for bufs := 0; bufs <= 9; bufs++ {
		for _, extra := range []int{-1025, -1, 0, 1, 1023, 1024, 1025, 5000} {
			if n := bufs*guts.MaxSIMD*guts.ChunkSize + extra; n >= 0 {
				lens = append(lens, n)
			}
		}
	}
	lens = append(lens, 31*16384+7, 64*16384, 99*16384+1, len(input))
	for _, n := range lens {
		in := input[:n]
		ref := blake3.New(64, nil)
		for p := in; len(p) > 0; {
			m := min(len(p), guts.ChunkSize)
			ref.Write(p[:m])
			p = p[m:]
		}
		exp := [64]byte(ref.Sum(nil))

		if got := blake3.Sum512(in); got != exp {
			t.Fatalf("Sum512 mismatch for length %v", n)
		}
		h := blake3.New(64, nil)
		h.Write(in)
		if got := [64]byte(h.Sum(nil)); got != exp {
			t.Fatalf("Write mismatch for length %v", n)
		}
		h.Reset()
		for p := in; len(p) > 0; {
			m := min(len(p), 1+r.Intn(3*guts.MaxSIMD*guts.ChunkSize))
			h.Write(p[:m])
			p = p[m:]
		}
		if got := [64]byte(h.Sum(nil)); got != exp {
			t.Fatalf("split Write mismatch for length %v", n)
		}
		// writes that end on buffer boundaries, with empty writes and Sums
		// in between
		for _, bufs := range []int{1, 2, 5} {
			h.Reset()
			for p := in; len(p) > 0; {
				m := min(len(p), bufs*guts.MaxSIMD*guts.ChunkSize)
				h.Write(p[:m])
				h.Write(nil)
				h.Sum(nil)
				p = p[m:]
			}
			if got := [64]byte(h.Sum(nil)); got != exp {
				t.Fatalf("aligned Write mismatch for length %v, %v buffers at a time", n, bufs)
			}
		}
	}
}
