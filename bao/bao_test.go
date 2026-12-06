package bao_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"testing"

	"lukechampine.com/blake3"
	"lukechampine.com/blake3/bao"
)

func toHex(data []byte) string { return hex.EncodeToString(data) }

func TestBaoGolden(t *testing.T) {
	data, err := os.ReadFile("../testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	goldenInterleaved, err := os.ReadFile("../testdata/bao-golden.bao")
	if err != nil {
		t.Fatal(err)
	}
	goldenOutboard, err := os.ReadFile("../testdata/bao-golden.obao")
	if err != nil {
		t.Fatal(err)
	}

	interleaved, root := bao.EncodeBuf(data, 0, false)
	if toHex(root[:]) != "6654fbd1836b531b25e2782c9cc9b792c80abb36b024f59db5d5f6bd3187ddfe" {
		t.Errorf("bad root: %x", root)
	} else if !bytes.Equal(interleaved, goldenInterleaved) {
		t.Error("bad interleaved encoding")
	}

	outboard, root := bao.EncodeBuf(data, 0, true)
	if toHex(root[:]) != "6654fbd1836b531b25e2782c9cc9b792c80abb36b024f59db5d5f6bd3187ddfe" {
		t.Errorf("bad root: %x", root)
	} else if !bytes.Equal(outboard, goldenOutboard) {
		t.Error("bad outboard encoding")
	}

	// test empty input
	interleaved, root = bao.EncodeBuf(nil, 0, false)
	if toHex(root[:]) != "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" {
		t.Errorf("bad root: %x", root)
	} else if toHex(interleaved[:]) != "0000000000000000" {
		t.Errorf("bad interleaved encoding: %x", interleaved)
	} else if !bao.VerifyBuf(interleaved, nil, 0, root) {
		t.Error("verify failed")
	}
	outboard, root = bao.EncodeBuf(nil, 0, true)
	if toHex(root[:]) != "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" {
		t.Errorf("bad root: %x", root)
	} else if toHex(outboard[:]) != "0000000000000000" {
		t.Errorf("bad outboard encoding: %x", outboard)
	} else if !bao.VerifyBuf(nil, outboard, 0, root) {
		t.Error("verify failed")
	}
}

func TestBaoInterleaved(t *testing.T) {
	data := make([]byte, 1<<20)
	blake3.New(0, nil).XOF().Read(data)

	for group := 0; group < 10; group++ {
		interleaved, root := bao.EncodeBuf(data, group, false)
		if !bao.VerifyBuf(interleaved, nil, group, root) {
			t.Fatal("verify failed")
		}
		badRoot := root
		badRoot[0] ^= 1
		if bao.VerifyBuf(interleaved, nil, group, badRoot) {
			t.Fatal("verify succeeded with bad root")
		}
		badPrefix := append([]byte(nil), interleaved...)
		badPrefix[0] ^= 1
		if bao.VerifyBuf(badPrefix, nil, group, root) {
			t.Fatal("verify succeeded with bad length prefix")
		}
		badCVs := append([]byte(nil), interleaved...)
		badCVs[8] ^= 1
		if bao.VerifyBuf(badCVs, nil, group, root) {
			t.Fatal("verify succeeded with bad cv data")
		}
		badData := append([]byte(nil), interleaved...)
		badData[len(badData)-1] ^= 1
		if bao.VerifyBuf(badData, nil, group, root) {
			t.Fatal("verify succeeded with bad content")
		}
		extraData := append(append([]byte(nil), interleaved...), 1, 2, 3)
		if bao.VerifyBuf(extraData, nil, group, root) {
			t.Fatal("verify succeeded with extra data")
		}
	}
}

func TestBaoOutboard(t *testing.T) {
	data := make([]byte, 1<<20)
	blake3.New(0, nil).XOF().Read(data)

	for group := 0; group < 10; group++ {
		outboard, root := bao.EncodeBuf(data, group, true)
		if !bao.VerifyBuf(data, outboard, group, root) {
			t.Fatal("verify failed")
		}
		badRoot := root
		badRoot[0] ^= 1
		if bao.VerifyBuf(data, outboard, group, badRoot) {
			t.Fatal("verify succeeded with bad root")
		}
		badPrefix := append([]byte(nil), outboard...)
		badPrefix[0] ^= 1
		if bao.VerifyBuf(data, badPrefix, group, root) {
			t.Fatal("verify succeeded with bad length prefix")
		}
		badCVs := append([]byte(nil), outboard...)
		badCVs[8] ^= 1
		if bao.VerifyBuf(data, badCVs, group, root) {
			t.Fatal("verify succeeded with bad cv data")
		}
	}
}

func TestBaoChunkGroup(t *testing.T) {
	// from https://github.com/n0-computer/abao/blob/9b756ec8097afc782d76f7aec0a5ac9f4b82329a/tests/test_vectors.json
	const group = 4 // 16 KiB
	baoInput := func(n int) (in []byte) {
		for i := uint32(1); len(in) < n; i++ {
			in = binary.LittleEndian.AppendUint32(in, i)
		}
		return in[:n]
	}
	for _, test := range []struct {
		inputLen int
		exp      string
	}{
		{0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"},
		{1, "48fc721fbbc172e0925fa27af1671de225ba927134802998b10a1568a188652b"},
		{1023, "15f8c1ae1049fe7e837186612c8ce732e66835841a4569b71e4ac3e3d3411b90"},
		{1024, "f749c19181983b839cd97fe121cebaf076bc951e8c8e6d64accfedad5951ec22"},
		{1025, "3613596275c4ea790774dedf20835b2daf86cacc892feef6ce720c121572f1f9"},
		{16383, "f0970fbfe2f1c5145fa6aa31833779803d5c53743a8443ed1395218f511834ba"},
		{16384, "b318758645c4467406c829a5f3da7cab00010fccccf4b7c314525cd85e2d0af8"},
		{16385, "12a6a6b0554e7f3eed485f668bfd3b37382a2beee5e7ed5594c4a91c4c70f4aa"},
		{32768, "8008de557073cab60f851191359ad9dc1afe9dc6152668ee01825c56ac5a754e"},
		{49152, "91823357fefc308b57bb85ebed1d1edeba3c355e804dc63fa98fcb82554b1566"},
		{180224, "4742cbae9485ce1b86ab359c1a84e203f819795d018b22a5c70c5c4577dd732e"},
		{212992, "760c549edfe95c734b1d6a9b846d81692ed3ca022b541442949a0e42fe570df2"},
	} {
		input := baoInput(test.inputLen)
		_, root := bao.EncodeBuf(input, group, false)
		if out := fmt.Sprintf("%x", root); out != test.exp {
			t.Errorf("output %v did not match test vector:\n\texpected: %v...\n\t     got: %v...", test.inputLen, test.exp[:10], out[:10])
		}
	}
}

func TestBaoStreaming(t *testing.T) {
	data := make([]byte, 1<<20)
	blake3.New(0, nil).XOF().Read(data)

	enc, root := bao.EncodeBuf(data, 0, false)
	if root != blake3.Sum256(data) {
		t.Fatal("bad root")
	}
	var buf bytes.Buffer
	if ok, err := bao.Decode(&buf, bytes.NewReader(enc), nil, 0, root); err != nil || !ok {
		t.Fatal("decode failed")
	} else if !bytes.Equal(buf.Bytes(), data) {
		t.Fatal("bad decode")
	}

	// corrupt root; nothing should be written to buf
	buf.Reset()
	if ok, err := bao.Decode(&buf, bytes.NewReader(enc), nil, 0, [32]byte{}); err != nil {
		t.Fatal("decode failed")
	} else if ok {
		t.Fatal("decode succeeded with bad root")
	} else if buf.Len() != 0 {
		t.Fatal("buf was written with bad root")
	}

	// corrupt a byte halfway through; buf should only be partially written
	buf.Reset()
	enc[len(enc)/2] ^= 1
	if ok, err := bao.Decode(&buf, bytes.NewReader(enc), nil, 0, root); err != nil {
		t.Fatal("decode failed")
	} else if ok {
		t.Fatal("decode succeeded with bad data")
	} else if !bytes.Equal(buf.Bytes(), data[:buf.Len()]) {
		t.Fatal("invalid data was written to buf")
	}
}

func TestBaoSlice(t *testing.T) {
	data := make([]byte, 1<<20)
	blake3.New(0, nil).XOF().Read(data)

	for _, test := range []struct {
		off, len uint64
	}{
		{0, uint64(len(data))},
		{0, 1024},
		{1024, 1024},
		{0, 10},
		{1020, 10},
		{1030, uint64(len(data) - 1030)},
	} {
		// combined encoding
		{
			enc, root := bao.EncodeBuf(data, 0, false)
			var buf bytes.Buffer
			if err := bao.ExtractSlice(&buf, bytes.NewReader(enc), nil, 0, test.off, test.len); err != nil {
				t.Error(err)
			} else if vdata, ok := bao.VerifySlice(buf.Bytes(), 0, test.off, test.len, root); !ok {
				t.Error("combined verify failed", test)
			} else if !bytes.Equal(vdata, data[test.off:][:test.len]) {
				t.Error("combined bad decode", test, vdata, data[test.off:][:test.len])
			}
		}
		// outboard encoding
		{
			enc, root := bao.EncodeBuf(data, 0, true)
			start, end := (test.off/1024)*1024, ((test.off+test.len+1024-1)/1024)*1024
			if end > uint64(len(data)) {
				end = uint64(len(data))
			}
			var buf bytes.Buffer
			if err := bao.ExtractSlice(&buf, bytes.NewReader(data[start:end]), bytes.NewReader(enc), 0, test.off, test.len); err != nil {
				t.Error(err)
			} else if vdata, ok := bao.VerifySlice(buf.Bytes(), 0, test.off, test.len, root); !ok {
				t.Error("outboard verify failed", test)
			} else if !bytes.Equal(vdata, data[test.off:][:test.len]) {
				t.Error("outboard bad decode", test, vdata, data[test.off:][:test.len])
			}
		}
	}
}

// sequential hides the Seek method of r, so that ExtractSlice reads the whole
// encoding.
type sequential struct{ io.Reader }

// noSeek has a Seek method that always fails, like os.Stdin.
type noSeek struct{ io.Reader }

func (noSeek) Seek(int64, int) (int64, error) { return 0, errors.New("illegal seek") }

// sliceGroups returns the chunk groups of data that ExtractSlice needs from an
// outboard encoding.
func sliceGroups(data []byte, groupSize, off, length uint64) []byte {
	var groups []byte
	for pos := uint64(0); pos < uint64(len(data)); pos += groupSize {
		end := min(pos+groupSize, uint64(len(data)))
		if pos < off+length && off < end {
			groups = append(groups, data[pos:end]...)
		}
	}
	return groups
}

func TestExtractSliceSeek(t *testing.T) {
	// extracting from a seekable encoding must produce the same slice, and
	// leave the encoding at the same position, as reading it sequentially
	r := rand.New(rand.NewSource(1))
	data := make([]byte, 300*1024+7)
	r.Read(data)
	for _, group := range []int{0, 2} {
		groupSize := uint64(1024 << group)
		for _, size := range []uint64{0, 1, 1023, 1024, 1025, 4096, 4097, 9*1024 + 1, 64 * 1024, uint64(len(data))} {
			data := data[:size]
			combined, _ := bao.EncodeBuf(data, group, false)
			outboard, _ := bao.EncodeBuf(data, group, true)
			var ranges [][2]uint64
			for _, off := range []uint64{0, 1, groupSize - 1, groupSize, groupSize + 1, size / 2, size - 1, size} {
				for _, length := range []uint64{0, 1, groupSize, 2*groupSize + 3, size - off} {
					ranges = append(ranges, [2]uint64{off, length})
				}
			}
			for i := 0; i < 20; i++ {
				off := uint64(r.Int63n(int64(size) + 1))
				ranges = append(ranges, [2]uint64{off, uint64(r.Int63n(int64(size-off) + 1))})
			}
			for _, rg := range ranges {
				off, length := rg[0], rg[1]
				if off > size || length > size-off {
					continue
				}
				groups := sliceGroups(data, groupSize, off, length)
				for _, enc := range []struct {
					name           string
					data, outboard []byte
				}{
					{"combined", combined, nil},
					{"outboard", groups, outboard},
				} {
					extract := func(wrap func(io.Reader) io.Reader) ([]byte, int, error) {
						var buf bytes.Buffer
						d, o := bytes.NewReader(enc.data), bytes.NewReader(enc.outboard)
						var err error
						if enc.outboard == nil {
							err = bao.ExtractSlice(&buf, wrap(d), nil, group, off, length)
						} else {
							err = bao.ExtractSlice(&buf, d, wrap(o), group, off, length)
						}
						return buf.Bytes(), d.Len() + o.Len(), err
					}
					want, wantLeft, err := extract(func(r io.Reader) io.Reader { return sequential{r} })
					if err != nil {
						t.Fatal(err)
					}
					for _, w := range []struct {
						name string
						wrap func(io.Reader) io.Reader
					}{
						{"seek", func(r io.Reader) io.Reader { return r }},
						{"failing seek", func(r io.Reader) io.Reader { return noSeek{r} }},
					} {
						got, left, err := extract(w.wrap)
						if err != nil || !bytes.Equal(got, want) || left != wantLeft {
							t.Errorf("%s %s: group %d, size %d, slice [%d, +%d): err %v, slice equal %v, %d bytes left (want %d)",
								enc.name, w.name, group, size, off, length, err, bytes.Equal(got, want), left, wantLeft)
						}
					}
				}
			}
		}
	}
}

func TestExtractSliceSeekTruncated(t *testing.T) {
	// a truncated encoding is still reported when the missing part is skipped
	data := make([]byte, 64*1024)
	combined, _ := bao.EncodeBuf(data, 0, false)
	outboard, _ := bao.EncodeBuf(data, 0, true)
	for _, cut := range []int{1, 64, 1024} {
		if err := bao.ExtractSlice(io.Discard, bytes.NewReader(combined[:len(combined)-cut]), nil, 0, 0, 1024); err == nil {
			t.Error("combined: no error for an encoding missing", cut, "bytes")
		}
		if err := bao.ExtractSlice(io.Discard, bytes.NewReader(data[:1024]), bytes.NewReader(outboard[:len(outboard)-cut]), 0, 0, 1024); err == nil {
			t.Error("outboard: no error for an encoding missing", cut, "bytes")
		}
	}
}

// countingReader counts the bytes read through it.
type countingReader struct {
	*bytes.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.n += n
	return n, err
}

func TestExtractSliceSeekSkips(t *testing.T) {
	// only the parents on the path to the slice are read: 8 bytes of header,
	// 64 per level (10 levels), and one byte to check the end of each skipped
	// subtree that has parents (all right siblings but the last, a leaf)
	data := make([]byte, 1<<20)
	outboard, _ := bao.EncodeBuf(data, 0, true)
	o := &countingReader{Reader: bytes.NewReader(outboard)}
	if err := bao.ExtractSlice(io.Discard, bytes.NewReader(data[:1024]), o, 0, 0, 1024); err != nil {
		t.Fatal(err)
	} else if want := 8 + 10*64 + 9; o.n != want {
		t.Errorf("read %d bytes of a %d-byte outboard, want %d", o.n, len(outboard), want)
	}
}

func BenchmarkExtractSlice(b *testing.B) {
	// a 1 KiB slice from the middle of a 16 MiB blob
	data := make([]byte, 16<<20)
	off := uint64(len(data) / 2)
	const length = 1024
	combined, _ := bao.EncodeBuf(data, 0, false)
	outboard, _ := bao.EncodeBuf(data, 0, true)
	file := func(b *testing.B, enc []byte) *os.File {
		f, err := os.CreateTemp(b.TempDir(), "bao")
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { f.Close() })
		if _, err := f.Write(enc); err != nil {
			b.Fatal(err)
		}
		return f
	}
	b.Run("outboard/bytes", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			bao.ExtractSlice(io.Discard, bytes.NewReader(data[off:][:length]), bytes.NewReader(outboard), 0, off, length)
		}
	})
	b.Run("outboard/file", func(b *testing.B) {
		b.ReportAllocs()
		f := file(b, outboard)
		for i := 0; i < b.N; i++ {
			f.Seek(0, io.SeekStart)
			bao.ExtractSlice(io.Discard, bytes.NewReader(data[off:][:length]), f, 0, off, length)
		}
	})
	b.Run("combined/file", func(b *testing.B) {
		b.ReportAllocs()
		f := file(b, combined)
		for i := 0; i < b.N; i++ {
			f.Seek(0, io.SeekStart)
			bao.ExtractSlice(io.Discard, f, nil, 0, off, length)
		}
	})
}
