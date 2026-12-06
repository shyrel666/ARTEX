package traffic

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestBlobRange_LengthOverflow(t *testing.T) {
	dir := t.TempDir()
	content := []byte("0123456789")
	sum := sha256.Sum256(content)
	hash := hex.EncodeToString(sum[:])
	blobFile := filepath.Join(dir, "_blobs", "sha256", hash[:2], hash[2:4], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(blobFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobFile, content, 0o600); err != nil {
		t.Fatal(err)
	}
	tr := &Traffic{dir: dir}

	cases := []struct {
		name           string
		offset, length int64
		want           string
	}{
		{"zero length means rest", 2, 0, "23456789"},
		{"negative length means rest", 2, -1, "23456789"},
		{"exact rest", 2, 8, "23456789"},
		{"past end", 2, 100, "23456789"},
		{"offset at end", 10, 4, ""},
		{"offset past end", 11, 4, ""},
		{"negative offset", -3, 4, "0123"},
		{"int64 overflow length", 1, math.MaxInt64, "123456789"},
		{"int64 max offset and length", 5, math.MaxInt64 - 2, "56789"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data, total, err := tr.BlobRange(hash, tc.offset, tc.length)
			if err != nil {
				t.Fatalf("BlobRange(%d, %d) err = %v", tc.offset, tc.length, err)
			}
			if total != int64(len(content)) {
				t.Fatalf("total = %d, want %d", total, len(content))
			}
			if string(data) != tc.want {
				t.Fatalf("data = %q, want %q", string(data), tc.want)
			}
		})
	}
}
