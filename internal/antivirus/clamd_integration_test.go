//go:build integration

package antivirus

import (
	"archive/zip"
	"bytes"
	"os"
	"testing"

	"github.com/google/uuid"
)

// Run only against a disposable daemon with the deployment's clamd.conf.
func TestClamdLive(t *testing.T) {
	path := os.Getenv("TEST_CLAMD_SOCKET")
	if path == "" {
		t.Skip("set TEST_CLAMD_SOCKET for a local test daemon")
	}
	scanner := New(path)
	client := uuid.New()
	clean := bytes.Repeat([]byte("Test document\n"), 100)
	// The harmless EICAR scanner test string is assembled only in memory.
	marker := bytes.Join([][]byte{[]byte("X5O!P%@AP[4\\PZX54(P^)7CC)7}"), []byte("$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"), []byte("$H+H*")}, nil)
	archive := func(src []byte) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		f, err := w.Create("document.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(src); err != nil {
			t.Fatal(err)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	deep := clean
	for range 20 {
		deep = archive(deep)
	}
	for _, tc := range []struct {
		name string
		src  []byte
		want string
	}{
		{name: "plain", src: clean, want: Clean},
		{name: "safe test marker", src: marker, want: Detected},
		{name: "zip", src: archive(marker), want: Detected},
		{name: "deep", src: deep, want: Incomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := scanner.Scan(t.Context(), Input{Client: client, Policy: "required", File: bytes.NewReader(tc.src), Size: int64(len(tc.src))})
			if got.Verdict != tc.want {
				t.Fatalf("wanted %s, got %+v", tc.want, got)
			}
			t.Logf("%s %s in %d ms", got.Verdict, got.Reason, got.Duration)
		})
	}
}
