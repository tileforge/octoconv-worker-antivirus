package antivirus

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestVerdicts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, body, verdict, reason string }{
		{name: "clean", body: "stream: OK", verdict: Clean},
		{name: "detected", body: "stream: Test.Signature FOUND", verdict: Detected},
		{name: "encrypted", body: "stream: Heuristics.Encrypted.Zip FOUND", verdict: Incomplete, reason: "encrypted"},
		{name: "limit", body: "stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND", verdict: Incomplete, reason: "scan_limit"},
		{name: "oversize", body: "INSTREAM size limit exceeded. ERROR", verdict: Incomplete, reason: "size_limit"},
		{name: "truncated", body: "stream: O", verdict: Error, reason: "invalid_response"},
		{name: "unexpected target", body: "other: OK", verdict: Error, reason: "invalid_response"},
		{name: "unknown", body: "UNKNOWN COMMAND", verdict: Error, reason: "invalid_response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := classify(tc.body)
			if report.Verdict != tc.verdict || report.Reason != tc.reason {
				t.Fatalf("%+v", report)
			}
		})
	}
}

func daemon(t *testing.T, version func() string, scan func([]byte) string) *Scanner {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "c")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { l.Close(); <-done })
	go func() {
		defer close(done)
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(time.Second))
				r := bufio.NewReader(conn)
				cmd, _ := r.ReadString(0)
				switch cmd {
				case "zVERSION\x00":
					fmt.Fprint(conn, version(), "\x00")
				case "zINSTREAM\x00":
					var b bytes.Buffer
					for {
						var n uint32
						if binary.Read(r, binary.BigEndian, &n) != nil || n > 32<<10 {
							return
						}
						if n == 0 {
							break
						}
						if _, err := io.CopyN(&b, r, int64(n)); err != nil {
							return
						}
					}
					fmt.Fprint(conn, scan(b.Bytes()), "\x00")
				}
			}()
		}
	}()
	return New(sock)
}

func TestCacheScope(t *testing.T) {
	t.Parallel()
	var scans, db atomic.Int32
	db.Store(42)
	updated := time.Now().UTC().Format(time.ANSIC)
	s := daemon(t, func() string { return fmt.Sprintf("ClamAV 1.4.6/%d/%s", db.Load(), updated) }, func(v []byte) string {
		scans.Add(1)
		if !bytes.Equal(v, bytes.Repeat([]byte("A"), 65543)) {
			return "stream: test FOUND"
		}
		return "stream: OK"
	})
	data := bytes.Repeat([]byte("A"), 65543)
	in := Input{Client: uuid.New(), Policy: "required", File: bytes.NewReader(data), Size: int64(len(data))}
	check := func(cached bool, want string) {
		t.Helper()
		result := s.Scan(t.Context(), in)
		if result.Verdict != want || result.Cached != cached {
			t.Fatalf("%+v", result)
		}
	}
	check(false, Clean)
	check(true, Clean)
	in.Client = uuid.New()
	check(false, Clean)
	in.Policy = "optional"
	check(false, Clean)
	db.Add(1)
	check(false, Clean)
	data[2] = 'B'
	check(false, Detected)
	check(false, Detected)
	if scans.Load() != 6 {
		t.Fatalf("scans %d", scans.Load())
	}
}

func TestScannerFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		version string
		want    string
	}{
		{name: "stale", version: "ClamAV 1.4.6/42/Mon Jan  2 15:04:05 2006", want: Incomplete},
		{name: "missing database", version: "ClamAV 1.4.6", want: Error},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := daemon(t, func() string { return tc.version }, func([]byte) string { return "stream: OK" })
			in := Input{Client: uuid.New(), File: bytes.NewReader([]byte("a")), Size: 1}
			if got := s.Scan(t.Context(), in); got.Verdict != tc.want {
				t.Fatalf("%+v", got)
			}
			if got := New("/missing.sock").Scan(t.Context(), in); got.Verdict != Error {
				t.Fatal("unavailable")
			}
			canceled, stop := context.WithCancel(t.Context())
			stop()
			if got := s.Scan(canceled, in); got.Verdict != Error {
				t.Fatal("canceled")
			}
			in.Size = MaxBytes + 1
			if got := s.Scan(t.Context(), in); got.Verdict != Incomplete {
				t.Fatal("limit")
			}
		})
	}
}
