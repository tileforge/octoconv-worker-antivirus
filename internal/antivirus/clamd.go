// Package antivirus streams immutable uploads to a local clamd over a Unix socket.
package antivirus

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const MaxBytes int64 = 100 << 20

type version struct {
	Engine   string    `json:"engine_version"`
	Database int       `json:"database_version"`
	Updated  time.Time `json:"database_updated_at"`
}

func (s *Scanner) request(ctx context.Context, command string, reader io.Reader) (string, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", s.path)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return "", err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := io.WriteString(conn, "z"+command+"\x00"); err != nil {
		return "", err
	}
	if reader != nil {
		if err := stream(conn, reader); err != nil {
			return "", err
		}
	}
	// One nul-terminated response, never unbounded daemon output.
	data, err := bufio.NewReaderSize(conn, 1024).ReadSlice(0)
	if err != nil {
		return "", err
	}
	return string(data[:len(data)-1]), nil
}

func stream(w io.Writer, r io.Reader) error {
	out := bufio.NewWriterSize(w, 64<<10)
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if e := binary.Write(out, binary.BigEndian, uint32(n)); e != nil {
				return e
			}
			if _, e := out.Write(buf[:n]); e != nil {
				return e
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	if err := binary.Write(out, binary.BigEndian, uint32(0)); err != nil {
		return err
	}
	return out.Flush()
}

var engineVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}([a-zA-Z0-9_-]+)?$`)

func (s *Scanner) version(ctx context.Context) (version, error) {
	text, err := s.request(ctx, "VERSION", nil)
	if err != nil {
		return version{}, err
	}
	text, ok := strings.CutPrefix(text, "ClamAV ")
	parts := strings.Split(text, "/")
	if !ok || len(parts) != 3 || !engineVersion.MatchString(parts[0]) {
		return version{}, errors.New("invalid clamd version")
	}
	id, err := strconv.Atoi(parts[1])
	if err != nil || id < 1 {
		return version{}, errors.New("unknown database")
	}
	updated, err := time.Parse(time.ANSIC, parts[2])
	if err != nil {
		return version{}, fmt.Errorf("database timestamp: %w", err)
	}
	return version{Engine: parts[0], Database: id, Updated: updated}, nil
}

var signature = regexp.MustCompile(`^[A-Za-z0-9_.:+-]{1,160}$`)

func classify(reply string) Report {
	switch reply {
	case "stream: OK":
		return Report{Verdict: Clean}
	case "INSTREAM size limit exceeded. ERROR", "INSTREAM size limit exceeded ERROR":
		return Report{Verdict: Incomplete, Reason: "size_limit"}
	}
	body, ok := strings.CutPrefix(reply, "stream: ")
	name, found := strings.CutSuffix(body, " FOUND")
	if !ok || !found || name == "" {
		return Report{Verdict: Error, Reason: "invalid_response"}
	}
	switch {
	case strings.HasPrefix(name, "Heuristics.Limits.Exceeded"):
		return Report{Verdict: Incomplete, Reason: "scan_limit"}
	case strings.HasPrefix(name, "Heuristics.Encrypted"):
		return Report{Verdict: Incomplete, Reason: "encrypted"}
	}
	report := Report{Verdict: Detected}
	if signature.MatchString(name) {
		report.Signature = name
	}
	return report
}
