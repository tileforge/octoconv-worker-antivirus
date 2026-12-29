package antivirus

import (
	"context"
	"crypto/sha256"
	"io"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	Clean      = "no_detection"
	Detected   = "detected"
	Incomplete = "incomplete"
	Error      = "error"
	MaxAge     = 72 * time.Hour
)

type Report struct {
	Verdict         string     `json:"verdict"`
	Reason          string     `json:"reason,omitempty"`
	Signature       string     `json:"signature,omitempty"`
	Engine          string     `json:"engine"`
	EngineVersion   string     `json:"engine_version,omitempty"`
	DatabaseVersion int        `json:"database_version,omitempty"`
	Updated         *time.Time `json:"database_updated_at,omitempty"`
	Checked         time.Time  `json:"checked_at"`
	Duration        int64      `json:"duration_ms"`
	Cached          bool       `json:"cached"`
}

type key struct {
	client  uuid.UUID
	policy  string
	version version
	digest  [sha256.Size]byte
}

type Scanner struct {
	path  string
	slots chan struct{}
	mu    sync.Mutex
	cache map[key]time.Time
}

func New(path string) *Scanner {
	if !filepath.IsAbs(path) {
		return nil
	}
	return &Scanner{path: path, slots: make(chan struct{}, 2), cache: make(map[key]time.Time)}
}

// Only cache completed negative detections. Recheck the live database version
// on every access, including hits. Expire entries after 5 minutes.
func (s *Scanner) cached(k key, now time.Time, insert bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if insert {
		if len(s.cache) >= 512 {
			clear(s.cache)
		}
		s.cache[k] = now.Add(5 * time.Minute)
		return false
	}
	return s.cache[k].After(now)
}

type Input struct {
	Client uuid.UUID
	Policy string
	File   io.ReaderAt
	Size   int64
}

func (s *Scanner) Scan(parent context.Context, in Input) (out Report) {
	start := time.Now()
	defer func() {
		out.Checked = start.UTC()
		out.Duration = time.Since(start).Milliseconds()
		out.Engine = "clamav"
	}()
	if in.Size <= 0 {
		return Report{Verdict: Incomplete, Reason: "empty_file"}
	}
	if in.Size > MaxBytes {
		return Report{Verdict: Incomplete, Reason: "size_limit"}
	}
	if s == nil {
		return Report{Verdict: Error, Reason: "unavailable"}
	}
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return Report{Verdict: Error, Reason: "busy"}
	}
	v, err := s.version(ctx)
	if err != nil {
		return unavailable(ctx)
	}
	defer func() {
		out.EngineVersion = v.Engine
		out.DatabaseVersion = v.Database
		out.Updated = &v.Updated
	}()
	if age := time.Since(v.Updated); age > MaxAge || age < -5*time.Minute {
		return Report{Verdict: Incomplete, Reason: "stale_database"}
	}
	h := sha256.New()
	if _, err := io.CopyN(h, io.NewSectionReader(in.File, 0, in.Size), in.Size); err != nil {
		return Report{Verdict: Error, Reason: "read_failed"}
	}
	k := key{client: in.Client, policy: in.Policy, version: v}
	h.Sum(k.digest[:0])
	if ctx.Err() != nil {
		return unavailable(ctx)
	}
	if s.cached(k, start, false) {
		return Report{Verdict: Clean, Cached: true}
	}
	// Verify a complete stream, including its digest, before accepting OK.
	h.Reset()
	limited := &io.LimitedReader{R: io.NewSectionReader(in.File, 0, in.Size), N: in.Size}
	reply, err := s.request(ctx, "INSTREAM", io.TeeReader(limited, h))
	if err != nil || ctx.Err() != nil {
		return unavailable(ctx)
	}
	if limited.N != 0 || [sha256.Size]byte(h.Sum(nil)) != k.digest {
		return Report{Verdict: Error, Reason: "read_failed"}
	}
	result := classify(reply)
	if result.Verdict == Clean {
		after, err := s.version(ctx)
		if err != nil || ctx.Err() != nil {
			return unavailable(ctx)
		}
		if after != v {
			return Report{Verdict: Incomplete, Reason: "database_changed"}
		}
		s.cached(k, start, true)
	}
	return result
}

func unavailable(ctx context.Context) Report {
	if ctx.Err() != nil {
		return Report{Verdict: Error, Reason: "timeout"}
	}
	return Report{Verdict: Error, Reason: "unavailable"}
}
