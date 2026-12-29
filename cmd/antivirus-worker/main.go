// The worker has no direct store credentials. Core provides short-lived
// HTTPS links for exactly one input and one JSON result per assignment.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/google/uuid"
	"github.com/tileforge/octoconv-worker-antivirus/internal/antivirus"
)

type parameters struct {
	Scope  uuid.UUID `json:"scope"`
	Policy string    `json:"policy"`
	Digest string    `json:"digest"`
}

func parseParameters(raw []byte) (parameters, bool) {
	var p parameters
	if json.Unmarshal(raw, &p) != nil || p.Scope == uuid.Nil {
		return p, false
	}
	_, err := hex.DecodeString(p.Digest)
	return p, err == nil && len(p.Digest) == 64 && (p.Policy == "required" || p.Policy == "optional")
}

func makeReport(ctx context.Context, scanner *antivirus.Scanner, params parameters, body []byte) ([]byte, error) {
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != params.Digest {
		return nil, errors.New("source digest mismatch")
	}
	input := antivirus.Input{Client: params.Scope, Policy: params.Policy, File: bytes.NewReader(body), Size: int64(len(body))}
	report := scanner.Scan(ctx, input)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return json.Marshal(struct {
		antivirus.Report
		Digest string `json:"digest"`
	}{Report: report, Digest: params.Digest})
}

func main() {
	if os.Getenv("DATABASE_URL") != "" || os.Getenv("REDIS_ADDR") != "" {
		log.Fatal("direct stores are not supported")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	dial, err := loadProtocolDial()
	if err != nil {
		log.Fatal(err)
	}
	if err := runProtocol(ctx, dial); err != nil {
		log.Fatal("antivirus protocol stopped")
	}
}
