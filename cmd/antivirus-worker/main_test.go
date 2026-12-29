package main

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"testing"

	"github.com/google/uuid"
)

func TestScanManifest(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../schema/manifest-antivirus.json")
	if err != nil || !validManifest(raw) {
		t.Fatal("missing manifest", err)
	}
	if validManifest([]byte(`{"capabilities":[{"id":"octoconv.convert.document","version":1}]}`)) {
		t.Fatal("accepted another worker manifest")
	}
}
func TestWrongSourceRejected(t *testing.T) {
	t.Parallel()
	params := parameters{Scope: uuid.New(), Policy: "required", Digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseParameters(raw); !ok {
		t.Fatal("valid metadata refused")
	}
	if _, err := makeReport(context.Background(), nil, params, []byte("different")); err == nil {
		t.Fatal("changed bytes accepted")
	}
	params.Policy = "disabled"
	raw, err = json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseParameters(raw); ok {
		t.Fatal("disabled policy accepted")
	}
}
func TestPrivateLinksRequireTLS(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"http://files/scan", "file:///tmp/a", "/tmp/a"} {
		if _, err := requireHTTPS(raw); err == nil {
			t.Fatalf("bad link %q", raw)
		}
	}
	u, _ := url.Parse("https://core:8443")
	if _, err := requireHTTPS(u.String()); err != nil {
		t.Fatal(err)
	}
}
