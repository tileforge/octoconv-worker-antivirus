package main

import (
	"context"
	"testing"
)

func TestHeartbeatStopsRegistration(t *testing.T) {
	t.Parallel()
	client := &protocolClient{term: make(chan struct{})}
	client.applyHeartbeat(controlJSON{Terminate: true})
	if client.setActive(&liveAttempt{}) {
		t.Fatal("registered after termination")
	}
}

func TestSessionCloseDuringRegistration(t *testing.T) {
	t.Parallel()
	for range 128 {
		client := &protocolClient{term: make(chan struct{})}
		ctx, cancel := context.WithCancelCause(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); client.noteSessionClosed() }()
		registered := client.setActive(&liveAttempt{parent: t.Context(), flag: &stopFlag{}, cancel: cancel})
		<-done
		if registered && context.Cause(ctx) != errSessionClosed {
			t.Fatal("session close missed active attempt")
		}
		cancel(context.Canceled)
	}
}
