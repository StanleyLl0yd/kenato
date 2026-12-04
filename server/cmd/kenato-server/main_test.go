package main

import (
	"path/filepath"
	"testing"
)

func TestListenAddressDefaultsToLoopback(t *testing.T) {
	t.Setenv("KENATO_LISTEN_ADDR", "")
	if got := listenAddress(); got != defaultListenAddress {
		t.Fatalf("listenAddress() = %q, want %q", got, defaultListenAddress)
	}
}

func TestListenAddressUsesExplicitOverride(t *testing.T) {
	const address = "0.0.0.0:9090"
	t.Setenv("KENATO_LISTEN_ADDR", address)
	if got := listenAddress(); got != address {
		t.Fatalf("listenAddress() = %q, want %q", got, address)
	}
}

func TestRunReturnsFailureWhenListenerCannotStart(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("KENATO_LISTEN_ADDR", "127.0.0.1:-1")
	t.Setenv("KENATO_DB_PATH", filepath.Join(directory, "contacts.db"))
	t.Setenv("KENATO_MAILBOX_DB_PATH", filepath.Join(directory, "mailbox.db"))
	if got := run(); got != 1 {
		t.Fatalf("run() = %d, want failure exit code 1", got)
	}
}
