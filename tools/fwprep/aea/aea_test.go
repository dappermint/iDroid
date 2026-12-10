// SPDX-License-Identifier: MIT

package aea

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
)

func TestGetPrivateKeyFallsBackToIPv4AfterReset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("pem-key-data"))
	}))
	defer srv.Close()

	oldDial, oldDelay := fcsDialContext, fcsRetryDelay
	t.Cleanup(func() {
		fcsDialContext = oldDial
		fcsRetryDelay = oldDelay
	})
	fcsRetryDelay = 0

	var seen []string
	base := &net.Dialer{}
	fcsDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		seen = append(seen, network)
		if network == "tcp" {
			// Simulate a TCP connection that succeeds then drops/resets on read,
			// which Go's Happy Eyeballs does not fall back from.
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		}
		return base.DialContext(ctx, network, addr)
	}

	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(srv.URL)}
	got, err := md.GetPrivateKey(nil)
	if err != nil {
		t.Fatalf("GetPrivateKey failed: %v", err)
	}
	if !bytes.Equal(got[srv.URL], []byte("pem-key-data")) {
		t.Fatalf("unexpected key: %q", got[srv.URL])
	}
	if !slices.Equal(seen, []string{"tcp", "tcp4"}) {
		t.Fatalf("dial order = %v, want [tcp tcp4]", seen)
	}
}

func TestGetPrivateKeyRetriesDualStackOnIPv6OnlyTransientFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ipv6-only-key"))
	}))
	defer srv.Close()

	oldDial, oldDelay := fcsDialContext, fcsRetryDelay
	t.Cleanup(func() {
		fcsDialContext = oldDial
		fcsRetryDelay = oldDelay
	})
	fcsRetryDelay = 0

	var seen []string
	var calls int
	base := &net.Dialer{}
	fcsDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		seen = append(seen, network)
		if calls == 1 {
			return nil, errors.New("temporary reset")
		}
		if network == "tcp4" {
			return nil, errors.New("network is unreachable")
		}
		return base.DialContext(ctx, network, addr)
	}

	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(srv.URL)}
	got, err := md.GetPrivateKey(nil)
	if err != nil {
		t.Fatalf("GetPrivateKey failed: %v", err)
	}
	if !bytes.Equal(got[srv.URL], []byte("ipv6-only-key")) {
		t.Fatalf("unexpected key: %q", got[srv.URL])
	}
	if !slices.Equal(seen, []string{"tcp", "tcp4", "tcp"}) {
		t.Fatalf("dial order = %v, want [tcp tcp4 tcp]", seen)
	}
}

func TestGetPrivateKeyDoesNotRetryOn404(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	oldDelay := fcsRetryDelay
	t.Cleanup(func() { fcsRetryDelay = oldDelay })
	fcsRetryDelay = 0

	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(srv.URL)}
	if _, err := md.GetPrivateKey(nil); err == nil {
		t.Fatal("expected error for 404")
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
}

func TestGetPrivateKeyRetriesOn5xx(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("recovered-key"))
	}))
	defer srv.Close()

	oldDelay := fcsRetryDelay
	t.Cleanup(func() { fcsRetryDelay = oldDelay })
	fcsRetryDelay = 0

	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(srv.URL)}
	got, err := md.GetPrivateKey(nil)
	if err != nil {
		t.Fatalf("GetPrivateKey failed: %v", err)
	}
	if !bytes.Equal(got[srv.URL], []byte("recovered-key")) {
		t.Fatalf("unexpected key: %q", got[srv.URL])
	}
	if hits.Load() != 2 {
		t.Fatalf("hits = %d, want 2", hits.Load())
	}
}
