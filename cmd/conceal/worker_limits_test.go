// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestWorkerSaturation(t *testing.T) {
	w := &worker{
		preparationQueue: make(chan struct{}, 1),
		resolveSlots:     make(chan struct{}, 1),
	}
	w.preparationQueue <- struct{}{}
	w.resolveSlots <- struct{}{}
	for _, path := range []string{"/", "/resolve"} {
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}")))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s admitted work while full: HTTP %d", path, rec.Code)
		}
	}
}

func TestLayerTransferStall(t *testing.T) {
	completion := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		writer := idleResponseWriter{ResponseWriter: resp, idle: 100 * time.Millisecond}
		block := make([]byte, 64<<10)
		for range 1024 {
			if _, err := writer.Write(block); err != nil {
				completion <- err
				return
			}
		}
		completion <- errors.New("response unexpectedly completed")
	}))
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.(*net.TCPConn).SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-completion:
		if !os.IsTimeout(err) {
			t.Fatalf("expected an idle write timeout, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stalled layer response did not time out")
	}
}
