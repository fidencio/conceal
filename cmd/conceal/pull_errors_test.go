// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPullDiagnosticsRedactDetails(t *testing.T) {
	const private = "https://user:password@registry.example/private/image"
	for _, tc := range []struct {
		name string
		err  error
		code codes.Code
		want string
	}{
		{"publisher", fmt.Errorf("%w: %s", publisherCheck, private), codes.PermissionDenied, "source publisher verification failed"},
		{"scratch", &os.PathError{Op: "write", Path: private, Err: syscall.ENOSPC}, codes.ResourceExhausted, "out of space"},
		{"transport", fmt.Errorf("%w: %s", workerOffline, private), codes.Unavailable, "could not connect"},
		{"timeout", fmt.Errorf("%w: %s", context.DeadlineExceeded, private), codes.DeadlineExceeded, "image pull timed out"},
		{"unknown", fmt.Errorf("failed to read %s", private), codes.FailedPrecondition, "could not stage or verify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := status.Convert(criPullError(layerStageError{index: 4, cause: tc.err}, resolutionFailed))
			if got.Code() != tc.code || !strings.Contains(got.Message(), tc.want) || strings.Contains(got.Message(), private) {
				t.Fatalf("got %s, want safe %s message containing %q", got, tc.code, tc.want)
			}
			if tc.code != codes.DeadlineExceeded && !strings.HasPrefix(got.Message(), "stage layer 4:") {
				t.Fatal("layer index was lost")
			}
		})
	}
}

func TestWorkerErrorProtocol(t *testing.T) {
	w := httptest.NewRecorder()
	writePullError(w, layerConversion)
	resp := w.Result()
	defer resp.Body.Close()
	if err := workerResponseError(resp, stagingFailed); err != layerConversion {
		t.Fatalf("recognized worker reason was lost: %v", err)
	}

	for _, h := range []string{"Bearer sensitive-token", string(deniedPull)} {
		resp.Header.Set(pullErrorHeader, h)
		if err := workerResponseError(resp, stagingFailed); err != stagingFailed {
			t.Fatalf("unexpected worker header affected diagnostic: %v", err)
		}
	}
	resp.Header.Del(pullErrorHeader)
	resp.StatusCode = http.StatusForbidden
	if err := workerResponseError(resp, stagingFailed); err != deniedPull {
		t.Fatalf("legacy worker status was lost: %v", err)
	}
}
