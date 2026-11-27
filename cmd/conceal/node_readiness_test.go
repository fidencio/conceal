// Copyright (c) 2026 Conceal contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
)

func TestReadinessGatePatch(t *testing.T) {
	label := "katacontainers.io/conceal-a-ready"
	cases := []struct {
		name, document              string
		ready, wantReady, wantPatch bool
	}{
		{"opens ready node", `{"metadata":{"resourceVersion":"12","labels":{"other":"keep"}},"status":{"conditions":[{"type":"Ready","status":"True"}]}}`, true, true, true},
		{"unready node stays closed", `{"metadata":{"resourceVersion":"12","labels":{"other":"keep"}}}`, true, false, false},
		{"removes stale gate", `{"metadata":{"resourceVersion":"12","labels":{"katacontainers.io/conceal-a-ready":"true","other":"keep"}}}`, false, false, true},
		{"already ready", `{"metadata":{"resourceVersion":"12","labels":{"katacontainers.io/conceal-a-ready":"true"}},"status":{"conditions":[{"type":"Ready","status":"True"}]}}`, true, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			patch, ready, err := readinessPatch([]byte(tc.document), label, tc.ready)
			if err != nil || ready != tc.wantReady || (patch != nil) != tc.wantPatch {
				t.Fatalf("patch=%s ready=%v err=%v", patch, ready, err)
			}
			if patch != nil {
				var operations []map[string]any
				if err := json.Unmarshal(patch, &operations); err != nil {
					t.Fatal(err)
				}
				if operations[0]["op"] != "test" || operations[0]["path"] != "/metadata/resourceVersion" || operations[1]["path"] != "/metadata/labels/katacontainers.io~1conceal-a-ready" {
					t.Fatalf("unsafe patch %s", patch)
				}
			}
		})
	}
}

type readinessAuthority struct {
	denied bool
	calls  int
}

func (a *readinessAuthority) authorize(context.Context) error {
	a.calls++
	if a.denied {
		return errors.New("expired")
	}
	return nil
}
func (*readinessAuthority) sign(context.Context, layerDescriptor) ([]byte, error) {
	return nil, errors.New("unused")
}
func (*readinessAuthority) certificate(context.Context) (*tls.Certificate, error) {
	return nil, errors.New("unused")
}

func TestWorkerReadinessRequiresCurrentAuthorization(t *testing.T) {
	authority := &readinessAuthority{}
	w := &worker{authority: authority}
	for _, code := range []int{204, 503, 204} {
		authority.denied = code == 503
		response := httptest.NewRecorder()
		w.ServeHTTP(response, httptest.NewRequest("GET", "https://worker/readyz", nil))
		if response.Code != code {
			t.Fatalf("got %d want %d", response.Code, code)
		}
	}
	if authority.calls != 3 {
		t.Fatal("readiness reused authorization")
	}
	w.authority = nil
	response := httptest.NewRecorder()
	w.ServeHTTP(response, httptest.NewRequest("GET", "https://worker/readyz", nil))
	if response.Code != 503 {
		t.Fatal("fixture worker opened production gate")
	}
}
