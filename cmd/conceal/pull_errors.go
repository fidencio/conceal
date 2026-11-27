// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"syscall"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type pullIssue string

const (
	invalidPull      pullIssue = "invalid-pull"
	deniedPull       pullIssue = "access-denied"
	publisherCheck   pullIssue = "publisher-check"
	registryAccess   pullIssue = "registry-access"
	registryMetadata pullIssue = "registry-metadata"
	layerInput       pullIssue = "layer-input"
	layerConversion  pullIssue = "layer-conversion"
	layerIntegrity   pullIssue = "layer-integrity"
	layerSealing     pullIssue = "layer-sealing"
	layerSigning     pullIssue = "layer-signing"
	layerRecovery    pullIssue = "layer-recovery"
	scratchSpace     pullIssue = "scratch-space"
	scratchIO        pullIssue = "scratch-io"
	workerBusy       pullIssue = "worker-busy"
	workerOffline    pullIssue = "worker-unavailable"
	workerProtocol   pullIssue = "worker-protocol"
	resolutionFailed pullIssue = "resolution-failed"
	stagingFailed    pullIssue = "staging-failed"
	registration     pullIssue = "registration-failed"
)

type pullDiagnostic struct {
	message string
	http    int
	grpc    codes.Code
}

// These strings are safe to send to kubelet. Never use a remote response body
// or a wrapped cause as diagnostic text.
var pullDiagnostics = map[pullIssue]pullDiagnostic{
	invalidPull:      {"invalid image pull request", http.StatusBadRequest, codes.InvalidArgument},
	deniedPull:       {"worker access policy denied the request", http.StatusForbidden, codes.PermissionDenied},
	publisherCheck:   {"source publisher verification failed", http.StatusForbidden, codes.PermissionDenied},
	registryAccess:   {"could not read registry credentials", http.StatusBadGateway, codes.Unavailable},
	registryMetadata: {"could not fetch or verify registry image metadata", http.StatusBadGateway, codes.Unavailable},
	layerInput:       {"could not download or verify the source layer", http.StatusBadGateway, codes.FailedPrecondition},
	layerConversion:  {"could not convert the verified layer to EROFS", http.StatusBadGateway, codes.Internal},
	layerIntegrity:   {"could not generate the layer integrity tree", http.StatusBadGateway, codes.Internal},
	layerSealing:     {"could not obtain a layer key or encrypt the layer", http.StatusBadGateway, codes.FailedPrecondition},
	layerSigning:     {"could not sign the prepared layer", http.StatusInternalServerError, codes.Internal},
	layerRecovery:    {"could not verify or create the layer recovery record", http.StatusInternalServerError, codes.FailedPrecondition},
	scratchSpace:     {"preparation scratch or node cache is out of space", http.StatusInsufficientStorage, codes.ResourceExhausted},
	scratchIO:        {"could not read or write preparation scratch", http.StatusInternalServerError, codes.Internal},
	workerBusy:       {"preparation worker is busy", http.StatusServiceUnavailable, codes.Unavailable},
	workerOffline:    {"could not connect to the preparation worker", http.StatusServiceUnavailable, codes.Unavailable},
	workerProtocol:   {"preparation worker returned an invalid response", http.StatusBadGateway, codes.FailedPrecondition},
	resolutionFailed: {"could not resolve the image through the preparation worker", http.StatusBadGateway, codes.FailedPrecondition},
	stagingFailed:    {"could not stage or verify the confidential layer", http.StatusBadGateway, codes.FailedPrecondition},
	registration:     {"could not register the prepared image in containerd", http.StatusInternalServerError, codes.FailedPrecondition},
}

func (reason pullIssue) Error() string { return pullDiagnostics[reason].message }

const pullErrorHeader = "Conceal-Error"

func diagnosePull(err error, fallback pullIssue) pullIssue {
	switch {
	case errors.Is(err, errWorkerAccessDenied), errors.Is(err, errWorkerRevoked):
		return deniedPull
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return scratchSpace
	}
	var reason pullIssue
	if errors.As(err, &reason) {
		return reason
	}
	return fallback
}

func writePullError(w http.ResponseWriter, reason pullIssue) {
	d := pullDiagnostics[reason]
	w.Header().Set(pullErrorHeader, string(reason))
	http.Error(w, d.message, d.http)
}

func workerResponseError(resp *http.Response, fallback pullIssue) error {
	reason := pullIssue(resp.Header.Get(pullErrorHeader))
	if d, ok := pullDiagnostics[reason]; ok && d.http == resp.StatusCode {
		return reason
	}
	switch resp.StatusCode {
	case http.StatusBadRequest:
		return invalidPull
	case http.StatusUnauthorized, http.StatusForbidden:
		return deniedPull
	case http.StatusServiceUnavailable:
		return workerBusy
	case http.StatusInsufficientStorage:
		return scratchSpace
	default:
		return fallback
	}
}

type layerStageError struct {
	index int
	cause error
}

func (e layerStageError) Error() string { return fmt.Sprintf("stage layer %d: %v", e.index, e.cause) }
func (e layerStageError) Unwrap() error { return e.cause }

func criPullError(err error, fallback pullIssue) error {
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "image pull canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "image pull timed out")
	}
	var layer layerStageError
	if errors.As(err, &layer) {
		d := pullDiagnostics[diagnosePull(err, stagingFailed)]
		return status.Errorf(d.grpc, "stage layer %d: %s", layer.index, d.message)
	}
	d := pullDiagnostics[diagnosePull(err, fallback)]
	return status.Error(d.grpc, d.message)
}
