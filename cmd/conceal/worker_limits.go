// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"net/http"
	"time"
)

const (
	defaultPreparationConcurrency = 3
	defaultLayerLimit             = int64(220) << 30
	maxRegistryMetadata           = 4 << 20
	maxResolutionMetadata         = 5 << 20
	maxResolutionResponse         = 8 << 20
	resolveTimeout                = 45 * time.Second
	preparationQueueTimeout       = 30 * time.Second
	transferIdleTimeout           = 30 * time.Second
)

func (w *worker) layerLimit() int64 {
	if w.maxLayerBytes <= 0 {
		return defaultLayerLimit
	}
	return w.maxLayerBytes
}

// Bound each blocked write while allowing a large response to keep making progress.
type idleResponseWriter struct {
	http.ResponseWriter
	idle time.Duration
}

func (w idleResponseWriter) Write(body []byte) (int, error) {
	controller := http.NewResponseController(w.ResponseWriter)
	err := controller.SetWriteDeadline(time.Now().Add(w.idle))
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, err
	}
	return w.ResponseWriter.Write(body)
}
