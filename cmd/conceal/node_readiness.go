// Copyright (c) 2026 Conceal contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	snapshotsapi "github.com/containerd/containerd/api/services/snapshots/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type readinessSettings struct {
	Node             string `json:"node"`
	Label            string `json:"label"`
	Snapshotter      string `json:"snapshotter"`
	SnapshotSocket   string `json:"snapshotSocket"`
	ImageSocket      string `json:"imageSocket"`
	RouterSocket     string `json:"routerSocket"`
	ContainerdSocket string `json:"containerdSocket"`
	WorkerURL        string `json:"workerURL"`
	CredentialsDir   string `json:"credentialsDir"`
}

func readReadinessSettings(path string) (readinessSettings, error) {
	var s readinessSettings
	data, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	if err = json.Unmarshal(data, &s); err != nil {
		return s, err
	}
	if s.Node == "" || strings.HasPrefix(s.Node, "-") || !concealSnapshotter(s.Snapshotter) ||
		s.Label != "katacontainers.io/"+s.Snapshotter+"-ready" ||
		!strings.HasPrefix(s.WorkerURL, "https://127.0.0.1:") || !strings.HasSuffix(s.WorkerURL, "/prepare") {
		return s, fmt.Errorf("invalid Conceal readiness configuration")
	}
	return s, nil
}

func readinessPatch(document []byte, label string, ready bool) ([]byte, bool, error) {
	var node struct {
		Metadata struct {
			ResourceVersion string            `json:"resourceVersion"`
			Labels          map[string]string `json:"labels"`
		} `json:"metadata"`
		Status struct {
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
			} `json:"conditions"`
		} `json:"status"`
	}
	if err := json.Unmarshal(document, &node); err != nil {
		return nil, false, err
	}
	if node.Metadata.ResourceVersion == "" || node.Metadata.Labels == nil {
		return nil, false, fmt.Errorf("incomplete Node metadata")
	}
	healthy := false
	for _, c := range node.Status.Conditions {
		if c.Type == "Ready" && c.Status == "True" {
			healthy = true
		}
	}
	ready = ready && healthy
	current, exists := node.Metadata.Labels[label]
	if ready && current == "true" || !ready && !exists {
		return nil, ready, nil
	}
	escaped := strings.ReplaceAll(strings.ReplaceAll(label, "~", "~0"), "/", "~1")
	patch := []map[string]any{{"op": "test", "path": "/metadata/resourceVersion", "value": node.Metadata.ResourceVersion}}
	if ready {
		patch = append(patch, map[string]any{"op": "add", "path": "/metadata/labels/" + escaped, "value": "true"})
	} else {
		patch = append(patch, map[string]any{"op": "remove", "path": "/metadata/labels/" + escaped})
	}
	data, err := json.Marshal(patch)
	return data, ready, err
}

func (s readinessSettings) setGate(ctx context.Context, ready bool) error {
	args := []string{"--kubeconfig=/etc/kubernetes/kubelet.conf", "--request-timeout=5s"}
	query := append(append([]string{}, args...), "get", "node", s.Node, "-o", "json")
	document, err := exec.CommandContext(ctx, "/usr/bin/kubectl", query...).Output()
	if err != nil {
		return fmt.Errorf("read readiness Node: %w", err)
	}
	patch, _, err := readinessPatch(document, s.Label, ready)
	if err != nil || patch == nil {
		return err
	}
	update := append(append([]string{}, args...), "patch", "node", s.Node, "--type=json", "-p", string(patch))
	if err = exec.CommandContext(ctx, "/usr/bin/kubectl", update...).Run(); err != nil {
		return fmt.Errorf("update readiness Node: %w", err)
	}
	return nil
}

func (s readinessSettings) probe(ctx context.Context, client *http.Client, snapshot snapshotsapi.SnapshotsClient, runtime cri.RuntimeServiceClient) error {
	for _, socket := range []string{s.ImageSocket, s.RouterSocket} {
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
		if err != nil {
			return err
		}
		conn.Close()
	}
	// NotFound is the expected successful response for this deliberately absent key.
	_, err := snapshot.Stat(ctx, &snapshotsapi.StatSnapshotRequest{Key: "kata-conceal-readiness-absent"})
	if err != nil && status.Code(err) != codes.NotFound {
		return err
	}
	response, err := runtime.Status(ctx, &cri.StatusRequest{Verbose: true})
	if err != nil {
		return err
	}
	var config struct {
		Containerd struct {
			Runtimes map[string]struct {
				Snapshotter string `json:"snapshotter"`
			} `json:"runtimes"`
		} `json:"containerd"`
	}
	if err = json.Unmarshal([]byte(response.GetInfo()["config"]), &config); err != nil {
		return err
	}
	mapped := false
	for _, runtime := range config.Containerd.Runtimes {
		if runtime.Snapshotter == s.Snapshotter {
			mapped = true
		}
	}
	if !mapped {
		return fmt.Errorf("Conceal runtime mapping is not active")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(s.WorkerURL, "/prepare")+"/readyz", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("Conceal worker not authorized and ready: HTTP %d", resp.StatusCode)
	}
	return nil
}

func runNodeReadiness(path string, closeOnly bool) error {
	s, err := readReadinessSettings(path)
	if err != nil {
		return err
	}
	closeGate := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		return s.setGate(ctx, false)
	}
	if closeOnly {
		return closeGate()
	}
	// Never inherit a readiness label from an earlier process lifetime.
	if err = closeGate(); err != nil {
		return err
	}
	defer func() {
		if err := closeGate(); err != nil {
			log.Printf("close Conceal scheduling gate: %v", err)
		}
	}()
	transport, err := preparationTransport(s.CredentialsDir+"/worker-ca.crt", s.CredentialsDir+"/client.crt", s.CredentialsDir+"/client.key")
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("readiness redirects forbidden") }}
	snapshot, err := grpc.NewClient("unix://"+s.SnapshotSocket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer snapshot.Close()
	runtime, err := grpc.NewClient("unix://"+s.ContainerdSocket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer runtime.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	previous := ""
	for {
		probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		probeErr := s.probe(probeCtx, client, snapshotsapi.NewSnapshotsClient(snapshot), cri.NewRuntimeServiceClient(runtime))
		outcome := "Conceal readiness dependencies healthy"
		if probeErr != nil {
			outcome = fmt.Sprintf("Conceal readiness check failed: %v", probeErr)
		}
		if outcome != previous {
			log.Print(outcome)
			previous = outcome
		}
		cancel()
		gateCtx, gateCancel := context.WithTimeout(ctx, 12*time.Second)
		gateErr := s.setGate(gateCtx, probeErr == nil)
		gateCancel()
		if gateErr != nil {
			log.Printf("Conceal scheduling gate update: %v", gateErr)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
