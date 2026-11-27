// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	apitypes "github.com/containerd/containerd/api/types"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/errdefs"
	"github.com/distribution/reference"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	oci "github.com/opencontainers/image-spec/specs-go/v1"
)

// This experimental Unix API keeps preparation independent of the CRI implementation.
// It deliberately does not accept registry credentials: the worker uses its CDH identity.
type preparedImage struct {
	ID        string    `json:"id"`
	Reference string    `json:"reference"`
	Config    oci.Image `json:"config"`
	Size      uint64    `json:"size"`
	Tags      []string  `json:"tags"`
}
type preparedRequest struct {
	Operation   string `json:"operation"`
	Image       string `json:"image,omitempty"`
	ContainerID string `json:"container_id,omitempty"`
}
type preparedResponse struct {
	Image  *preparedImage    `json:"image,omitempty"`
	Images []preparedImage   `json:"images,omitempty"`
	Mounts []*apitypes.Mount `json:"mounts,omitempty"`
}
type preparedRecord struct {
	Image   preparedImage   `json:"image"`
	DiffIDs []digest.Digest `json:"diff_ids"`
}
type preparedService struct {
	mu     sync.Mutex
	root   string
	key    ed25519.PublicKey
	sn     *snapshotter
	stager *imageService
}

func servePrepared(socket, root, endpoint, public string, upperSize int64, caPath, certPath, keyPath string) error {
	key, err := verifierKey(public)
	if err != nil {
		return err
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return err
	}
	sn, err := newSnapshotter(root, upperSize)
	if err != nil {
		return err
	}
	defer sn.Close()
	for _, dir := range []string{"prepared-images", "prepared-containers"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			return err
		}
	}
	transport, err := preparationTransport(caPath, certPath, keyPath)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	worker, err := newPreparationClient(root, endpoint, &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, key)
	if err != nil {
		return err
	}
	s := &preparedService{root: root, key: key, sn: sn, stager: &imageService{root: root, key: key, worker: worker}}
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer l.Close()
	if err := os.Chmod(socket, 0600); err != nil {
		return err
	}
	server := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
	return server.Serve(l)
}

func (s *preparedService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1" {
		http.NotFound(w, r)
		return
	}
	var req preparedRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	result, err := s.handle(r.Context(), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusPreconditionFailed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func (s *preparedService) records() ([]preparedRecord, error) {
	entries, err := os.ReadDir(filepath.Join(s.root, "prepared-images"))
	if err != nil {
		return nil, err
	}
	var records []preparedRecord
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.root, "prepared-images", entry.Name()))
		if err != nil {
			return nil, err
		}
		var record preparedRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func (s *preparedService) lookup(name string) (*preparedRecord, error) {
	records, err := s.records()
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		if name == record.Image.ID || name == record.Image.Reference || slices.Contains(record.Image.Tags, name) {
			return &record, nil
		}
	}
	return nil, nil
}

func (s *preparedService) ready(ctx context.Context, record *preparedRecord) error {
	if len(record.DiffIDs) == 0 {
		return fmt.Errorf("empty prepared image")
	}
	var mounts []mount.Mount
	err := s.sn.transaction(ctx, false, func(ctx context.Context) error {
		var err error
		mounts, err = s.sn.lowerMounts(ctx, identity.ChainID(slices.Clone(record.DiffIDs)).String())
		return err
	})
	if err != nil {
		return err
	}
	mounts = append(mounts, mount.Mount{Type: "confidential-upper", Source: filepath.Join(s.root, "uppers", "readiness")})
	_, err = verifyRootfs(digest.Digest("sha256:"+record.Image.ID), s.key, s.root, mounts)
	return err
}

func (s *preparedService) writeRecord(record preparedRecord) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	path := filepath.Join(s.root, "prepared-images", record.Image.ID+".json")
	// Replacing metadata is atomic; ciphertext/descriptors are already committed.
	f, err := os.CreateTemp(filepath.Dir(path), ".record-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (s *preparedService) handle(ctx context.Context, req preparedRequest) (*preparedResponse, error) {
	result := &preparedResponse{}
	if req.Operation == "list" {
		records, err := s.records()
		if err != nil {
			return nil, err
		}
		for _, record := range records {
			if s.ready(ctx, &record) == nil {
				result.Images = append(result.Images, record.Image)
			}
		}
		return result, nil
	}
	if req.Operation == "release" {
		if !validContainerID(req.ContainerID) {
			return nil, fmt.Errorf("invalid container ID")
		}
		if err := s.sn.Remove(ctx, "crio-"+req.ContainerID); err != nil && !errdefs.IsNotFound(err) {
			return nil, err
		}
		if err := s.sn.Cleanup(ctx); err != nil {
			return nil, err
		}
		err := os.Remove(filepath.Join(s.root, "prepared-containers", req.ContainerID))
		if os.IsNotExist(err) {
			err = nil
		}
		return result, err
	}
	record, err := s.lookup(req.Image)
	if err != nil {
		return nil, err
	}
	if req.Operation == "pull" {
		ref, err := reference.ParseDockerRef(req.Image)
		if err != nil {
			return nil, err
		}
		if _, pinned := ref.(reference.Canonical); pinned && record != nil && s.ready(ctx, record) == nil {
			result.Image = &record.Image
			return result, nil
		}
		image, err := s.stager.stagePull(ctx, ref.String())
		if err != nil {
			return nil, err
		}
		_, _, err = registrationMetadata(ref, image)
		if err != nil {
			return nil, err
		}
		parent := ""
		for _, chain := range identity.ChainIDs(slices.Clone(image.DiffIDs)) {
			_, err := s.sn.Prepare(ctx, "import-"+chain.Encoded(), parent, snapshots.WithLabels(map[string]string{refLabel: chain.String()}))
			if !errdefs.IsAlreadyExists(err) {
				return nil, fmt.Errorf("import prepared layer: %v", err)
			}
			parent = chain.String()
		}
		record = &preparedRecord{Image: preparedImage{ID: image.Manifest.Encoded(), Reference: ref.Name() + "@" + image.Manifest.String()}, DiffIDs: image.DiffIDs}
		if err := json.Unmarshal(image.Config, &record.Image.Config); err != nil {
			return nil, err
		}
		if _, tagged := ref.(reference.NamedTagged); tagged {
			record.Image.Tags = []string{ref.String()}
		}
		var preparedMounts []mount.Mount
		if err := s.sn.transaction(ctx, false, func(ctx context.Context) error {
			var err error
			preparedMounts, err = s.sn.lowerMounts(ctx, parent)
			return err
		}); err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, m := range preparedMounts {
			if seen[m.Source] {
				continue
			}
			seen[m.Source] = true
			info, err := backingFile(m.Source)
			if err != nil {
				return nil, err
			}
			record.Image.Size += uint64(info.Size())
		}
		if err := s.ready(ctx, record); err != nil {
			return nil, err
		}
		// Move a tag away from older records before publishing its new target.
		records, err := s.records()
		if err != nil {
			return nil, err
		}
		for _, old := range records {
			if old.Image.ID == record.Image.ID {
				record.Image.Tags = append(record.Image.Tags, old.Image.Tags...)
				continue
			}
			old.Image.Tags = slices.DeleteFunc(old.Image.Tags, func(tag string) bool { return tag == ref.String() })
			if err := s.writeRecord(old); err != nil {
				return nil, err
			}
		}
		slices.Sort(record.Image.Tags)
		record.Image.Tags = slices.Compact(record.Image.Tags)
		if err := s.writeRecord(*record); err != nil {
			return nil, err
		}
		result.Image = &record.Image
		return result, nil
	}
	if record == nil {
		if req.Operation == "status" || req.Operation == "remove" {
			return result, nil
		}
		return nil, fmt.Errorf("pull image before creating container")
	}
	if req.Operation == "remove" {
		entries, err := os.ReadDir(filepath.Join(s.root, "prepared-containers"))
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			raw, err := os.ReadFile(filepath.Join(s.root, "prepared-containers", entry.Name()))
			if err != nil {
				return nil, err
			}
			if string(raw) == record.Image.ID {
				return nil, fmt.Errorf("image is in use")
			}
		}
		return result, os.Remove(filepath.Join(s.root, "prepared-images", record.Image.ID+".json"))
	}
	if err := s.ready(ctx, record); err != nil {
		if req.Operation == "status" {
			return result, nil
		}
		return nil, err
	}
	result.Image = &record.Image
	if req.Operation == "status" {
		return result, nil
	}
	if req.Operation != "prepare" {
		return nil, fmt.Errorf("unsupported operation")
	}
	if !validContainerID(req.ContainerID) {
		return nil, fmt.Errorf("invalid container ID")
	}
	claim := filepath.Join(s.root, "prepared-containers", req.ContainerID)
	if raw, err := os.ReadFile(claim); err == nil {
		if string(raw) != record.Image.ID {
			return nil, fmt.Errorf("container already uses a different image")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	// Publish the pin before snapshot creation, so a crash never leaves unpinned backing.
	if err := os.WriteFile(claim, []byte(record.Image.ID), 0600); err != nil {
		return nil, err
	}
	key := "crio-" + req.ContainerID
	mounts, err := s.sn.Prepare(ctx, key, identity.ChainID(slices.Clone(record.DiffIDs)).String())
	if errdefs.IsAlreadyExists(err) {
		mounts, err = s.sn.Mounts(ctx, key)
	}
	if err != nil {
		return nil, err
	}
	for _, m := range mounts {
		result.Mounts = append(result.Mounts, &apitypes.Mount{Type: m.Type, Source: m.Source, Options: m.Options})
	}
	return result, nil
}

func validContainerID(id string) bool {
	return len(id) == 64 && strings.IndexFunc(id, func(r rune) bool { return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') }) < 0
}
