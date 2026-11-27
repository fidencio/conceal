/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package main

import (
	"context"
	"fmt"
	"io/ioutil"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"
)

const (
	refLabel  = "containerd.io/snapshot.ref"
	blobLabel = "confidential.blob"
)

type snapshotter struct {
	store     *storage.MetaStore
	root      string
	upperSize int64
}

var _ snapshots.Snapshotter = (*snapshotter)(nil)

func newSnapshotter(root string, upperSize int64) (*snapshotter, error) {
	if upperSize <= 0 {
		return nil, fmt.Errorf("upper size must be positive")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{"refs", "blobs", "uppers"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			return nil, err
		}
	}
	store, err := storage.NewMetaStore(filepath.Join(root, "metadata.db"))
	if err != nil {
		return nil, err
	}
	return &snapshotter{store: store, root: root, upperSize: upperSize}, nil
}

func (s *snapshotter) transaction(ctx context.Context, write bool, fn func(context.Context) error) error {
	ctx, tx, err := s.store.TransactionContext(ctx, write)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(ctx); err != nil {
		return err
	}
	if write {
		return tx.Commit()
	}
	return nil
}

func blobPath(root, value string) (string, error) {
	d, err := digest.Parse(value)
	if err != nil || d.Algorithm() != digest.SHA256 {
		return "", fmt.Errorf("invalid ciphertext digest %q: %w", value, errdefs.ErrInvalidArgument)
	}
	return filepath.Join(root, "blobs", d.Encoded()), nil
}

func backingFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("prepared backing file %q is missing: %w", path, errdefs.ErrFailedPrecondition)
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, fmt.Errorf("invalid backing file %q: %w", path, errdefs.ErrFailedPrecondition)
	}
	return info, nil
}

func (s *snapshotter) importLayer(ctx context.Context, key, parent, ref string) error {
	d, err := digest.Parse(ref)
	if err != nil || d.Algorithm() != digest.SHA256 {
		return fmt.Errorf("invalid chain ID %q: %w", ref, errdefs.ErrInvalidArgument)
	}
	record, err := ioutil.ReadFile(filepath.Join(s.root, "refs", d.Encoded()))
	if os.IsNotExist(err) {
		return fmt.Errorf("stage layer %s before unpack: %w", ref, errdefs.ErrFailedPrecondition)
	}
	if err != nil {
		return err
	}
	value := strings.TrimSpace(string(record))
	path, err := blobPath(s.root, value)
	if err != nil {
		return err
	}
	info, err := backingFile(path)
	if err != nil {
		return err
	}
	// PullImage has already verified and published the ciphertext. Import
	// only the local metadata here, including on a CRI unpack fallback.
	err = s.transaction(ctx, true, func(ctx context.Context) error {
		if _, existing, _, err := storage.GetInfo(ctx, ref); err == nil {
			if existing.Kind != snapshots.KindCommitted || existing.Parent != parent || existing.Labels[blobLabel] != value {
				return fmt.Errorf("conflicting snapshot for %s: %w", ref, errdefs.ErrFailedPrecondition)
			}
			return nil
		} else if !errdefs.IsNotFound(err) {
			return err
		}
		if _, err := storage.CreateSnapshot(ctx, snapshots.KindActive, key, parent); err != nil {
			if errdefs.IsAlreadyExists(err) {
				return fmt.Errorf("conflicting active snapshot %q: %w", key, errdefs.ErrFailedPrecondition)
			}
			return err
		}
		_, err := storage.CommitActive(ctx, key, ref, snapshots.Usage{Size: info.Size()},
			snapshots.WithLabels(map[string]string{refLabel: ref, blobLabel: value}))
		return err
	})
	if err != nil {
		return err
	}
	// This is the remote snapshotter protocol. Containerd imports the committed
	// snapshot and skips its normal layer fetch and apply.
	return fmt.Errorf("layer %s is prepared: %w", ref, errdefs.ErrAlreadyExists)
}

func (s *snapshotter) Prepare(ctx context.Context, key, parent string, opts ...snapshots.Opt) ([]mount.Mount, error) {
	var info snapshots.Info
	for _, opt := range opts {
		if err := opt(&info); err != nil {
			return nil, err
		}
	}
	if ref := info.Labels[refLabel]; ref != "" {
		return nil, s.importLayer(ctx, key, parent, ref)
	}
	return s.create(ctx, snapshots.KindActive, key, parent, opts...)
}

func (s *snapshotter) View(ctx context.Context, key, parent string, opts ...snapshots.Opt) ([]mount.Mount, error) {
	return s.create(ctx, snapshots.KindView, key, parent, opts...)
}

func (s *snapshotter) create(ctx context.Context, kind snapshots.Kind, key, parent string, opts ...snapshots.Opt) ([]mount.Mount, error) {
	var mounts []mount.Mount
	err := s.transaction(ctx, true, func(ctx context.Context) error {
		var err error
		mounts, err = s.lowerMounts(ctx, parent)
		if err != nil {
			return err
		}
		snap, err := storage.CreateSnapshot(ctx, kind, key, parent, opts...)
		if err != nil || kind != snapshots.KindActive {
			return err
		}
		// Truncate any orphan for this ID left by an interrupted transaction.
		path := filepath.Join(s.root, "uppers", snap.ID)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return err
		}
		err = f.Truncate(s.upperSize)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		mounts = append(mounts, mount.Mount{Type: "confidential-upper", Source: path})
		return nil
	})
	if err != nil {
		// Orphans are removed by Cleanup under the metadata write lock.
		return nil, err
	}
	return mounts, nil
}

func (s *snapshotter) lowerMounts(ctx context.Context, parent string) ([]mount.Mount, error) {
	if parent == "" {
		return nil, fmt.Errorf("a prepared parent is required: %w", errdefs.ErrFailedPrecondition)
	}
	var mounts []mount.Mount
	for parent != "" {
		_, layer, _, err := storage.GetInfo(ctx, parent)
		if errdefs.IsNotFound(err) {
			return nil, fmt.Errorf("pull image to prepare %s: %w", parent, errdefs.ErrFailedPrecondition)
		}
		if err != nil {
			return nil, err
		}
		if layer.Kind != snapshots.KindCommitted {
			return nil, fmt.Errorf("parent %s is not a prepared layer: %w", parent, errdefs.ErrFailedPrecondition)
		}
		source, err := blobPath(s.root, layer.Labels[blobLabel])
		if err != nil {
			return nil, err
		}
		if _, err := backingFile(source); err != nil {
			return nil, err
		}
		mounts = append(mounts, mount.Mount{Type: "confidential-lower", Source: source, Options: []string{"ro"}})
		parent = layer.Parent
	}
	return mounts, nil
}

func (s *snapshotter) Mounts(ctx context.Context, key string) ([]mount.Mount, error) {
	var mounts []mount.Mount
	err := s.transaction(ctx, false, func(ctx context.Context) error {
		id, info, _, err := storage.GetInfo(ctx, key)
		if err != nil {
			return err
		}
		if info.Kind != snapshots.KindActive && info.Kind != snapshots.KindView {
			return errdefs.ErrFailedPrecondition
		}
		mounts, err = s.lowerMounts(ctx, info.Parent)
		if err != nil {
			return err
		}
		if info.Kind == snapshots.KindActive {
			path := filepath.Join(s.root, "uppers", id)
			if _, err := backingFile(path); err != nil {
				return err
			}
			mounts = append(mounts, mount.Mount{Type: "confidential-upper", Source: path})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return mounts, nil
}

func (s *snapshotter) Stat(ctx context.Context, key string) (info snapshots.Info, err error) {
	err = s.transaction(ctx, false, func(ctx context.Context) error {
		var err error
		_, info, _, err = storage.GetInfo(ctx, key)
		if err == nil && info.Kind == snapshots.KindCommitted {
			_, err = s.lowerMounts(ctx, key)
		}
		return err
	})
	return
}

func (s *snapshotter) Usage(ctx context.Context, key string) (usage snapshots.Usage, err error) {
	err = s.transaction(ctx, false, func(ctx context.Context) error {
		var err error
		_, _, usage, err = storage.GetInfo(ctx, key)
		return err
	})
	return
}

func (s *snapshotter) Walk(ctx context.Context, fn snapshots.WalkFunc, filters ...string) error {
	return s.transaction(ctx, false, func(ctx context.Context) error {
		return storage.WalkInfo(ctx, fn, filters...)
	})
}

func (s *snapshotter) Update(context.Context, snapshots.Info, ...string) (snapshots.Info, error) {
	return snapshots.Info{}, errdefs.ErrNotImplemented
}

func (s *snapshotter) Commit(context.Context, string, string, ...snapshots.Opt) error {
	return errdefs.ErrNotImplemented
}

func (s *snapshotter) Remove(ctx context.Context, key string) error {
	return s.transaction(ctx, true, func(ctx context.Context) error {
		_, _, err := storage.Remove(ctx, key)
		return err
	})
}

func (s *snapshotter) Cleanup(ctx context.Context) error {
	return s.transaction(ctx, true, func(ctx context.Context) error {
		ids, err := storage.IDMap(ctx)
		if err != nil && !errdefs.IsNotFound(err) {
			return err
		}
		dir := filepath.Join(s.root, "uppers")
		entries, err := ioutil.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if _, err := strconv.ParseUint(entry.Name(), 10, 64); err != nil {
				continue
			}
			if _, live := ids[entry.Name()]; !live {
				if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (s *snapshotter) Close() error { return s.store.Close() }
