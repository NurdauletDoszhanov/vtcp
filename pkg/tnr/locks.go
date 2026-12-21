package tnr

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
)

// lockSet holds the fenced A-Locks of one transaction and keeps them alive.
type lockSet struct {
	store graphstore.LockStore
	txID  string
	ttl   time.Duration
	every time.Duration

	mu   sync.Mutex
	held map[string]graphstore.ALock

	stop   context.CancelFunc
	done   chan struct{}
	cancel context.CancelFunc // cancels the step context when a lease is lost
}

// acquireAll takes every key in sorted order (stable across transactions); on
// any failure it releases what it already holds and returns the cause
// (graphstore.ErrLockHeld when contended). It never waits.
func acquireAll(ctx context.Context, store graphstore.LockStore, txID string, keys []string, ttl, every time.Duration) (*lockSet, error) {
	ls := &lockSet{store: store, txID: txID, ttl: ttl, every: every, held: map[string]graphstore.ALock{}}
	uniq := map[string]bool{}
	var sorted []string
	for _, k := range keys {
		if k != "" && !uniq[k] {
			uniq[k] = true
			sorted = append(sorted, k)
		}
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		l, err := store.Acquire(ctx, k, txID, ttl)
		if err != nil {
			ls.release()
			return nil, fmt.Errorf("a-lock %q: %w", k, err)
		}
		ls.held[k] = l
	}
	return ls, nil
}

// start launches the renewal loop and returns the context step execution must
// use: it is cancelled as soon as a lease is lost.
func (ls *lockSet) start(parent context.Context) context.Context {
	stepCtx, cancel := context.WithCancel(parent)
	ls.cancel = cancel
	loopCtx, stop := context.WithCancel(context.WithoutCancel(parent))
	ls.stop = stop
	ls.done = make(chan struct{})
	go func() {
		defer close(ls.done)
		t := time.NewTicker(ls.every)
		defer t.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-t.C:
				ls.renewAll(loopCtx)
			}
		}
	}()
	return stepCtx
}

func (ls *lockSet) renewAll(ctx context.Context) {
	ls.mu.Lock()
	snapshot := make(map[string]graphstore.ALock, len(ls.held))
	for k, v := range ls.held {
		snapshot[k] = v
	}
	ls.mu.Unlock()
	for k, l := range snapshot {
		nl, err := ls.store.Renew(ctx, k, ls.txID, l.FencingToken, ls.ttl)
		switch {
		case err == nil:
			ls.mu.Lock()
			ls.held[k] = nl
			ls.mu.Unlock()
		case errors.Is(err, graphstore.ErrStaleFence):
			if ls.cancel != nil {
				ls.cancel() // lease lost: abort the in-flight step
			}
		}
		// Other errors are transient; the next tick retries and ValidateFence
		// keeps the engine honest if the lease actually expires.
	}
}

func (ls *lockSet) token(key string) int64 {
	if ls == nil {
		return 0
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return ls.held[key].FencingToken
}

// valid asks the database whether the held token for key is still current.
func (ls *lockSet) valid(ctx context.Context, key string) error {
	if ls == nil {
		return fmt.Errorf("%w: no lock held for %q", ErrFenceLost, key)
	}
	ls.mu.Lock()
	l, ok := ls.held[key]
	ls.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: no lock held for %q", ErrFenceLost, key)
	}
	good, err := ls.store.ValidateFence(ctx, key, l.FencingToken)
	if err != nil {
		return err
	}
	if !good {
		return fmt.Errorf("%w: token %d for %q is stale", ErrFenceLost, l.FencingToken, key)
	}
	return nil
}

// release stops renewal and releases every lease (best effort, stale ones ignored).
func (ls *lockSet) release() {
	if ls == nil {
		return
	}
	if ls.stop != nil {
		ls.stop()
		<-ls.done
	}
	if ls.cancel != nil {
		ls.cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ls.mu.Lock()
	defer ls.mu.Unlock()
	for k, l := range ls.held {
		_ = ls.store.Release(ctx, k, ls.txID, l.FencingToken)
		delete(ls.held, k)
	}
}
