package auditcp

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// SVIDSource returns the signer's current private key and certificate chain
// (leaf first). It is called for every checkpoint so SVID rotation is followed.
type SVIDSource func() (crypto.Signer, []*x509.Certificate, error)

// Checkpointer signs the audit chain head every EveryRecords new records or
// Every elapsed time, whichever comes first (and only if the head moved).
type Checkpointer struct {
	Store        CheckpointStore
	SVID         SVIDSource
	EveryRecords uint64        // default 50
	Every        time.Duration // default 60s
	Poll         time.Duration // default 5s
	Now          func() time.Time
	Log          *slog.Logger
}

func (c *Checkpointer) defaults() {
	if c.EveryRecords == 0 {
		c.EveryRecords = 50
	}
	if c.Every <= 0 {
		c.Every = 60 * time.Second
	}
	if c.Poll <= 0 {
		c.Poll = 5 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
}

var errCertExpired = errors.New("auditcp: SVID certificate expired while waiting for the chain lock")

// maxSignAttempts bounds retries when the SVID expires between fetching it and signing.
const maxSignAttempts = 3

// Tick signs a v2 checkpoint, chained to the previous one, if one is due and returns it (nil if not due).
// The SVID is fetched BEFORE the chain lock is taken; under the lock (audit_chain_head FOR UPDATE, the
// lock appenders take) only head/last are read, the already-fetched key signs, and the row is inserted,
// all in one transaction, so concurrent checkpointers cannot duplicate a seq or fork the digest chain and
// appenders are never stalled by SVID retrieval. If the certificate expired while waiting for the lock,
// the lock is released and the SVID fetched again.
func (c *Checkpointer) Tick(ctx context.Context) (*Checkpoint, error) {
	c.defaults()
	if c.Store == nil || c.SVID == nil {
		return nil, errors.New("auditcp: checkpointer needs a store and an SVID source")
	}
	return c.withSigner(ctx, func(h Head, last *Checkpoint, key crypto.Signer, chain []*x509.Certificate) (*Checkpoint, error) {
		if last != nil {
			if last.Seq >= h.Seq {
				return nil, nil
			}
			lastAt, _ := time.Parse(TimeFormat, last.CreatedAt)
			if h.Seq-last.Seq < c.EveryRecords && c.Now().Sub(lastAt) < c.Every {
				return nil, nil
			}
		}
		return c.sign(h, last, key, chain)
	})
}

func (c *Checkpointer) withSigner(ctx context.Context, fn func(Head, *Checkpoint, crypto.Signer, []*x509.Certificate) (*Checkpoint, error)) (*Checkpoint, error) {
	var lastErr error
	for i := 0; i < maxSignAttempts; i++ {
		key, chain, err := c.SVID() // outside the lock
		if err != nil {
			return nil, err
		}
		cp, err := c.Store.WithHeadLock(ctx, func(h Head, last *Checkpoint) (*Checkpoint, error) {
			return fn(h, last, key, chain)
		})
		if errors.Is(err, errCertExpired) {
			lastErr = err
			continue
		}
		return cp, err
	}
	return nil, lastErr
}

func (c *Checkpointer) sign(h Head, last *Checkpoint, key crypto.Signer, chain []*x509.Certificate) (*Checkpoint, error) {
	now := c.Now()
	if len(chain) == 0 || now.Before(chain[0].NotBefore) || now.After(chain[0].NotAfter) {
		return nil, errCertExpired
	}
	var err error
	prev := ZeroDigest
	if last != nil {
		if prev, err = Digest(*last); err != nil {
			return nil, fmt.Errorf("auditcp: previous checkpoint: %w", err)
		}
	}
	cp, err := SignV2(key, chain, h.Seq, h.Hash, now, prev)
	if err != nil {
		return nil, err
	}
	return &cp, nil
}

// flush writes a checkpoint for the current head if it is not covered yet (clean shutdown).
func (c *Checkpointer) flush(ctx context.Context) error {
	_, err := c.withSigner(ctx, func(h Head, last *Checkpoint, key crypto.Signer, chain []*x509.Certificate) (*Checkpoint, error) {
		if last != nil && last.Seq >= h.Seq {
			return nil, nil
		}
		return c.sign(h, last, key, chain)
	})
	return err
}

// Run ticks every Poll until ctx ends, then writes a final checkpoint so a
// clean shutdown leaves no unsigned tail.
func (c *Checkpointer) Run(ctx context.Context) {
	c.defaults()
	t := time.NewTicker(c.Poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := c.flush(fctx); err != nil {
				c.Log.Warn("final audit checkpoint failed", "err", err)
			}
			return
		case <-t.C:
			if cp, err := c.Tick(ctx); err != nil {
				c.Log.Warn("audit checkpoint failed", "err", err)
			} else if cp != nil {
				c.Log.Info("audit checkpoint", "seq", cp.Seq, "head_hash", cp.HeadHash)
			}
		}
	}
}
