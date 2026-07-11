package authx

import (
	"context"
	"time"
)

type InvalidationConsumer struct {
	Store    Store
	Interval time.Duration
	Batch    int
	Handle   func(Invalidation)
	OnError  func(error)
}

func (c InvalidationConsumer) Run(ctx context.Context) error {
	if c.Store == nil || c.Handle == nil {
		return ErrInvalidInput
	}
	if c.Interval <= 0 {
		c.Interval = time.Second
	}
	if c.Batch <= 0 {
		c.Batch = 1000
	}
	var sequence uint64
	ticker := time.NewTicker(c.Interval)
	defer ticker.Stop()
	for {
		rows, err := c.Store.ListInvalidations(ctx, sequence, c.Batch)
		if err != nil {
			if c.OnError != nil {
				c.OnError(err)
			}
		} else {
			for _, row := range rows {
				c.Handle(row)
				if row.Sequence > sequence {
					sequence = row.Sequence
				}
			}
			if len(rows) == c.Batch {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
