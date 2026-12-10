package notify

import (
	"context"
	"errors"
	"sync"
)

// MultiNotifier fans out task completion notifications concurrently across multiple
// independent Notifiers so a slow or failing channel (e.g. SMTP) never delays or blocks
// delivery on another channel (e.g. Webhook).
type MultiNotifier struct {
	notifiers []Notifier
}

// NewMultiNotifier combines zero or more notifiers into a single Notifier.
// Returns nil when no non-nil notifiers are supplied, or the single notifier directly when len == 1.
func NewMultiNotifier(notifiers ...Notifier) Notifier {
	filtered := make([]Notifier, 0, len(notifiers))
	for _, n := range notifiers {
		if n != nil {
			filtered = append(filtered, n)
		}
	}
	switch len(filtered) {
	case 0:
		return nil
	case 1:
		return filtered[0]
	default:
		return &MultiNotifier{notifiers: filtered}
	}
}

// NotifyTaskCompleted invokes every configured notifier concurrently and joins any errors.
func (m *MultiNotifier) NotifyTaskCompleted(ctx context.Context, event TaskCompletionEvent) error {
	errs := make([]error, len(m.notifiers))
	var wg sync.WaitGroup
	wg.Add(len(m.notifiers))
	for i, n := range m.notifiers {
		go func(idx int, target Notifier) {
			defer wg.Done()
			errs[idx] = target.NotifyTaskCompleted(ctx, event)
		}(i, n)
	}
	wg.Wait()
	return errors.Join(errs...)
}
