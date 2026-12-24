package handler

import "sync"

// latestOnly runs a task in the background, one run at a time. Requests that
// come while it runs share one more run after it. The task reads what is stored
// when it starts, so ten quick saves cost two runs and the last one wins; with a
// run of its own for each, they queued up, and an older one could finish last.
type latestOnly struct {
	mu             sync.Mutex
	running, again bool
}

func (l *latestOnly) run(task func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.running {
		l.again = true
		return
	}
	l.running = true
	go func() {
		for {
			task()
			l.mu.Lock()
			if !l.again {
				l.running = false
				l.mu.Unlock()
				return
			}
			l.again = false
			l.mu.Unlock()
		}
	}()
}
