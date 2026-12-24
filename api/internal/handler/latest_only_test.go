package handler

import (
	"testing"
	"time"
)

func TestLatestOnly(t *testing.T) {
	var l latestOnly
	started, release := make(chan struct{}, 20), make(chan struct{})
	task := func() { started <- struct{}{}; <-release }
	l.run(task)
	<-started
	for range 10 {
		l.run(task)
	}
	release <- struct{}{}
	<-started // one more run for all ten
	release <- struct{}{}
	select {
	case <-started:
		t.Fatal("a run for a request that was served already")
	case <-time.After(50 * time.Millisecond):
	}
	l.run(task) // and it starts again when it has come to rest
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("no run after a pause")
	}
	release <- struct{}{}
}
