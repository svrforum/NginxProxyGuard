package service

import (
	"crypto/rand"
	"strings"
	"sync"
	"time"
)

// The attack test sends what gets an address banned, and it sends it from NPG's
// own. Each test puts a mark nobody else knows into its requests, and the log
// collector does not count the lines that carry one towards a ban.
var attackTestMarks = struct {
	sync.Mutex
	until map[string]time.Time
}{until: map[string]time.Time{}}

// attackTestCounts is how long the lines of a test may take to be read.
const attackTestCounts = 10 * time.Minute

// NewAttackTestMark returns a mark for one test.
func NewAttackTestMark() string {
	mark := "npg-test-" + rand.Text()
	attackTestMarks.Lock()
	defer attackTestMarks.Unlock()
	for old, until := range attackTestMarks.until {
		if time.Now().After(until) {
			delete(attackTestMarks.until, old)
		}
	}
	attackTestMarks.until[mark] = time.Now().Add(attackTestCounts)
	return mark
}

// IsAttackTest reports whether a log line, or the field that holds the mark, is
// of a test.
func IsAttackTest(text string) bool {
	attackTestMarks.Lock()
	defer attackTestMarks.Unlock()
	for mark, until := range attackTestMarks.until {
		if time.Now().Before(until) && strings.Contains(text, mark) {
			return true
		}
	}
	return false
}
