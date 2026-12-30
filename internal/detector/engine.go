package detector

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

const (
	WindowShort  = 2 * time.Second
	WindowMedium = 10 * time.Second
	WindowLong   = 60 * time.Second
)

// windowEntry records a distinct key observed at a timestamp.
type windowEntry struct {
	key string
	ts  time.Time
}

// SlidingWindow tracks distinct keys within a bounded time duration.
type SlidingWindow struct {
	duration time.Duration
	entries  []windowEntry
}

// NewSlidingWindow creates a SlidingWindow retaining entries for duration.
func NewSlidingWindow(duration time.Duration) *SlidingWindow {
	return &SlidingWindow{duration: duration}
}

// Prune removes entries strictly older than now - duration.
func (w *SlidingWindow) Prune(now time.Time) {
	if len(w.entries) == 0 {
		return
	}
	cutoff := now.Add(-w.duration)
	keep := w.entries[:0]
	for _, e := range w.entries {
		if !e.ts.Before(cutoff) {
			keep = append(keep, e)
		}
	}
	w.entries = keep
}

// Add records key at ts after pruning expired entries.
func (w *SlidingWindow) Add(key string, ts time.Time) {
	w.Prune(ts)
	if key == "" {
		return
	}
	for i := range w.entries {
		if w.entries[i].key == key {
			w.entries[i].ts = ts
			return
		}
	}
	w.entries = append(w.entries, windowEntry{key: key, ts: ts})
}

// Keys returns the sorted distinct keys currently active at now.
func (w *SlidingWindow) Keys(now time.Time) []string {
	w.Prune(now)
	if len(w.entries) == 0 {
		return nil
	}
	out := make([]string, len(w.entries))
	for i, e := range w.entries {
		out[i] = e.key
	}
	sort.Strings(out)
	return out
}

// Count returns the number of distinct keys active at now.
func (w *SlidingWindow) Count(now time.Time) int {
	w.Prune(now)
	return len(w.entries)
}

// RuleEvaluator evaluates a normalized CallRecord against per-session state.
type RuleEvaluator interface {
	ID() string
	Window() time.Duration
	Evaluate(state *sessionState, rec interceptor.CallRecord, now time.Time) (Finding, bool)
}

type sessionState struct {
	id               string
	windows          map[string]*SlidingWindow
	sessionClasses   map[string]struct{}
	lastFired        map[string]time.Time
	processNames     map[int32]string
	processParents   map[int32]int32
}

func newSessionState(id string) *sessionState {
	return &sessionState{
		id:             id,
		windows:        make(map[string]*SlidingWindow),
		sessionClasses: make(map[string]struct{}),
		lastFired:      make(map[string]time.Time),
		processNames:   make(map[int32]string),
		processParents: make(map[int32]int32),
	}
}

func (s *sessionState) window(name string, d time.Duration) *SlidingWindow {
	if w, ok := s.windows[name]; ok {
		return w
	}
	w := NewSlidingWindow(d)
	s.windows[name] = w
	return w
}

func (s *sessionState) observeProcess(rec interceptor.CallRecord) {
	if rec.PID <= 0 {
		return
	}
	name := rec.Comm
	if name == "" {
		name = rec.Exe
	}
	if name != "" {
		s.processNames[rec.PID] = name
	}
	if rec.PPID > 0 {
		s.processParents[rec.PID] = rec.PPID
	}
}

func (s *sessionState) processChain(pid int32) []string {
	if pid <= 0 {
		return nil
	}
	var rev []string
	seen := make(map[int32]bool)
	cur := pid
	for cur > 0 && !seen[cur] && len(rev) < 16 {
		seen[cur] = true
		label := fmt.Sprintf("pid:%d", cur)
		if name := s.processNames[cur]; name != "" {
			label = fmt.Sprintf("%s(%d)", name, cur)
		}
		rev = append(rev, label)
		cur = s.processParents[cur]
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// Engine is a stateful behavioral rule engine processing CallRecord streams
// per session with sliding time windows and per-window deduplication.
type Engine struct {
	mu         sync.Mutex
	classifier *Classifier
	evaluators []RuleEvaluator
	sessions   map[string]*sessionState
}

// NewEngine creates an Engine with the given Classifier and rule evaluators.
func NewEngine(classifier *Classifier, evaluators ...RuleEvaluator) *Engine {
	return &Engine{
		classifier: classifier,
		evaluators: evaluators,
		sessions:   make(map[string]*sessionState),
	}
}

// Process normalizes and classifies rec, updates per-session sliding windows,
// evaluates all registered rules, and returns any deduplicated findings.
func (e *Engine) Process(rec interceptor.CallRecord) []Finding {
	if e == nil {
		return nil
	}

	norm := rec.Normalize()
	if norm.ResourceClass == "" && e.classifier != nil {
		norm.ResourceClass = e.classifier.Classify(norm)
	}

	now := norm.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
		norm.Timestamp = now
	}

	sessID := norm.SessionID
	if sessID == "" {
		sessID = "default"
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	st, ok := e.sessions[sessID]
	if !ok {
		st = newSessionState(sessID)
		e.sessions[sessID] = st
	}
	st.observeProcess(norm)
	if norm.ResourceClass != "" {
		st.sessionClasses[norm.ResourceClass] = struct{}{}
	}

	var out []Finding
	for _, ev := range e.evaluators {
		finding, matched := ev.Evaluate(st, norm, now)
		if !matched {
			continue
		}

		win := ev.Window()
		if win <= 0 {
			win = WindowLong
		}
		if prev, exists := st.lastFired[ev.ID()]; exists && now.Sub(prev) < win {
			continue
		}
		st.lastFired[ev.ID()] = now

		if finding.Timestamp.IsZero() {
			finding.Timestamp = now
		}
		if len(finding.ProcessChain) == 0 {
			finding.ProcessChain = st.processChain(norm.PID)
		}
		if norm.Decision == interceptor.DecisionDeny {
			finding.Blocked = true
		}
		out = append(out, finding)
	}
	return out
}
