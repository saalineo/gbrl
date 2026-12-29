package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
	_ "modernc.org/sqlite"
)

const defaultBatchQueueSize = 128

// SessionRecord represents a persisted watch session row.
type SessionRecord struct {
	ID           string               `json:"id"`
	Command      string               `json:"command"`
	Profile      string               `json:"profile"`
	Capabilities capture.Capabilities `json:"capabilities"`
	Lost         uint64               `json:"lost"`
	StartedAt    time.Time            `json:"started_at"`
	EndedAt      time.Time            `json:"ended_at,omitempty"`
}

// FlowRecord represents a network flow observed during a session.
type FlowRecord struct {
	SessionID string    `json:"session_id"`
	PID       int32     `json:"pid"`
	SrcAddr   string    `json:"src_addr"`
	DstAddr   string    `json:"dst_addr"`
	DstPort   uint16    `json:"dst_port"`
	Proto     string    `json:"proto"`
	BytesSent int64     `json:"bytes_sent"`
	BytesRecv int64     `json:"bytes_recv"`
	Timestamp time.Time `json:"timestamp"`
}

// FindingRecord represents a behavioral or policy finding in a session.
type FindingRecord struct {
	SessionID     string    `json:"session_id"`
	RuleID        string    `json:"rule_id"`
	Severity      string    `json:"severity"`
	ResourceClass string    `json:"resource_class"`
	Title         string    `json:"title"`
	Detail        string    `json:"detail"`
	Timestamp     time.Time `json:"timestamp"`
}

// GrantRecord represents an explicit capability grant for a session or subject.
type GrantRecord struct {
	SessionID     string    `json:"session_id"`
	Subject       string    `json:"subject"`
	ResourceClass string    `json:"resource_class"`
	Action        string    `json:"action"`
	ExpiresAt     time.Time `json:"expires_at,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// Batch groups records to be committed atomically by the single writer goroutine.
type Batch struct {
	Sessions []SessionRecord
	Events   []interceptor.CallRecord
	Flows    []FlowRecord
	Findings []FindingRecord
	Grants   []GrantRecord
}

// SessionReport aggregates all persisted records for a single session.
type SessionReport struct {
	Session  SessionRecord            `json:"session"`
	Events   []interceptor.CallRecord `json:"events"`
	Flows    []FlowRecord             `json:"flows"`
	Findings []FindingRecord          `json:"findings"`
	Grants   []GrantRecord            `json:"grants"`
}

type writeReq struct {
	batch         Batch
	deleteID      string
	pruneBeforeNS *int64
	resp          chan writeResp
}

type writeResp struct {
	affected int64
	err      error
}

// Store is a CGO-free SQLite persistence layer backed by a single-goroutine
// batched writer.
type Store struct {
	db      *sql.DB
	writeCh chan writeReq
	doneCh  chan struct{}
	closeMu sync.Mutex
	closed  bool
}

// Open opens (or creates) the SQLite database at dbPath, runs schema
// migrations, and starts the single-goroutine batched writer.
func Open(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite %q: %w", dbPath, err)
	}
	// Single-writer discipline pairs best with 1 open connection for SQLite.
	db.SetMaxOpenConns(1)

	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: exec %q: %w", pragma, err)
		}
	}

	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	s := &Store{
		db:      db,
		writeCh: make(chan writeReq, defaultBatchQueueSize),
		doneCh:  make(chan struct{}),
	}
	go s.writerLoop()
	return s, nil
}

func migrate(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at INTEGER NOT NULL
	);`); err != nil {
		return fmt.Errorf("store: create schema_migrations: %w", err)
	}

	var current int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return fmt.Errorf("store: check migration version: %w", err)
	}

	if current < 1 {
		stmts := []string{
			`CREATE TABLE IF NOT EXISTS sessions (
				id TEXT PRIMARY KEY,
				command TEXT NOT NULL,
				profile TEXT NOT NULL,
				capabilities_json TEXT NOT NULL,
				lost INTEGER NOT NULL DEFAULT 0,
				started_at INTEGER NOT NULL,
				ended_at INTEGER NOT NULL DEFAULT 0
			);`,
			`CREATE TABLE IF NOT EXISTS events (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				session_id TEXT NOT NULL,
				schema_version INTEGER NOT NULL,
				seq INTEGER NOT NULL,
				ts INTEGER NOT NULL,
				engine TEXT NOT NULL,
				source TEXT NOT NULL,
				pid INTEGER NOT NULL,
				ppid INTEGER NOT NULL,
				tid INTEGER NOT NULL,
				comm TEXT NOT NULL,
				exe TEXT NOT NULL,
				exe_hash TEXT NOT NULL,
				category TEXT NOT NULL,
				resource_class TEXT NOT NULL,
				event_type TEXT NOT NULL,
				path TEXT NOT NULL,
				fd INTEGER NOT NULL,
				addr TEXT NOT NULL,
				port INTEGER NOT NULL,
				data_size INTEGER NOT NULL,
				result INTEGER NOT NULL,
				redacted_argv_json TEXT NOT NULL,
				decision TEXT NOT NULL,
				dry_run INTEGER NOT NULL
			);`,
			`CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, seq);`,
			`CREATE TABLE IF NOT EXISTS flows (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				session_id TEXT NOT NULL,
				pid INTEGER NOT NULL,
				src_addr TEXT NOT NULL,
				dst_addr TEXT NOT NULL,
				dst_port INTEGER NOT NULL,
				proto TEXT NOT NULL,
				bytes_sent INTEGER NOT NULL,
				bytes_recv INTEGER NOT NULL,
				ts INTEGER NOT NULL
			);`,
			`CREATE INDEX IF NOT EXISTS idx_flows_session ON flows(session_id);`,
			`CREATE TABLE IF NOT EXISTS findings (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				session_id TEXT NOT NULL,
				rule_id TEXT NOT NULL,
				severity TEXT NOT NULL,
				resource_class TEXT NOT NULL,
				title TEXT NOT NULL,
				detail TEXT NOT NULL,
				ts INTEGER NOT NULL
			);`,
			`CREATE INDEX IF NOT EXISTS idx_findings_session ON findings(session_id);`,
			`CREATE TABLE IF NOT EXISTS grants (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				session_id TEXT NOT NULL,
				subject TEXT NOT NULL,
				resource_class TEXT NOT NULL,
				action TEXT NOT NULL,
				expires_at INTEGER NOT NULL DEFAULT 0,
				created_at INTEGER NOT NULL
			);`,
			`CREATE INDEX IF NOT EXISTS idx_grants_session ON grants(session_id);`,
		}

		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("store: begin migration v1: %w", err)
		}
		for _, stmt := range stmts {
			if _, err := tx.Exec(stmt); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("store: migration v1: %w", err)
			}
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?)`, time.Now().UTC().UnixNano()); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: record migration v1: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration v1: %w", err)
		}
	}

	return nil
}

func (s *Store) writerLoop() {
	defer close(s.doneCh)
	for req := range s.writeCh {
		switch {
		case req.deleteID != "":
			req.resp <- writeResp{err: s.execDeleteSession(req.deleteID)}
		case req.pruneBeforeNS != nil:
			n, err := s.execPruneBefore(*req.pruneBeforeNS)
			req.resp <- writeResp{affected: n, err: err}
		default:
			req.resp <- writeResp{err: s.commitBatch(req.batch)}
		}
	}
}

func (s *Store) commitBatch(b Batch) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: begin batch: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	for _, sess := range b.Sessions {
		capsJSON, mErr := json.Marshal(sess.Capabilities)
		if mErr != nil {
			err = fmt.Errorf("store: marshal capabilities: %w", mErr)
			return err
		}
		var ended int64
		if !sess.EndedAt.IsZero() {
			ended = sess.EndedAt.UTC().UnixNano()
		}
		_, err = tx.Exec(
			`INSERT INTO sessions (id, command, profile, capabilities_json, lost, started_at, ended_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET
			   command=excluded.command,
			   profile=excluded.profile,
			   capabilities_json=excluded.capabilities_json,
			   lost=excluded.lost,
			   ended_at=excluded.ended_at`,
			sess.ID, sess.Command, sess.Profile, string(capsJSON), sess.Lost,
			sess.StartedAt.UTC().UnixNano(), ended,
		)
		if err != nil {
			return fmt.Errorf("store: upsert session %q: %w", sess.ID, err)
		}
	}

	if len(b.Events) > 0 {
		stmt, pErr := tx.Prepare(`INSERT INTO events (
			session_id, schema_version, seq, ts, engine, source,
			pid, ppid, tid, comm, exe, exe_hash,
			category, resource_class, event_type, path, fd,
			addr, port, data_size, result, redacted_argv_json, decision, dry_run
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if pErr != nil {
			err = fmt.Errorf("store: prepare event insert: %w", pErr)
			return err
		}
		for _, raw := range b.Events {
			ev := raw.Normalize()
			argvJSON, mErr := json.Marshal(ev.RedactedArgv)
			if mErr != nil {
				_ = stmt.Close()
				err = fmt.Errorf("store: marshal redacted_argv: %w", mErr)
				return err
			}
			dry := 0
			if ev.DryRun {
				dry = 1
			}
			_, err = stmt.Exec(
				ev.SessionID, ev.SchemaVersion, ev.Seq, ev.Timestamp.UTC().UnixNano(),
				string(ev.Engine), ev.Source,
				ev.PID, ev.PPID, ev.TID, ev.Comm, ev.Exe, ev.ExeHash,
				string(ev.Category), ev.ResourceClass, ev.Type, ev.Path, ev.FD,
				ev.Addr, ev.Port, ev.DataSize, ev.Result, string(argvJSON),
				ev.Decision.String(), dry,
			)
			if err != nil {
				_ = stmt.Close()
				return fmt.Errorf("store: insert event: %w", err)
			}
		}
		_ = stmt.Close()
	}

	for _, f := range b.Flows {
		_, err = tx.Exec(
			`INSERT INTO flows (session_id, pid, src_addr, dst_addr, dst_port, proto, bytes_sent, bytes_recv, ts)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			f.SessionID, f.PID, f.SrcAddr, f.DstAddr, f.DstPort, f.Proto,
			f.BytesSent, f.BytesRecv, f.Timestamp.UTC().UnixNano(),
		)
		if err != nil {
			return fmt.Errorf("store: insert flow: %w", err)
		}
	}

	for _, fd := range b.Findings {
		_, err = tx.Exec(
			`INSERT INTO findings (session_id, rule_id, severity, resource_class, title, detail, ts)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			fd.SessionID, fd.RuleID, fd.Severity, fd.ResourceClass, fd.Title, fd.Detail,
			fd.Timestamp.UTC().UnixNano(),
		)
		if err != nil {
			return fmt.Errorf("store: insert finding: %w", err)
		}
	}

	for _, g := range b.Grants {
		var exp int64
		if !g.ExpiresAt.IsZero() {
			exp = g.ExpiresAt.UTC().UnixNano()
		}
		_, err = tx.Exec(
			`INSERT INTO grants (session_id, subject, resource_class, action, expires_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			g.SessionID, g.Subject, g.ResourceClass, g.Action, exp,
			g.CreatedAt.UTC().UnixNano(),
		)
		if err != nil {
			return fmt.Errorf("store: insert grant: %w", err)
		}
	}

	if err = tx.Commit(); err != nil {
		return fmt.Errorf("store: commit batch: %w", err)
	}
	return nil
}

func (s *Store) submitWrite(ctx context.Context, req writeReq) (int64, error) {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return 0, errors.New("store: closed")
	}
	req.resp = make(chan writeResp, 1)
	select {
	case s.writeCh <- req:
		s.closeMu.Unlock()
	case <-ctx.Done():
		s.closeMu.Unlock()
		return 0, ctx.Err()
	}

	select {
	case res := <-req.resp:
		return res.affected, res.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// WriteBatch submits batch to the single-goroutine writer and waits for commit.
func (s *Store) WriteBatch(ctx context.Context, batch Batch) error {
	_, err := s.submitWrite(ctx, writeReq{batch: batch})
	return err
}

// DeleteSession removes all rows associated with sessionID across all tables.
func (s *Store) DeleteSession(ctx context.Context, sessionID string) error {
	if sessionID == "" {
		return errors.New("store: sessionID is required")
	}
	_, err := s.submitWrite(ctx, writeReq{deleteID: sessionID})
	return err
}

// PruneOlderThan deletes all sessions (and their child rows) whose started_at
// timestamp is older than days days, returning the number of pruned sessions.
func (s *Store) PruneOlderThan(ctx context.Context, days int) (int64, error) {
	if days < 0 {
		return 0, errors.New("store: days must be non-negative")
	}
	cutoff := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour).UnixNano()
	return s.submitWrite(ctx, writeReq{pruneBeforeNS: &cutoff})
}

func (s *Store) execDeleteSession(sessionID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: begin delete session: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	for _, q := range []string{
		`DELETE FROM events WHERE session_id = ?`,
		`DELETE FROM flows WHERE session_id = ?`,
		`DELETE FROM findings WHERE session_id = ?`,
		`DELETE FROM grants WHERE session_id = ?`,
		`DELETE FROM sessions WHERE id = ?`,
	} {
		if _, err = tx.Exec(q, sessionID); err != nil {
			return fmt.Errorf("store: delete session %q: %w", sessionID, err)
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("store: commit delete session: %w", err)
	}
	return nil
}

func (s *Store) execPruneBefore(cutoffNS int64) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("store: begin prune: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	for _, q := range []string{
		`DELETE FROM events WHERE session_id IN (SELECT id FROM sessions WHERE started_at < ?)`,
		`DELETE FROM flows WHERE session_id IN (SELECT id FROM sessions WHERE started_at < ?)`,
		`DELETE FROM findings WHERE session_id IN (SELECT id FROM sessions WHERE started_at < ?)`,
		`DELETE FROM grants WHERE session_id IN (SELECT id FROM sessions WHERE started_at < ?)`,
	} {
		if _, err = tx.Exec(q, cutoffNS); err != nil {
			return 0, fmt.Errorf("store: prune child rows: %w", err)
		}
	}

	res, err := tx.Exec(`DELETE FROM sessions WHERE started_at < ?`, cutoffNS)
	if err != nil {
		return 0, fmt.Errorf("store: prune sessions: %w", err)
	}
	affected, _ := res.RowsAffected()
	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: commit prune: %w", err)
	}
	return affected, nil
}

// Close flushes queued writes, stops the writer goroutine, and closes the DB.
func (s *Store) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	close(s.writeCh)
	s.closeMu.Unlock()

	<-s.doneCh
	return s.db.Close()
}

// GetSession returns the persisted SessionRecord for sessionID.
func (s *Store) GetSession(ctx context.Context, sessionID string) (SessionRecord, error) {
	var rec SessionRecord
	var capsJSON string
	var startedNS, endedNS int64

	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, command, profile, capabilities_json, lost, started_at, ended_at FROM sessions WHERE id = ?`,
		sessionID,
	).Scan(&rec.ID, &rec.Command, &rec.Profile, &capsJSON, &rec.Lost, &startedNS, &endedNS)
	if err != nil {
		return SessionRecord{}, fmt.Errorf("store: get session %q: %w", sessionID, err)
	}
	if capsJSON != "" && capsJSON != "null" {
		if uErr := json.Unmarshal([]byte(capsJSON), &rec.Capabilities); uErr != nil {
			return SessionRecord{}, fmt.Errorf("store: unmarshal capabilities: %w", uErr)
		}
	}
	rec.StartedAt = time.Unix(0, startedNS).UTC()
	if endedNS > 0 {
		rec.EndedAt = time.Unix(0, endedNS).UTC()
	}
	return rec, nil
}

// ListEvents returns all recorded CallRecords for sessionID ordered by seq, id.
func (s *Store) ListEvents(ctx context.Context, sessionID string) ([]interceptor.CallRecord, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT session_id, schema_version, seq, ts, engine, source,
			pid, ppid, tid, comm, exe, exe_hash,
			category, resource_class, event_type, path, fd,
			addr, port, data_size, result, redacted_argv_json, decision, dry_run
		 FROM events WHERE session_id = ? ORDER BY seq ASC, id ASC`,
		sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list events: %w", err)
	}
	defer rows.Close()

	var out []interceptor.CallRecord
	for rows.Next() {
		var ev interceptor.CallRecord
		var tsNS int64
		var eng, cat, dec, argvJSON string
		var port, dry int
		if err := rows.Scan(
			&ev.SessionID, &ev.SchemaVersion, &ev.Seq, &tsNS, &eng, &ev.Source,
			&ev.PID, &ev.PPID, &ev.TID, &ev.Comm, &ev.Exe, &ev.ExeHash,
			&cat, &ev.ResourceClass, &ev.Type, &ev.Path, &ev.FD,
			&ev.Addr, &port, &ev.DataSize, &ev.Result, &argvJSON, &dec, &dry,
		); err != nil {
			return nil, fmt.Errorf("store: scan event: %w", err)
		}
		ev.Timestamp = time.Unix(0, tsNS).UTC()
		ev.Engine = interceptor.EngineType(eng)
		ev.Category = interceptor.EventCategory(cat)
		ev.Decision = parseDecision(dec)
		ev.Port = uint16(port)
		ev.DryRun = dry != 0
		if argvJSON != "" && argvJSON != "null" {
			if uErr := json.Unmarshal([]byte(argvJSON), &ev.RedactedArgv); uErr != nil {
				return nil, fmt.Errorf("store: unmarshal redacted_argv: %w", uErr)
			}
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func parseDecision(s string) interceptor.PolicyDecision {
	switch s {
	case "Allow":
		return interceptor.DecisionAllow
	case "Deny":
		return interceptor.DecisionDeny
	case "AllowAndLog":
		return interceptor.DecisionAllowAndLog
	case "Freeze":
		return interceptor.DecisionFreeze
	case "Dump":
		return interceptor.DecisionDump
	case "Kill":
		return interceptor.DecisionKill
	default:
		return interceptor.DecisionAllow
	}
}

// ListFlows returns all recorded FlowRecords for sessionID.
func (s *Store) ListFlows(ctx context.Context, sessionID string) ([]FlowRecord, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT session_id, pid, src_addr, dst_addr, dst_port, proto, bytes_sent, bytes_recv, ts
		 FROM flows WHERE session_id = ? ORDER BY id ASC`,
		sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list flows: %w", err)
	}
	defer rows.Close()

	var out []FlowRecord
	for rows.Next() {
		var f FlowRecord
		var port int
		var tsNS int64
		if err := rows.Scan(&f.SessionID, &f.PID, &f.SrcAddr, &f.DstAddr, &port, &f.Proto, &f.BytesSent, &f.BytesRecv, &tsNS); err != nil {
			return nil, fmt.Errorf("store: scan flow: %w", err)
		}
		f.DstPort = uint16(port)
		f.Timestamp = time.Unix(0, tsNS).UTC()
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListFindings returns all recorded FindingRecords for sessionID.
func (s *Store) ListFindings(ctx context.Context, sessionID string) ([]FindingRecord, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT session_id, rule_id, severity, resource_class, title, detail, ts
		 FROM findings WHERE session_id = ? ORDER BY id ASC`,
		sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list findings: %w", err)
	}
	defer rows.Close()

	var out []FindingRecord
	for rows.Next() {
		var f FindingRecord
		var tsNS int64
		if err := rows.Scan(&f.SessionID, &f.RuleID, &f.Severity, &f.ResourceClass, &f.Title, &f.Detail, &tsNS); err != nil {
			return nil, fmt.Errorf("store: scan finding: %w", err)
		}
		f.Timestamp = time.Unix(0, tsNS).UTC()
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListGrants returns all recorded GrantRecords for sessionID.
func (s *Store) ListGrants(ctx context.Context, sessionID string) ([]GrantRecord, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT session_id, subject, resource_class, action, expires_at, created_at
		 FROM grants WHERE session_id = ? ORDER BY id ASC`,
		sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list grants: %w", err)
	}
	defer rows.Close()

	var out []GrantRecord
	for rows.Next() {
		var g GrantRecord
		var expNS, createdNS int64
		if err := rows.Scan(&g.SessionID, &g.Subject, &g.ResourceClass, &g.Action, &expNS, &createdNS); err != nil {
			return nil, fmt.Errorf("store: scan grant: %w", err)
		}
		if expNS > 0 {
			g.ExpiresAt = time.Unix(0, expNS).UTC()
		}
		g.CreatedAt = time.Unix(0, createdNS).UTC()
		out = append(out, g)
	}
	return out, rows.Err()
}

// BuildReport queries all session, event, flow, finding, and grant rows for sessionID.
func (s *Store) BuildReport(ctx context.Context, sessionID string) (SessionReport, error) {
	sess, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return SessionReport{}, err
	}
	events, err := s.ListEvents(ctx, sessionID)
	if err != nil {
		return SessionReport{}, err
	}
	flows, err := s.ListFlows(ctx, sessionID)
	if err != nil {
		return SessionReport{}, err
	}
	findings, err := s.ListFindings(ctx, sessionID)
	if err != nil {
		return SessionReport{}, err
	}
	grants, err := s.ListGrants(ctx, sessionID)
	if err != nil {
		return SessionReport{}, err
	}
	return SessionReport{
		Session:  sess,
		Events:   events,
		Flows:    flows,
		Findings: findings,
		Grants:   grants,
	}, nil
}
