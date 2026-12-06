package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// HostEvent is something the host watch noticed.
type HostEvent struct {
	ID                    int64
	Key                   string
	At                    time.Time
	Kind, Severity        string // Severity: alert, digest or marker
	Summary, Detail       string
	EmailedAt, DigestedAt *time.Time
}

const hostCols = `id, key, at, kind, severity, summary, detail, emailed_at, digested_at`

func scanHostEvents(rows pgx.Rows) ([]HostEvent, error) {
	defer rows.Close()
	var out []HostEvent
	for rows.Next() {
		var e HostEvent
		if err := rows.Scan(&e.ID, &e.Key, &e.At, &e.Kind, &e.Severity, &e.Summary, &e.Detail, &e.EmailedAt, &e.DigestedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RecordHostEvent stores an event unless one with the same key exists. It returns the stored event and
// whether it was new. silent marks it as already emailed and digested: history and bookkeeping.
func (s *Store) RecordHostEvent(ctx context.Context, e HostEvent, silent bool) (HostEvent, bool, error) {
	var sent *time.Time
	if silent {
		now := time.Now()
		sent = &now
	}
	err := s.Pool.QueryRow(ctx, `INSERT INTO host_events (key, at, kind, severity, summary, detail, emailed_at, digested_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$7) ON CONFLICT (key) DO NOTHING RETURNING `+hostCols,
		e.Key, e.At, e.Kind, e.Severity, e.Summary, e.Detail, sent).
		Scan(&e.ID, &e.Key, &e.At, &e.Kind, &e.Severity, &e.Summary, &e.Detail, &e.EmailedAt, &e.DigestedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) { // already there
			return e, false, nil
		}
		return e, false, err
	}
	return e, true, nil
}

// PendingHostAlerts are the alerts since a time whose email has not gone out (it failed, or Berth stopped first).
func (s *Store) PendingHostAlerts(ctx context.Context, since time.Time) ([]HostEvent, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+hostCols+` FROM host_events
		WHERE severity='alert' AND emailed_at IS NULL AND at >= $1 ORDER BY at, id`, since)
	if err != nil {
		return nil, err
	}
	return scanHostEvents(rows)
}

func (s *Store) MarkHostEmailed(ctx context.Context, id int64) error {
	_, err := s.Pool.Exec(ctx, `UPDATE host_events SET emailed_at = now() WHERE id=$1`, id)
	return err
}

// PendingHostDigest are the digest events not yet sent in a digest.
func (s *Store) PendingHostDigest(ctx context.Context) ([]HostEvent, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+hostCols+` FROM host_events
		WHERE severity='digest' AND digested_at IS NULL ORDER BY at, id`)
	if err != nil {
		return nil, err
	}
	return scanHostEvents(rows)
}

func (s *Store) MarkHostDigested(ctx context.Context, ids []int64) error {
	_, err := s.Pool.Exec(ctx, `UPDATE host_events SET digested_at = now() WHERE id = ANY($1)`, ids)
	return err
}

// RecentHostEvents are the newest events for the Security page. Not listed: the bookkeeping rows, and what
// was recorded silently on a detector's first run (the only rows that are both emailed and digested: an alert
// is never put in a digest, nor a digest line emailed), which would bury real events.
func (s *Store) RecentHostEvents(ctx context.Context, limit int) ([]HostEvent, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+hostCols+` FROM host_events WHERE severity <> 'marker'
		AND NOT (emailed_at IS NOT NULL AND digested_at IS NOT NULL) ORDER BY at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return scanHostEvents(rows)
}

// PruneHostEvents forgets old events. It keeps the rows that mean "already known": ports, first sudo of a
// user, and the baselines, which are few and must not be forgotten or they would alert again.
func (s *Store) PruneHostEvents(ctx context.Context, before time.Time) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM host_events WHERE at < $1 AND kind NOT IN ('port','sudo_user') AND key NOT LIKE '~baseline%'`, before)
	return err
}
