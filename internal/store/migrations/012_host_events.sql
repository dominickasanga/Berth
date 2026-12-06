-- What the host watch noticed: sudo and account changes, Docker events, new listening ports. One row per event.
-- key is unique, so an event seen twice is one row; emailed_at and digested_at say what was sent. Rows with
-- severity 'marker' are bookkeeping (a detector's first run, a day's digest), not events.
CREATE TABLE host_events (
    id          BIGSERIAL PRIMARY KEY,
    key         TEXT NOT NULL UNIQUE,
    at          TIMESTAMPTZ NOT NULL,
    kind        TEXT NOT NULL,
    severity    TEXT NOT NULL,   -- alert (emailed at once), digest (in the daily digest) or marker
    summary     TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    emailed_at  TIMESTAMPTZ,
    digested_at TIMESTAMPTZ
);
CREATE INDEX host_events_at ON host_events (at DESC);
