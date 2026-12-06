-- SSH logins Berth has already emailed about, by a key made of time, user, address and port, so a restart never
-- repeats an email and a login during an update is not lost. The row '~baseline' marks that the first run happened.
CREATE TABLE ssh_login_notified (
    key TEXT PRIMARY KEY,
    at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
