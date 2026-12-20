CREATE TABLE teams (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  code TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX teams_name_lower_idx ON teams (LOWER(name));

CREATE TABLE users (
  id SERIAL PRIMARY KEY,
  username TEXT NOT NULL,
  pass_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  team_id INTEGER REFERENCES teams(id) ON DELETE SET NULL,
  is_admin BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX users_username_lower_idx ON users (LOWER(username));
CREATE INDEX users_team_idx ON users (team_id);

CREATE TABLE readings (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  day INTEGER NOT NULL CHECK (day >= 1 AND day <= 366),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  edited_by_admin BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (user_id, day)
);

CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value JSONB NOT NULL
);

INSERT INTO settings (key, value) VALUES
  ('start_date', '"2026-12-21"'),
  ('end_date', '"2027-01-29"'),
  ('registration_open', 'true'),
  ('allow_makeup', 'false');
