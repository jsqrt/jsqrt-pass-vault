-- Workspaces: one deployment hosts many isolated workspaces.
-- Every user, key, invite, scope, access request and audit row now belongs to a workspace.
-- An installation that was set up before this migration becomes a single workspace and keeps its data.

CREATE TABLE workspaces (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  dir_scope TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

INSERT INTO workspaces (id, name, dir_scope, created_at)
SELECT lower(hex(randomblob(16))), 'Workspace',
       (SELECT v FROM meta WHERE k = 'dir_scope'),
       CAST((SELECT v FROM meta WHERE k = 'setup_done') AS INTEGER)
WHERE EXISTS (SELECT 1 FROM meta WHERE k = 'setup_done');

-- users.email was unique globally; it becomes unique per workspace. SQLite cannot drop a constraint, so the
-- table is rebuilt. keys references users and grants references keys, so those two are set aside in plain
-- copies, dropped child-first, and rebuilt once the new users table is in place.
CREATE TABLE users_new (
  id TEXT PRIMARY KEY,
  ws_id TEXT NOT NULL REFERENCES workspaces(id),
  email TEXT NOT NULL,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner','admin','editor')),
  status TEXT NOT NULL CHECK (status IN ('pending_key','active','blocked')),
  initial_scopes TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  UNIQUE (ws_id, email)
);
INSERT INTO users_new (id, ws_id, email, name, role, status, initial_scopes, created_at)
SELECT id, (SELECT id FROM workspaces LIMIT 1), email, name, role, status, initial_scopes, created_at FROM users;

CREATE TABLE keys_copy AS SELECT * FROM keys;
CREATE TABLE grants_copy AS SELECT * FROM grants;
DROP TABLE grants;
DROP TABLE keys;
DROP TABLE users;
ALTER TABLE users_new RENAME TO users;

CREATE TABLE keys (
  id TEXT PRIMARY KEY,
  ws_id TEXT NOT NULL REFERENCES workspaces(id),
  user_id TEXT NOT NULL REFERENCES users(id),
  public_jwk TEXT NOT NULL,
  cert TEXT NOT NULL,
  issuer_key_id TEXT,
  label TEXT NOT NULL DEFAULT '',
  is_recovery INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL CHECK (status IN ('active','blocked')),
  first_ip TEXT,
  last_ip TEXT,
  created_at INTEGER NOT NULL,
  last_seen INTEGER,
  blocked_at INTEGER
);
INSERT INTO keys (id, ws_id, user_id, public_jwk, cert, issuer_key_id, label, is_recovery, status, first_ip, last_ip, created_at, last_seen, blocked_at)
SELECT id, (SELECT id FROM workspaces LIMIT 1), user_id, public_jwk, cert, issuer_key_id, label, is_recovery, status, first_ip, last_ip, created_at, last_seen, blocked_at FROM keys_copy;
CREATE INDEX keys_user ON keys(user_id);
CREATE INDEX keys_ws ON keys(ws_id);

CREATE TABLE grants (
  scope_id TEXT NOT NULL REFERENCES scopes(id),
  key_id TEXT NOT NULL REFERENCES keys(id),
  key_version INTEGER NOT NULL,
  wrapped TEXT NOT NULL,
  PRIMARY KEY (scope_id, key_id)
);
INSERT INTO grants (scope_id, key_id, key_version, wrapped) SELECT scope_id, key_id, key_version, wrapped FROM grants_copy;
CREATE INDEX grants_key ON grants(key_id);
DROP TABLE grants_copy;
DROP TABLE keys_copy;

-- The remaining tables only gain a column.
ALTER TABLE invites ADD COLUMN ws_id TEXT REFERENCES workspaces(id);
ALTER TABLE scopes ADD COLUMN ws_id TEXT REFERENCES workspaces(id);
ALTER TABLE access_requests ADD COLUMN ws_id TEXT REFERENCES workspaces(id);
ALTER TABLE audit ADD COLUMN ws_id TEXT;

UPDATE invites SET ws_id = (SELECT id FROM workspaces LIMIT 1);
UPDATE scopes SET ws_id = (SELECT id FROM workspaces LIMIT 1);
UPDATE access_requests SET ws_id = (SELECT id FROM workspaces LIMIT 1);
UPDATE audit SET ws_id = (SELECT id FROM workspaces LIMIT 1);

CREATE INDEX invites_ws ON invites(ws_id);
CREATE INDEX scopes_ws ON scopes(ws_id);
CREATE INDEX access_requests_ws ON access_requests(ws_id, status);
CREATE INDEX audit_ws ON audit(ws_id, id);

DROP TABLE meta;
