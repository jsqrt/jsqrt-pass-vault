-- Vault schema. The server never sees plaintext: every `ct` column is
-- AES-256-GCM ciphertext produced in the browser. Folder names, tree
-- structure, order and timestamps live inside ciphertext of the "dir" scope.

CREATE TABLE meta (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner','admin','editor')),
  status TEXT NOT NULL CHECK (status IN ('pending_key','active','blocked')),
  initial_scopes TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL
);

CREATE TABLE keys (
  id TEXT PRIMARY KEY,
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
CREATE INDEX keys_user ON keys(user_id);

CREATE TABLE invites (
  token_hash TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','editor')),
  scopes TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);

CREATE TABLE scopes (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('dir','folder')),
  key_version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE grants (
  scope_id TEXT NOT NULL REFERENCES scopes(id),
  key_id TEXT NOT NULL REFERENCES keys(id),
  key_version INTEGER NOT NULL,
  wrapped TEXT NOT NULL,
  PRIMARY KEY (scope_id, key_id)
);
CREATE INDEX grants_key ON grants(key_id);

CREATE TABLE nodes (
  id TEXT PRIMARY KEY,
  scope_id TEXT NOT NULL REFERENCES scopes(id),
  kind TEXT NOT NULL CHECK (kind IN ('folder','entry','template')),
  ver INTEGER NOT NULL DEFAULT 1,
  ct TEXT NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX nodes_scope ON nodes(scope_id);

CREATE TABLE revisions (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL REFERENCES nodes(id),
  scope_id TEXT NOT NULL,
  author_user TEXT NOT NULL,
  seq INTEGER NOT NULL,
  ct TEXT NOT NULL
);
CREATE INDEX revisions_node ON revisions(node_id, seq);

CREATE TABLE access_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  scope_id TEXT NOT NULL,
  ct TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open','granted','declined')),
  created_at INTEGER NOT NULL
);

CREATE TABLE rotations (
  scope_id TEXT NOT NULL,
  reason_key_id TEXT NOT NULL,
  due_at INTEGER NOT NULL,
  done_at INTEGER,
  PRIMARY KEY (scope_id, reason_key_id)
);

CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  user_id TEXT,
  key_id TEXT,
  ip TEXT,
  action TEXT NOT NULL,
  target TEXT
);

CREATE TABLE nonces (
  nonce TEXT PRIMARY KEY,
  exp INTEGER NOT NULL
);
