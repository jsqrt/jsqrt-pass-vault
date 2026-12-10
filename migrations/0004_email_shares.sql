-- Sharing by email: a person outside the workspace reads chosen entries after a code sent to their address.
-- A share has its own AES key. Entries are copied under that key in the sharer's browser (`head` for what is
-- listed, one row per secret field so each reveal is a counted request). The share key is kept twice: sealed with
-- every covered folder's key (share_scopes), so members can keep the copies current, and as `escrow`, sealed with
-- the secret from the emailed link and then wrapped for the server key. The server stores ciphertext only.

CREATE TABLE shares (
  id TEXT PRIMARY KEY,
  ws_id TEXT NOT NULL REFERENCES workspaces(id),
  email TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('entry','folder')),
  target_id TEXT NOT NULL,          -- the entry, or the folder at the root of what is shared
  scope_id TEXT NOT NULL,           -- the folder key that target lives under: who holds it sees the share
  auth_hash TEXT NOT NULL,          -- SHA-256 of the token derived from the link secret
  escrow TEXT NOT NULL,             -- emptied when the share ends
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  ended_at INTEGER,
  end_reason TEXT                   -- 'revoked' | 'expired' | 'deleted'
);
CREATE INDEX shares_ws ON shares(ws_id, ended_at);
CREATE INDEX shares_target ON shares(target_id);

CREATE TABLE share_scopes (
  share_id TEXT NOT NULL REFERENCES shares(id),
  scope_id TEXT NOT NULL,
  key_version INTEGER NOT NULL,
  wrapped TEXT NOT NULL,            -- the share key sealed with this folder's key
  PRIMARY KEY (share_id, scope_id)
);
CREATE INDEX share_scopes_scope ON share_scopes(scope_id);

CREATE TABLE share_items (
  share_id TEXT NOT NULL REFERENCES shares(id),
  node_id TEXT NOT NULL,
  scope_id TEXT NOT NULL,
  head TEXT NOT NULL,
  PRIMARY KEY (share_id, node_id)
);
CREATE INDEX share_items_node ON share_items(node_id);

-- Kept (without ciphertext) after the share ends: the counters say which passwords were seen and should be changed.
CREATE TABLE share_secrets (
  share_id TEXT NOT NULL REFERENCES shares(id),
  node_id TEXT NOT NULL,
  field_id TEXT NOT NULL,
  ct TEXT NOT NULL,
  views INTEGER NOT NULL DEFAULT 0,
  last_view INTEGER,
  last_ip TEXT,
  PRIMARY KEY (share_id, node_id, field_id)
);

CREATE TABLE share_codes (
  share_id TEXT PRIMARY KEY REFERENCES shares(id),
  code_hash TEXT NOT NULL,
  sent_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE share_sessions (
  token_hash TEXT PRIMARY KEY,
  share_id TEXT NOT NULL REFERENCES shares(id),
  ip TEXT,
  expires_at INTEGER NOT NULL
);
CREATE INDEX share_sessions_share ON share_sessions(share_id);
