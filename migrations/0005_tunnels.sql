-- Secure tunnel: the opposite direction of a share by email. A member opens a tunnel for an address; anyone with
-- the tunnel's link can send text and files into it, and only that address reads them, after a code sent to it.
-- Each delivery ("drop") has its own AES key made in the sender's browser. That key is stored as `escrow`: sealed
-- with the secret from the link and then wrapped for the server key, exactly like a share's. Text, file names and
-- file contents are ciphertext under the drop key; a file is stored in pieces because of the row size limit.

CREATE TABLE tunnels (
  id TEXT PRIMARY KEY,
  ws_id TEXT NOT NULL REFERENCES workspaces(id),
  email TEXT NOT NULL,              -- who reads what is sent; shown in full to whoever opens the link
  label TEXT NOT NULL DEFAULT '',   -- what is being asked for, shown to the sender
  auth_hash TEXT NOT NULL,          -- SHA-256 of the token derived from the link secret
  link_sealed TEXT NOT NULL,        -- the link secret sealed with the workspace's directory key; emptied at the end
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  ended_at INTEGER,
  end_reason TEXT,                  -- 'revoked' | 'expired'
  drops_total INTEGER NOT NULL DEFAULT 0,
  opens INTEGER NOT NULL DEFAULT 0,
  last_open INTEGER
);
CREATE INDEX tunnels_ws ON tunnels(ws_id, ended_at);

CREATE TABLE tunnel_drops (
  id TEXT PRIMARY KEY,
  tunnel_id TEXT NOT NULL REFERENCES tunnels(id),
  created_at INTEGER NOT NULL,
  ip TEXT,
  escrow TEXT NOT NULL,
  head TEXT NOT NULL,               -- ciphertext: the text and the list of files
  files TEXT NOT NULL,              -- JSON array: how many pieces each file has
  size INTEGER NOT NULL,            -- bytes of file content, as declared by the sender
  complete INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX tunnel_drops_tunnel ON tunnel_drops(tunnel_id);

CREATE TABLE tunnel_chunks (
  drop_id TEXT NOT NULL REFERENCES tunnel_drops(id),
  file_no INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  ct TEXT NOT NULL,
  PRIMARY KEY (drop_id, file_no, seq)
);

CREATE TABLE tunnel_codes (
  tunnel_id TEXT PRIMARY KEY REFERENCES tunnels(id),
  code_hash TEXT NOT NULL,
  sent_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE tunnel_sessions (
  token_hash TEXT PRIMARY KEY,
  tunnel_id TEXT NOT NULL REFERENCES tunnels(id),
  ip TEXT,
  expires_at INTEGER NOT NULL
);
CREATE INDEX tunnel_sessions_tunnel ON tunnel_sessions(tunnel_id);
