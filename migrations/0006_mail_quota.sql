-- Emails sent per workspace per day (UTC). The row with ws_id '*' counts the whole server.
-- A row is only a counter: no addresses and no content. Rows older than a week are removed by the hourly job.
CREATE TABLE mail_quota (
  ws_id TEXT NOT NULL,
  day   TEXT NOT NULL,          -- YYYY-MM-DD, UTC
  n     INTEGER NOT NULL,
  PRIMARY KEY (ws_id, day)
);
