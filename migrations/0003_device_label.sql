-- The invited person names their own device when registering; the owner no longer types it.
ALTER TABLE users ADD COLUMN device_label TEXT NOT NULL DEFAULT '';
