DROP EXTENSION IF EXISTS pgcrypto;

DROP INDEX IF EXISTS idx_users_id, idx_users_username, idx_users_email, idx_users_is_admin;

DROP TABLE IF EXISTS users;