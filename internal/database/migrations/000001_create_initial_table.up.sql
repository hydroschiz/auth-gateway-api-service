CREATE EXTENSION IF NOT EXISTS pgcrypto;
SELECT * FROM pg_timezone_names;
ALTER DATABASE auth_db SET timezone TO 'Europe/Moscow';

CREATE TABLE users (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        username text NOT NULL,
        email text NOT NULL,
        password_hash text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        is_admin boolean NOT NULL DEFAULT false
);


CREATE INDEX idx_users_id ON "users" (id);
CREATE UNIQUE INDEX idx_users_username ON "users" (username);
CREATE UNIQUE INDEX idx_users_email ON "users" (email);
CREATE INDEX idx_users_is_admin ON "users" (is_admin);
