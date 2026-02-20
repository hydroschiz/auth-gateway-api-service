CREATE TABLE refresh_tokens (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        token_hash TEXT NOT NULL UNIQUE,
        user_id UUID NOT NULL,
        jti UUID NOT NULL UNIQUE,
        parent_jti UUID NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        expires_at TIMESTAMPTZ NOT NULL,
        revoked_at TIMESTAMPTZ NULL,
        last_used_at TIMESTAMPTZ NULL,
        revoked BOOLEAN NOT NULL DEFAULT FALSE,
        user_agent TEXT NULL,
        ip_address INET NULL,
        CONSTRAINT fk_refresh_tokens_user_id 
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        CONSTRAINT fk_refresh_tokens_parent_jti
        FOREIGN KEY (parent_jti) REFERENCES refresh_tokens(jti) ON DELETE SET NULL,
        CONSTRAINT chk_expires_at CHECK (expires_at > created_at),
        CONSTRAINT chk_revoked_at CHECK (
                (revoked = FALSE AND revoked_at IS NULL) or
                (revoked = TRUE AND revoked_at IS NOT NULL)
        )
);

CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_tokens_jti ON refresh_tokens(jti);
CREATE INDEX idx_refresh_tokens_token_hash ON refresh_tokens(token_hash);
CREATE INDEX idx_refresh_tokens_expires_at 
ON refresh_tokens(expires_at)
WHERE NOT revoked AND expires_at > NOW();
