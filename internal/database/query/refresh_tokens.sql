-- name: CreateRefreshToken :one
INSERT INTO refresh_tokens (
        token_hash,
        user_id,
        jti,
        parent_jti,
        expires_at,
        user_agent,
        ip_address
) VALUES (
        $1, $2, $3, $4, $5, $6, $7
)
RETURNING *;

-- name: GetRefreshTokenByJTI :one
SELECT * FROM refresh_tokens
WHERE jti = $1
        AND NOT revoked
        AND expires_at > NOW()
LIMIT 1;

-- name: GetRefreshTokenByJTIIncludingRevoked :one
SELECT * FROM refresh_tokens
WHERE jti = $1
LIMIT 1;

-- name: RevokeRefreshToken :exec
UPDATE refresh_tokens
SET revoked = TRUE,
        revoked_at = now()
WHERE jti = $1 AND NOT revoked;

-- name: RevokeTokenFamily :exec
WITH RECURSIVE token_family AS (
        -- Base: reused token
        SELECT refresh_tokens.jti, refresh_tokens.parent_jti
        FROM refresh_tokens 
        WHERE refresh_tokens.jti = $1

        UNION

        --Recursion: all children
        SELECT rt.jti, rt.parent_jti
        FROM refresh_tokens rt
        INNER JOIN token_family tf ON rt.parent_jti = tf.jti
)
UPDATE refresh_tokens 
SET revoked = TRUE,
        revoked_at = NOW()
WHERE refresh_tokens.jti IN (SELECT jti FROM token_family);

-- name: GetUserRefreshTokens :many
SELECT * FROM refresh_tokens
WHERE user_id = $1
        AND NOT revoked
        AND expires_at > NOW()
ORDER BY created_at DESC;

-- name: RevokeAllUserTokens :exec
UPDATE refresh_tokens
SET revoked = TRUE,
        revoked_at = NOW()
WHERE user_id = $1
        AND NOT revoked;

-- name: DeleteExpiredRefreshTokens :exec
DELETE FROM refresh_tokens
WHERE expires_at < NOW() - INTERVAL '30 days';

-- name: UpdateLastUsedAt :exec
UPDATE refresh_tokens
SET last_used_at = NOW()
WHERE jti = $1;