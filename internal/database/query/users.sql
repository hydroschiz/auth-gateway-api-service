-- name: CreateUser :one
INSERT INTO users (
        username, email, password_hash
) VALUES (
        $1, $2, $3
)
RETURNING *;

-- name: CreateSuperUser :one
INSERT INTO users (
        username, email, password_hash, is_admin
) VALUES (
        $1, $2, $3, true
)
RETURNING *;

-- name: GetAllUsers :many
SELECT id, username, email, created_at, is_admin FROM users 
ORDER BY created_at;

-- name: GetUserData :one
SELECT id, username, email, created_at, is_admin FROM users 
WHERE id = $1 LIMIT 1;

-- name: GetUserCredentials :one
SELECT id, username, email, password_hash, is_admin FROM users 
WHERE id = $1 LIMIT 1;

-- name: GetUserCredentialsByUsername :one
SELECT id, username, email, password_hash, is_admin FROM users 
WHERE username = $1 LIMIT 1;

-- name: GetUserCredentialsByEmail :one
SELECT id, username, email, password_hash, is_admin FROM users 
WHERE email = $1 LIMIT 1;

-- name: UpdateUserPassword :exec
UPDATE users
        set password_hash = $2
WHERE id = $1;


-- name: DeleteUser :exec
DELETE FROM users
WHERE id = $1;