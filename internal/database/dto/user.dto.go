// Package dto contains Data Transfer Objects for database interactions.
// Пакет dto содержит объекты передачи данных (Data Transfer Objects) для взаимодействия с базой данных.
package dto

import (
	"time"

	"github.com/google/uuid"
)

// UserData represents the public user information.
// UserData представляет публичную информацию о пользователе.
type UserData struct {
	ID        uuid.UUID `db:"id" json:"id"`
	Username  string    `db:"username" json:"username"`
	Email     string    `db:"email" json:"email"`
	CreatedAt time.Time `db:"created_at" json:"created_at"`
	IsAdmin   bool      `db:"is_admin" json:"is_admin"`
}
