// Package services implements the business logic for the application.
// Пакет services реализует бизнес-логику приложения.
package services

import (
	"auth_gateway/internal/database/sqlc"
	"context"
	"database/sql"

	"github.com/google/uuid"
)

// UserService handles user-related operations.
// UserService обрабатывает операции, связанные с пользователями.
type UserService struct {
	db *sql.DB
}

// NewUserService creates a new instance of UserService.
// NewUserService создает новый экземпляр UserService.
func NewUserService(db *sql.DB) *UserService {
	return &UserService{db: db}
}

// GetData retrieves user data by ID.
// GetData получает данные пользователя по ID.
func (service *UserService) GetData(ctx context.Context, id uuid.UUID) (*sqlc.GetUserDataRow, error) {
	data, err := sqlc.New(service.db).GetUserData(ctx, id)

	user := &sqlc.GetUserDataRow{
		ID:        data.ID,
		Username:  data.Username,
		Email:     data.Email,
		CreatedAt: data.CreatedAt,
		IsAdmin:   data.IsAdmin,
	}

	return user, err
}

// GetCreds retrieves user credentials by ID.
// GetCreds получает учетные данные пользователя по ID.
func (service *UserService) GetCreds(ctx context.Context, id uuid.UUID) (*sqlc.GetUserCredentialsRow, error) {
	data, err := sqlc.New(service.db).GetUserCredentials(ctx, id)

	user := &sqlc.GetUserCredentialsRow{
		ID:           data.ID,
		Username:     data.Username,
		Email:        data.Email,
		PasswordHash: data.PasswordHash,
		IsAdmin:      data.IsAdmin,
	}

	return user, err
}

// GetCredsByUsername retrieves user credentials by username.
// GetCredsByUsername получает учетные данные пользователя по имени пользователя.
func (service *UserService) GetCredsByUsername(ctx context.Context, username string) (*sqlc.GetUserCredentialsRow, error) {
	data, err := sqlc.New(service.db).GetUserCredentialsByUsername(ctx, username)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}

		return nil, err
	}

	user := &sqlc.GetUserCredentialsRow{
		ID:           data.ID,
		Username:     data.Username,
		Email:        data.Email,
		PasswordHash: data.PasswordHash,
		IsAdmin:      data.IsAdmin,
	}

	return user, nil
}

// GetCredsByEmail retrieves user credentials by email.
// GetCredsByEmail получает учетные данные пользователя по email.
func (service *UserService) GetCredsByEmail(ctx context.Context, email string) (*sqlc.GetUserCredentialsRow, error) {
	data, err := sqlc.New(service.db).GetUserCredentialsByEmail(ctx, email)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}

		return nil, err
	}

	user := &sqlc.GetUserCredentialsRow{
		ID:           data.ID,
		Username:     data.Username,
		Email:        data.Email,
		PasswordHash: data.PasswordHash,
		IsAdmin:      data.IsAdmin,
	}

	return user, nil
}

func (service *UserService) ExistsByUsername(ctx context.Context, username string) (bool, error) {
	_, err := sqlc.New(service.db).GetUserCredentialsByUsername(ctx, username)

	if err == nil {
		return true, nil
	}

	if err == sql.ErrNoRows {
		return false, nil
	}

	return false, err
}

func (service *UserService) ExistsByEmail(ctx context.Context, email string) (bool, error) {
	_, err := sqlc.New(service.db).GetUserCredentialsByEmail(ctx, email)

	if err == nil {
		return true, nil
	}

	if err == sql.ErrNoRows {
		return false, nil
	}

	return false, err
}

// Create creates a new user with the provided parameters.
// Create создает нового пользователя с переданными параметрами.
func (service *UserService) Create(ctx context.Context, input sqlc.CreateUserParams) (*sqlc.User, error) {
	data, err := sqlc.New(service.db).CreateUser(ctx, input)

	user := &sqlc.User{
		ID:           data.ID,
		Username:     data.Username,
		Email:        data.Email,
		PasswordHash: data.PasswordHash,
		CreatedAt:    data.CreatedAt,
		IsAdmin:      data.IsAdmin,
	}

	return user, err
}

// UpdatePass updates the user's password.
// UpdatePass обновляет пароль пользователя.
func (service *UserService) UpdatePass(ctx context.Context, input sqlc.UpdateUserPasswordParams) error {
	err := sqlc.New(service.db).UpdateUserPassword(ctx, input)

	return err
}
