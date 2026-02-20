// Package authutil contains utility functions for the authentication module.
// Пакет authutil содержит служебные функции для модуля аутентификации.
package authutil

import (
	"errors"
	"time"

	appdeps "auth_gateway/internal/deps"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type AuthUtils struct {
	Deps *appdeps.AppDeps
}

// GenerateAccessToken generates a new JWT access token for a user.
// The token includes claims for user ID, admin status, and expiration.
// GenerateAccessToken генерирует новый JWT токен доступа для пользователя.
// Токен включает claims с ID пользователя, статусом админа и временем истечения.
func (u *AuthUtils) GenerateAccessToken(userID uuid.UUID, isAdmin bool) (string, error) {
	currentTime := time.Now()

	if userID == uuid.Nil {
		return "", errors.New("userID cannot be nil")
	}

	payload := jwt.MapClaims{
		"jti":      uuid.New().String(),
		"iat":      currentTime.Unix(),
		"exp":      currentTime.Add(time.Minute * time.Duration(u.Deps.AppConfig.JwtAccessValidMinutes)).Unix(),
		"access":   true,
		"user_id":  userID.String(),
		"is_admin": isAdmin,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, payload)
	return token.SignedString([]byte(u.Deps.AppConfig.JwtSecret))
}

func (u *AuthUtils) GenerateRefreshTokenWithJTI(userID uuid.UUID, jti uuid.UUID, expiresAt time.Time) (string, error) {
	currentTime := time.Now()

	if userID == uuid.Nil {
		return "", errors.New("userID cannot be nil")
	}
	if jti == uuid.Nil {
		return "", errors.New("jti cannot be nil")
	}
	if expiresAt.Before(currentTime) {
		return "", errors.New("expiresAt cannot be in the past")
	}

	payload := jwt.MapClaims{
		"jti":     jti.String(),
		"iat":     currentTime.Unix(),
		"exp":     expiresAt.Unix(),
		"access":  false,
		"user_id": userID.String(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, payload)
	return token.SignedString([]byte(u.Deps.AppConfig.JwtSecret))
}

// VerifyToken parses and validates a JWT token string.
// It checks the signing method and expiration time.
// VerifyToken парсит и валидирует строку JWT токена.
// Проверяет метод подписи и время истечения.
func (u *AuthUtils) VerifyToken(tokenString string) (jwt.MapClaims, error) {

	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("invalid token signing method")
		}
		return []byte(u.Deps.AppConfig.JwtSecret), nil
	})

	if err != nil {
		return nil, err
	}

	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {

		if jti, ok := claims["jti"].(string); !ok || jti == "" {
			return nil, errors.New("missing required claim: jti")
		}

		if iat, ok := claims["iat"].(float64); !ok {
			return nil, errors.New("missing required claim: iat")
		} else if time.Now().Unix() < int64(iat) {
			return nil, errors.New("token issued in the future")
		}

		if exp, ok := claims["exp"].(float64); ok {
			if time.Now().Unix() > int64(exp) {
				return nil, errors.New("token has expired")
			}
		}

		return claims, nil
	}

	return nil, errors.New("invalid token")
}
