// Package authmw provides authentication and authorization middleware.
// Пакет authmw предоставляет middleware для аутентификации и авторизации.
package authmw

import (
	"auth_gateway/internal/auth/services"
	appdeps "auth_gateway/internal/deps"
	"context"
	"time"

	jwtware "github.com/gofiber/contrib/jwt"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/log"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type AuthMiddleware struct {
	deps             *appdeps.AppDeps
	blacklistService *services.TokenBlacklistService
}

func NewAuthMiddleware(deps *appdeps.AppDeps, blacklistService *services.TokenBlacklistService) *AuthMiddleware {
	return &AuthMiddleware{deps: deps, blacklistService: blacklistService}
}

// Protected returns a middleware that protects routes by verifying the JWT access token.
// Protected возвращает middleware, который защищает маршруты, проверяя JWT токен доступа.
func (mw *AuthMiddleware) Protected() fiber.Handler {
	return jwtware.New(jwtware.Config{
		SigningKey: jwtware.SigningKey{Key: []byte(mw.deps.AppConfig.JwtSecret)},
		SuccessHandler: func(c *fiber.Ctx) error {
			if err := mw.ensureAccessToken(c); err != nil {
				return mw.jwtError(c, err)
			}
			return c.Next()
		},
		ErrorHandler: mw.jwtError,
	})
}

// IsAdmin returns a middleware that restricts access to admin users.
// It verifies the JWT access token and checks the 'is_admin' claim.
// IsAdmin возвращает middleware, ограничивающий доступ только для администраторов.
// Проверяет JWT токен доступа и claim 'is_admin'.
func (mw *AuthMiddleware) IsAdmin() fiber.Handler {
	return jwtware.New(jwtware.Config{
		SigningKey: jwtware.SigningKey{Key: []byte(mw.deps.AppConfig.JwtSecret)},
		SuccessHandler: func(c *fiber.Ctx) error {
			if err := mw.ensureAccessToken(c); err != nil {
				return mw.jwtError(c, err)
			}
			if err := mw.ensureAdmin(c); err != nil {
				return mw.jwtError(c, err)
			}
			return c.Next()
		},
		ErrorHandler: mw.jwtError,
	})
}

func (mw *AuthMiddleware) jwtError(c *fiber.Ctx, err error) error {
	if err.Error() == "Missing or malformed JWT" {
		return c.Status(fiber.StatusBadRequest).
			JSON(fiber.Map{"status": "error", "message": "Missing or malformed JWT", "data": nil})
	}
	return c.Status(fiber.StatusUnauthorized).
		JSON(fiber.Map{"status": "error", "message": "Invalid or expired JWT", "data": nil})
}

func (mw *AuthMiddleware) ensureAccessToken(c *fiber.Ctx) error {
	token, ok := c.Locals("user").(*jwt.Token)
	if !ok {
		return fiber.ErrUnauthorized
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return fiber.ErrUnauthorized
	}

	if isAccess, ok := claims["access"].(bool); !ok || !isAccess {
		return fiber.ErrUnauthorized
	}

	jti, ok := claims["jti"].(string)

	if !ok || jti == "" {
		return fiber.NewError(401, "missing or invalid jti")
	}

	iat, ok := claims["iat"].(float64)
	if !ok {
		return fiber.NewError(401, "missing required claim: iat")
	}

	userIDStr, ok := claims["user_id"].(string)

	if !ok {
		return fiber.NewError(401, "missing user_id claim")
	}

	userID, err := uuid.Parse(userIDStr)

	if err != nil {
		return fiber.NewError(401, "invalid user_id format")
	}

	ctx, cancel := context.WithTimeout(c.UserContext(), time.Duration(mw.deps.AppConfig.CtxTimeout)*time.Second)
	defer cancel()

	isBlacklisted, err := mw.blacklistService.IsBlacklisted(ctx, jti, iat, userID)

	if err != nil {
		log.Error("Failed ensuring access token", err)
		if mw.deps.AppConfig.JwtBlacklistFailMode == "closed" {
			return fiber.NewError(503, "Service temporarily unavailable")
		}
		return nil
	}

	if isBlacklisted == true {
		return fiber.NewError(401, "Token has been revoked")
	}

	return nil
}

func (mw *AuthMiddleware) ensureAdmin(c *fiber.Ctx) error {
	token, ok := c.Locals("user").(*jwt.Token)
	if !ok {
		return fiber.ErrUnauthorized
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return fiber.ErrUnauthorized
	}

	if isAdmin, ok := claims["is_admin"].(bool); !ok || !isAdmin {
		return fiber.ErrUnauthorized
	}

	return nil
}
