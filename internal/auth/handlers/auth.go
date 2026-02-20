// Package handlers contains the HTTP handlers for authentication.
// Пакет handlers содержит HTTP-хендлеры для аутентификации.
package handlers

import (
	"auth_gateway/internal/auth/services"
	authtypes "auth_gateway/internal/auth/types"
	authutil "auth_gateway/internal/auth/utils"
	"auth_gateway/internal/database/dto"
	"auth_gateway/internal/database/sqlc"
	appdeps "auth_gateway/internal/deps"
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/log"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

type AuthHandler struct {
	userService         *services.UserService
	blacklistService    *services.TokenBlacklistService
	refreshTokenService *services.RefreshTokenService
	deps                *appdeps.AppDeps
	utils               *authutil.AuthUtils
}

func NewAuthHandler(
	userService *services.UserService,
	blacklistService *services.TokenBlacklistService,
	refreshTokenService *services.RefreshTokenService,
	deps *appdeps.AppDeps,
) *AuthHandler {
	return &AuthHandler{
		userService:         userService,
		deps:                deps,
		blacklistService:    blacklistService,
		refreshTokenService: refreshTokenService,
		utils:               &authutil.AuthUtils{Deps: deps},
	}
}

// Signup handles user registration.
// It validates input, hashes the password, creates a new user, and returns the user data.
// Signup обрабатывает регистрацию пользователя.
// Валидирует ввод, хеширует пароль, создает нового пользователя и возвращает данные пользователя.
func (h *AuthHandler) Signup(c *fiber.Ctx) error {
	ctx, cancel := context.WithTimeout(c.UserContext(), time.Duration(h.deps.AppConfig.CtxTimeout)*time.Second)
	defer cancel()

	// JSON parsing
	formData := new(authtypes.SignupInput)
	if err := c.BodyParser(&formData); err != nil {
		log.Errorf("Invalid json: %v", err)
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"status": "error", "message": "Invalid JSON", "data": nil,
		})
	}

	// Form data normalization
	formData.Email = strings.TrimSpace(strings.ToLower(formData.Email))
	formData.Username = strings.TrimSpace(formData.Username)
	formData.Password = strings.TrimSpace(formData.Password)

	// Input validation
	valErrs, err := authutil.ValidateSignupInput(*formData)

	if len(valErrs) != 0 {
		errs := make([]error, 0, len(valErrs))
		for i := range valErrs {
			errs = append(errs, &valErrs[i])
		}

		log.Errorf("Unprocessable Entity: %v", errors.Join(errs...))
		return c.Status(422).JSON(fiber.Map{"status": "error", "message": "Unprocessable Entity", "data": nil})
	} else if err != nil {
		log.Errorf("Internal Validation Error: %v", err)
		return c.Status(500).JSON(fiber.Map{"status": "error", "message": "Internal Validation Error", "data": nil})
	}

	// Password validation
	valErrs = authutil.ValidatePasswordStrength(formData.Password)

	if len(valErrs) != 0 {
		errs := make([]error, 0, len(valErrs))
		for i := range valErrs {
			errs = append(errs, &valErrs[i])
		}
		log.Errorf("Weak password: %v", errors.Join(errs...))
		return c.Status(422).JSON(fiber.Map{"status": "error", "message": "Weak password", "data": nil})
	}

	// Password hashing
	hash, err := authutil.HashPassword(formData.Password)
	if err != nil {
		log.Errorf("Review your input: %v", err)
		return c.Status(500).JSON(fiber.Map{"status": "error", "message": "Review your input", "data": nil})
	}

	// Checking if username/email already taken
	usernameTaken, err := h.userService.ExistsByUsername(ctx, formData.Username)
	if usernameTaken {
		log.Errorf("Username already taken: %v", errors.New("username already taken"))
		return c.Status(409).JSON(fiber.Map{"status": "error", "message": "conflict", "data": nil})
	}
	if err != nil {
		log.Errorf("Internal Server Error: %v", err)
		return c.Status(500).JSON(fiber.Map{"status": "error", "message": "Internal Server Error", "data": nil})
	}

	emailTaken, err := h.userService.ExistsByEmail(ctx, formData.Email)
	if emailTaken {
		log.Errorf("conflict: %v", errors.New("email already taken"))
		return c.Status(409).JSON(fiber.Map{"status": "error", "message": "conflict", "data": nil})
	}
	if err != nil {
		log.Errorf("Internal Server Error: %v", err)
		return c.Status(500).JSON(fiber.Map{"status": "error", "message": "Internal Server Error", "data": nil})
	}

	// Creating a new user
	user, err := h.userService.Create(ctx, sqlc.CreateUserParams{
		Username:     formData.Username,
		Email:        formData.Email,
		PasswordHash: hash,
	})

	var sqlErr *pq.Error
	if errors.As(err, &sqlErr) {
		if sqlErr.Code == "23505" {
			log.Errorf("Constraint conflict: %v", err)
			return c.Status(409).JSON(fiber.Map{"status": "error", "message": "conflict", "data": nil})
		}
	}

	if err != nil {
		log.Errorf("Error creating user: %v", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"status": "error", "message": "Internal Server Error", "data": nil,
		})
	}

	data := dto.UserData{
		ID:        user.ID,
		Username:  user.Username,
		Email:     user.Email,
		CreatedAt: user.CreatedAt,
		IsAdmin:   user.IsAdmin,
	}

	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"code":    http.StatusCreated,
		"message": "User has been created",
		"data":    data,
	})
}

// Login handles user authentication.
// It verifies credentials (email/username and password) and returns an access/refresh token pair.
// Login обрабатывает аутентификацию пользователя.
// Проверяет учетные данные (email/имя пользователя и пароль) и возвращает пару access/refresh токенов.
func (h *AuthHandler) Login(c *fiber.Ctx) error {
	ctx, cancel := context.WithTimeout(c.UserContext(), time.Duration(h.deps.AppConfig.CtxTimeout)*time.Second)
	defer cancel()

	input := new(authtypes.LoginInput)

	if err := c.BodyParser(&input); err != nil {
		log.Errorf("Error on login request: %v", err)
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"status": "error", "message": "Error on login request", "data": nil,
		})
	}

	identity := input.Identity
	pass := input.Password

	userCreds, err := new(sqlc.GetUserCredentialsRow), *new(error)
	if authutil.IsEmail(identity) {
		userCreds, err = h.userService.GetCredsByEmail(ctx, identity)
	} else {
		userCreds, err = h.userService.GetCredsByUsername(ctx, identity)
	}

	if err != nil {
		log.Errorf("Internal server error: %v", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"status": "error", "message": "Internal server error", "data": nil,
		})
	} else if userCreds == nil {
		authutil.VerifyPassword(pass, "")
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"status": "error", "message": "Invalid identity or password", "data": nil,
		})
	}

	if !authutil.VerifyPassword(pass, userCreds.PasswordHash) {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"status": "error", "message": "Invalid identity or password", "data": nil,
		})
	}

	// Generating access token
	accessToken, err := h.utils.GenerateAccessToken(userCreds.ID, userCreds.IsAdmin)
	if err != nil {
		log.Errorf("Error generating access token: %v", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"status": "error", "message": "Error generating access token", "data": nil,
		})
	}

	// Generating refresh token
	newJTI := uuid.New()
	expiresAt := time.Now().Add(time.Hour * 24 * time.Duration(h.deps.AppConfig.JwtRefreshValidDays))
	refreshToken, err := h.utils.GenerateRefreshTokenWithJTI(userCreds.ID, newJTI, expiresAt)
	if err != nil {
		log.Errorf("Error generating refresh token: %v", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"status": "error", "message": "Error generating refresh token", "data": nil,
		})
	}

	err = h.refreshTokenService.StoreRefreshToken(
		ctx, userCreds.ID, refreshToken, newJTI, expiresAt, c.Get("User-Agent"), c.IP(),
	)

	if err != nil {
		log.Errorf("Error storing refresh token: %v", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"status": "error", "message": "Error storing refresh token", "data": nil,
		})
	}

	return c.JSON(fiber.Map{
		"status": "success", "message": "Success login", "data": map[string]string{
			"access_token":  accessToken,
			"refresh_token": refreshToken,
		},
	})
}

// RefreshToken handles access token renewal.
// It verifies the refresh token and issues a new access token.
// RefreshToken обрабатывает обновление токена доступа.
// Проверяет refresh токен и выдает новый access токен.
func (h *AuthHandler) RefreshToken(c *fiber.Ctx) error {
	ctx, cancel := context.WithTimeout(c.UserContext(), time.Duration(h.deps.AppConfig.CtxTimeout)*time.Second)
	defer cancel()

	input := new(authtypes.RefreshInput)

	if err := c.BodyParser(&input); err != nil {
		log.Errorf("Error refreshing token: %v", err)
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"status": "error", "message": "Error refreshing token", "data": nil,
		})
	}

	oldTokenStr := strings.TrimSpace(input.RefreshToken)

	claims, err := h.utils.VerifyToken(oldTokenStr)
	if err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"status": "error", "message": "Error verifying token", "data": nil,
		})
	}

	if accessFlag, ok := claims["access"].(bool); !ok || accessFlag {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"status": "error", "message": "Provided token is not a refresh token", "data": nil,
		})
	}

	oldJTIString, ok := claims["jti"].(string)
	if !ok {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"status": "error", "message": "Invalid token payload", "data": nil,
		})
	}

	oldJTI, err := uuid.Parse(oldJTIString)
	if err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"status": "error", "message": "Invalid token payload", "data": nil,
		})
	}

	oldIAT, ok := claims["iat"].(float64)
	if !ok {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"status": "error", "message": "Invalid token payload", "data": nil,
		})
	}

	userIDString, ok := claims["user_id"].(string)
	if !ok {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"status": "error", "message": "Invalid token payload", "data": nil,
		})
	}

	userID, err := uuid.Parse(userIDString)
	if err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"status": "error", "message": "Invalid token payload", "data": nil,
		})
	}

	// Blacklist
	isBlacklisted, err := h.blacklistService.IsBlacklisted(ctx, oldJTIString, oldIAT, userID)

	if err != nil {
		log.Error("Failed ensuring access token", err)
		if h.deps.AppConfig.JwtBlacklistFailMode == "closed" {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
				"status": "error", "message": "Error checking blacklist", "data": nil,
			})
		}
	}

	if isBlacklisted {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"status": "error", "message": "Token has been revoked", "data": nil,
		})
	}

	newRefreshToken, err := h.refreshTokenService.RotateRefreshToken(
		ctx, oldTokenStr, oldJTI, userID, c.Get("User-Agent"), c.IP(),
	)

	if err != nil {
		if errors.Is(err, services.ErrRefreshTokenReused) {
			return c.Status(401).JSON(fiber.Map{
				"status": "error", "message": "Security violation: token reused", "data": nil,
			})
		}

		log.Errorf("Error rotating refresh token: %v", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"status": "error", "message": "Error rotating refresh token", "data": nil,
		})
	}

	userData, err := h.userService.GetData(ctx, userID)
	if err != nil {
		log.Errorf("Error getting user data: %v", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"status": "error", "message": "Error getting user data", "data": nil,
		})
	}

	accessToken, err := h.utils.GenerateAccessToken(userData.ID, userData.IsAdmin)
	if err != nil {
		log.Errorf("Error generating access token: %v", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"status": "error", "message": "Error generating access token", "data": nil,
		})
	}

	return c.JSON(fiber.Map{
		"status": "success", "message": "Success refreshing token", "data": map[string]string{
			"access_token":  accessToken,
			"refresh_token": newRefreshToken,
		},
	})
}

func (h *AuthHandler) Logout(c *fiber.Ctx) error {
	ctx, cancel := context.WithTimeout(c.UserContext(), time.Duration(h.deps.AppConfig.CtxTimeout)*time.Second)
	defer cancel()

	// Extracting access token from header
	authHeader := c.Get("Authorization")
	if authHeader == "" {
		log.Error("Missing Authorization header")
		return c.Status(400).JSON(fiber.Map{
			"status": "error", "message": "Missing Authorization header", "data": nil,
		})
	}

	var accessToken string
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		accessToken = authHeader[7:]
	} else {
		accessToken = authHeader
	}

	// Parsing Request body for refresh token (optional)
	input := new(authtypes.LogoutInput)
	_ = c.BodyParser(&input)

	// Extracting user id from token
	userID, err := extractUserIDFromToken(accessToken)

	if err != nil {
		log.Errorf("Error extracting id from token: %v", err)
		return c.Status(500).JSON(fiber.Map{
			"status": "error", "message": "Error extracting id from token", "data": nil,
		})
	}

	// Choosing logout strategy

	if input.AllDevices {
		// Logout from all devices
		err := h.blacklistService.AddUserToBlacklist(ctx, userID)

		if err != nil {
			log.Errorf("Error blacklisting user: %v", err)
			return c.Status(500).JSON(fiber.Map{
				"status": "error", "message": "Error blacklisting user", "data": nil,
			})
		}

		err = h.refreshTokenService.RevokeAllUserTokens(ctx, userID)

		if err != nil {
			log.Errorf("Error revoking user tokens: %v", err)
			return c.Status(500).JSON(fiber.Map{
				"status": "error", "message": "Error revoking user tokens", "data": nil,
			})
		}

	} else {
		// Logout from current device only
		if input.RefreshToken != "" {
			refreshToken := strings.TrimSpace(input.RefreshToken)
			if refreshToken != "" {
				err := h.blacklistService.AddTokenPairToBlacklist(ctx, accessToken, refreshToken)
				if err != nil {
					log.Errorf("Error blacklisting token pair: %v", err)
					return c.Status(500).JSON(fiber.Map{
						"status": "error", "message": "Error blacklisting token pair", "data": nil,
					})
				}

				claims, err := h.utils.VerifyToken(refreshToken)
				if err != nil {
					log.Errorf("Error verifying refresh token: %v", err)
					return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
						"status": "error", "message": "Error verifying token", "data": nil,
					})
				}

				refreshJTIString, ok := claims["jti"].(string)
				if !ok {
					return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
						"status": "error", "message": "Invalid token payload", "data": nil,
					})
				}

				refreshJTI, err := uuid.Parse(refreshJTIString)
				if err != nil {
					log.Errorf("Error parsing refresh token jti: %v", err)
					return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
						"status": "error", "message": "Invalid token payload", "data": nil,
					})
				}

				err = h.refreshTokenService.RevokeByJTI(ctx, refreshJTI)
				if err != nil {
					log.Errorf("Error revoking refresh token by jti: %v", err)
					return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
						"status": "error", "message": "Error revoking refresh token by jti", "data": nil,
					})
				}

			} else {
				err := h.blacklistService.AddToBlacklist(ctx, accessToken)
				if err != nil {
					log.Errorf("Error blacklisting access token: %v", err)
					return c.Status(500).JSON(fiber.Map{
						"status": "error", "message": "Error blacklisting access token", "data": nil,
					})
				}
			}
		} else {
			err := h.blacklistService.AddToBlacklist(ctx, accessToken)
			if err != nil {
				log.Errorf("Error blacklisting access token: %v", err)
				return c.Status(500).JSON(fiber.Map{
					"status": "error", "message": "Error blacklisting access token", "data": nil,
				})
			}
		}

	}

	return c.Status(200).JSON(fiber.Map{
		"status":  "success",
		"message": "Successfully logged out",
		"data":    nil,
	})
}

func extractUserIDFromToken(tokenStr string) (uuid.UUID, error) {
	token, _, err := jwt.NewParser().ParseUnverified(tokenStr, jwt.MapClaims{})

	if err != nil {
		return uuid.Nil, err
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return uuid.Nil, errors.New("Missing user_id claim")
	}

	userIDStr, ok := claims["user_id"].(string)
	if !ok {
		return uuid.Nil, errors.New("Invalid user_id claim")
	}

	userID, err := uuid.Parse(userIDStr)

	if err != nil {
		return uuid.Nil, err
	}

	return userID, nil
}
