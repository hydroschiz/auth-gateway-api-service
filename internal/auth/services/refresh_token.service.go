package services

import (
	authutil "auth_gateway/internal/auth/utils"
	"auth_gateway/internal/database/sqlc"
	appdeps "auth_gateway/internal/deps"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/gofiber/fiber/v2/log"
	"github.com/google/uuid"
	"github.com/sqlc-dev/pqtype"
)

type RefreshTokenService struct {
	queries     *sqlc.Queries
	deps        *appdeps.AppDeps
	utils       *authutil.AuthUtils
	userService *UserService
}

var ErrRefreshTokenReused = errors.New("refresh token reused")

func NewRefreshTokenService(deps *appdeps.AppDeps, userService *UserService) *RefreshTokenService {
	return &RefreshTokenService{queries: sqlc.New(deps.DB), deps: deps, utils: &authutil.AuthUtils{Deps: deps}, userService: userService}
}

func (s *RefreshTokenService) hashToken(token string) string {
	hasher := sha256.New()
	hasher.Write([]byte(token))
	return hex.EncodeToString(hasher.Sum(nil))
}

func parseIP(ipAddress string) pqtype.Inet {
	_, err := netip.ParseAddr(ipAddress)
	if err != nil {
		return pqtype.Inet{Valid: false}
	} else {
		return pqtype.Inet{
			IPNet: net.IPNet{
				IP:   net.ParseIP(ipAddress),
				Mask: net.CIDRMask(128, 128),
			},
			Valid: true,
		}
	}
}

func (s *RefreshTokenService) StoreRefreshToken(
	ctx context.Context,
	userID uuid.UUID,
	tokenStr string,
	jti uuid.UUID,
	expiresAt time.Time,
	userAgent string,
	ipAddress string,
) error {
	tokenHash := s.hashToken(tokenStr)

	params := sqlc.CreateRefreshTokenParams{
		TokenHash: tokenHash,
		UserID:    userID,
		Jti:       jti,
		ParentJti: uuid.NullUUID{Valid: false},
		ExpiresAt: expiresAt,
		UserAgent: sql.NullString{String: userAgent, Valid: userAgent != ""},
		IpAddress: parseIP(ipAddress),
	}

	_, err := s.queries.CreateRefreshToken(ctx, params)

	return err
}

func (s *RefreshTokenService) RotateRefreshToken(
	ctx context.Context,
	oldTokenStr string,
	oldJTI uuid.UUID,
	userID uuid.UUID,
	userAgent string,
	ipAddress string,
) (newTokenStr string, err error) {
	// Getting old token
	oldTokenRecord, err := s.queries.GetRefreshTokenByJTI(ctx, oldJTI)

	if errors.Is(err, sql.ErrNoRows) {
		// Token not found - Checking reuse attack

		revokedRecord, err := s.queries.GetRefreshTokenByJTIIncludingRevoked(ctx, oldJTI)

		if errors.Is(err, sql.ErrNoRows) {
			return "", errors.New("refresh token not found")
		}

		if err != nil {
			return "", fmt.Errorf("failed to check token: %w", err)
		}

		if revokedRecord.Revoked {
			// Reuse attack detected

			err = s.queries.RevokeAllUserTokens(ctx, revokedRecord.UserID)
			if err != nil {
				log.Error("Failed to revoke token family")
			}

			return "", ErrRefreshTokenReused
		}

		return "", errors.New("refresh token expired")
	}

	if err != nil {
		return "", fmt.Errorf("failed to get refresh token: %w", err)
	}

	// Verifying token hash
	expectedHash := s.hashToken(oldTokenStr)

	if oldTokenRecord.TokenHash != expectedHash {
		return "", errors.New("token hash mismatch")
	}

	// Verifying user ID
	if oldTokenRecord.UserID != userID {
		return "", errors.New("token does not belong to user")
	}

	// Old token revocation
	err = s.queries.RevokeRefreshToken(ctx, oldJTI)
	if err != nil {
		return "", fmt.Errorf("failed to revoke old token: %w", err)
	}

	// Updating last used time
	_ = s.queries.UpdateLastUsedAt(ctx, oldJTI)

	// Generating new RT
	newJTI := uuid.New()
	newExpiresAt := time.Now().Add(
		time.Hour * 24 * time.Duration(s.deps.AppConfig.JwtRefreshValidDays),
	)

	newTokenStr, err = s.utils.GenerateRefreshTokenWithJTI(userID, newJTI, newExpiresAt)
	if err != nil {
		return "", fmt.Errorf("failed to generate new refresh token: %w", err)
	}

	// Saving new RT to DB
	newTokenHash := s.hashToken(newTokenStr)

	_, err = s.queries.CreateRefreshToken(ctx, sqlc.CreateRefreshTokenParams{
		TokenHash: newTokenHash,
		UserID:    userID,
		Jti:       newJTI,
		ParentJti: uuid.NullUUID{UUID: oldJTI, Valid: true},
		ExpiresAt: newExpiresAt,
		UserAgent: sql.NullString{String: userAgent, Valid: userAgent != ""},
		IpAddress: parseIP(ipAddress),
	})

	if err != nil {
		return "", fmt.Errorf("failed to store new token: %w", err)
	}

	return newTokenStr, nil
}

func (s *RefreshTokenService) RevokeByJTI(ctx context.Context, jti uuid.UUID) error {
	return s.queries.RevokeRefreshToken(ctx, jti)
}

func (s *RefreshTokenService) GetUserActiveTokens(
	ctx context.Context,
	userID uuid.UUID,
) ([]sqlc.RefreshToken, error) {
	tokens, err := s.queries.GetUserRefreshTokens(ctx, userID)

	return tokens, err
}

func (s *RefreshTokenService) RevokeAllUserTokens(ctx context.Context, userID uuid.UUID) error {
	return s.queries.RevokeAllUserTokens(ctx, userID)
}
