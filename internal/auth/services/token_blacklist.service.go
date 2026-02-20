package services

import (
	"auth_gateway/config"
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/log"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type TokenBlacklistService struct {
	storage fiber.Storage
	cfg     *config.Config
}

func NewTokenBlacklistService(storage fiber.Storage, cfg *config.Config) *TokenBlacklistService {
	return &TokenBlacklistService{storage: storage, cfg: cfg}
}

func (s *TokenBlacklistService) AddToBlacklist(ctx context.Context, tokenString string) error {
	// JWT Parsing
	token, _, err := jwt.NewParser().ParseUnverified(tokenString, jwt.MapClaims{})

	if err != nil {
		return fmt.Errorf("failed to parse token: %w", err)
	}

	claims, ok := token.Claims.(jwt.MapClaims)

	if !ok {
		return errors.New("invalid token claims type")
	}

	// Extracting jti

	jti, ok := claims["jti"].(string)
	if !ok || jti == "" {
		return errors.New("missing required claim: jti")
	}

	// Extracting exp

	exp, ok := claims["exp"].(float64)
	if !ok {
		return errors.New("missing required claim: exp")
	}

	expTime := time.Unix(int64(exp), 0)

	// Checking token expiration

	now := time.Now()

	if expTime.Before(now) {
		return nil
	}

	// Calculating ttl from exp

	ttl := time.Until(expTime)

	if ttl <= 0 {
		return nil
	}

	// Saving to storage
	key := fmt.Sprintf("blacklist:%s", jti)
	value := []byte(strconv.FormatInt(now.Unix(), 10))

	if ctx.Err() != nil {
		return fmt.Errorf("context cancelled before storage operation: %w", ctx.Err())
	}

	err = s.storage.Set(key, value, ttl)

	if err != nil {
		log.Error("Error blacklisting token", err)
		return fmt.Errorf("error blacklisting token: %w", err)
	}

	log.Info("Token added to blacklist")
	return nil
}

func (s *TokenBlacklistService) AddTokenPairToBlacklist(ctx context.Context, accessToken, refreshToken string) error {
	var accessErr error
	accessErr = s.AddToBlacklist(ctx, accessToken)

	if accessErr != nil {
		log.Error("failed to blacklist access token", accessErr)
	}

	var refreshErr error
	refreshErr = s.AddToBlacklist(ctx, refreshToken)
	if refreshErr != nil {
		log.Error("failed to blacklist refresh token", refreshErr)
	}

	// Errors handling
	if accessErr != nil && refreshErr == nil {
		return fmt.Errorf("failed to blacklist access token: %w", accessErr)
	}

	if accessErr == nil && refreshErr != nil {
		return fmt.Errorf("failed to blacklist refresh token: %w", refreshErr)
	}

	if accessErr != nil && refreshErr != nil {
		return errors.Join(accessErr, refreshErr)
	}

	return nil
}

func (s *TokenBlacklistService) AddUserToBlacklist(ctx context.Context, userID uuid.UUID) error {
	key := fmt.Sprintf("user_blacklist:%s", userID.String())

	now := time.Now()
	timestamp := now.Unix()

	value := []byte(strconv.FormatInt(timestamp, 10))

	ttl := max(time.Duration(s.cfg.JwtAccessValidMinutes)*time.Minute, time.Duration(s.cfg.JwtRefreshValidDays)*time.Hour*24)

	if ctx.Err() != nil {
		return fmt.Errorf("context cancelled before storage operation: %w", ctx.Err())
	}

	err := s.storage.Set(key, value, ttl)

	if err != nil {
		return fmt.Errorf("failed to blacklist user: %w", err)
	}

	log.Infof("User %s added to blacklist until %s", userID.String(), now.Add(ttl))

	return nil
}

func (s *TokenBlacklistService) IsBlacklisted(ctx context.Context, jti string, iat float64, userID uuid.UUID) (bool, error) {
	// 1. TOKEN-SPECIFIC BLACKLIST
	// Check if jti is empty string
	if jti == "" {
		return false, errors.New("jti cannot be empty")
	}

	// Forming storage key from jti
	tokenKey := fmt.Sprintf("blacklist:%s", jti)

	// Performing GET operation to storage
	getResult, err := s.storage.Get(tokenKey)

	// GET operation interpreting
	if err != nil {
		log.Error("Storage blacklist check failed", err)

		if s.cfg.JwtBlacklistFailMode == "closed" {
			return true, err
		}

		return false, nil
	}

	if getResult != nil {
		return true, nil
	}

	// 2. USER-SPECIFIC BLACKLIST
	userKey := fmt.Sprintf("user_blacklist:%s", userID.String())

	blacklistTimestampBytes, err := s.storage.Get(userKey)

	if err != nil {
		log.Error("Storage blacklist check failed", err)

		if s.cfg.JwtBlacklistFailMode == "closed" {
			return true, err
		}

		return false, nil
	}

	if blacklistTimestampBytes == nil {
		return false, nil
	}

	blacklistTimestamp, err := strconv.ParseInt(string(blacklistTimestampBytes), 10, 64)

	if err != nil {
		log.Error("Failed to parse timestamp", err)

		if s.cfg.JwtBlacklistFailMode == "closed" {
			return true, err
		}

		return false, nil
	}

	if int64(iat) <= blacklistTimestamp {
		return true, nil
	}

	return false, nil

}
