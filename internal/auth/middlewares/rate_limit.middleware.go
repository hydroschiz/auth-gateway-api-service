package authmw

import (
	"auth_gateway/config"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/limiter"
)

type (
	LimiterFactory struct {
		storage  fiber.Storage
		defaults RateLimitPolicy
	}

	RateLimitPolicy struct {
		Name                   string
		Max                    int
		Window                 time.Duration
		KeyStrategy            KeyStrategy
		StatusCode             int
		Message                string
		SkipFailedRequests     bool
		SkipSuccessfulRequests bool
	}
)

type KeyStrategy int

const (
	KeyStrategyUnset KeyStrategy = 0
	KeyStrategyIP                = iota
	KeyStrategyIPPolicy
)

func NewLimiterFactory(storage fiber.Storage, defaults RateLimitPolicy) *LimiterFactory {
	return &LimiterFactory{storage: storage, defaults: defaults}
}

func (f *LimiterFactory) Middleware(policy RateLimitPolicy) fiber.Handler {
	// Policy normalization
	f.normalizePolicy(&policy)

	// KeyGenerator building
	var keyGenFunc func(c *fiber.Ctx) string

	switch policy.KeyStrategy {
	case KeyStrategyIP:
		keyGenFunc = func(c *fiber.Ctx) string {
			return c.IP()
		}
	case KeyStrategyIPPolicy:
		keyGenFunc = func(c *fiber.Ctx) string {
			return policy.Name + ":" + c.IP()
		}
	default:
		keyGenFunc = func(c *fiber.Ctx) string {
			return c.IP()
		}
	}

	// Configuring
	cfg := limiter.ConfigDefault

	cfg.Max = policy.Max
	cfg.Expiration = policy.Window
	cfg.KeyGenerator = keyGenFunc
	cfg.Storage = f.storage
	cfg.SkipFailedRequests = policy.SkipFailedRequests
	cfg.SkipSuccessfulRequests = policy.SkipSuccessfulRequests
	cfg.LimitReached = func(c *fiber.Ctx) error {
		return c.Status(policy.StatusCode).JSON(fiber.Map{
			"status":  "error",
			"message": policy.Message,
			"data": fiber.Map{
				"policy":     policy.Name,
				"max":        policy.Max,
				"window_sec": int(policy.Window.Seconds()),
			},
		})
	}

	return limiter.New(cfg)

}

func (f *LimiterFactory) normalizePolicy(policy *RateLimitPolicy) {
	if policy.Max == 0 {
		policy.Max = f.defaults.Max
	}
	if policy.Window == 0 {
		policy.Window = f.defaults.Window
	}
	if policy.KeyStrategy == KeyStrategyUnset {
		policy.KeyStrategy = f.defaults.KeyStrategy
	}
	if policy.StatusCode == 0 {
		policy.StatusCode = f.defaults.StatusCode
	}
	if policy.Message == "" {
		policy.Message = f.defaults.Message
	}
}

func PolicyFromConfig(name string, ep config.RateLimitSingleConfig, cfg config.RateLimitConfig) RateLimitPolicy {
	// Default
	var defaultSkipFailed bool
	if cfg.Defaults.SkipFailed == nil {
		defaultSkipFailed = false
	} else {
		defaultSkipFailed = *cfg.Defaults.SkipFailed
	}

	var defaultSkipSuccessful bool
	if cfg.Defaults.SkipSuccessful == nil {
		defaultSkipSuccessful = false
	} else {
		defaultSkipSuccessful = *cfg.Defaults.SkipSuccessful
	}

	policy := RateLimitPolicy{
		Name:                   name,
		Max:                    cfg.Defaults.Max,
		Window:                 time.Duration(cfg.Defaults.WindowSec) * time.Second,
		KeyStrategy:            ParseKeyStrategy(cfg.Defaults.KeyStrategy),
		StatusCode:             cfg.Defaults.StatusCode,
		Message:                cfg.Defaults.Message,
		SkipFailedRequests:     defaultSkipFailed,
		SkipSuccessfulRequests: defaultSkipSuccessful,
	}

	// Override
	if ep.Max > 0 {
		policy.Max = ep.Max
	}
	if ep.WindowSec > 0 {
		policy.Window = time.Duration(ep.WindowSec) * time.Second
	}
	if ep.KeyStrategy != "" {
		policy.KeyStrategy = ParseKeyStrategy(ep.KeyStrategy)
	}
	if ep.StatusCode > 0 {
		policy.StatusCode = ep.StatusCode
	}
	if ep.Message != "" {
		policy.Message = ep.Message
	}
	if ep.SkipFailed != nil {
		policy.SkipFailedRequests = *ep.SkipFailed
	}
	if ep.SkipSuccessful != nil {
		policy.SkipSuccessfulRequests = *ep.SkipSuccessful
	}

	return policy
}

func ParseKeyStrategy(strategy string) KeyStrategy {
	if strategy == "ip" {
		return KeyStrategyIP
	}
	if strategy == "ip_policy" {
		return KeyStrategyIPPolicy
	}
	return KeyStrategyUnset
}
