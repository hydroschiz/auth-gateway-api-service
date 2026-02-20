// Package config handles the application configuration using environment variables.
// Пакет config управляет конфигурацией приложения, используя переменные окружения.
package config

// Config holds the application configuration values.
// Config хранит значения конфигурации приложения.
type Config struct {
	Port string `env:"PORT" env-default:"8080"`

	DbHost     string `env:"DB_HOST" env-default:"localhost"`
	DbPort     string `env:"DB_PORT" env-default:"5432"`
	DbName     string `env:"DB_NAME"`
	DbUser     string `env:"DB_USER"`
	DbPassword string `env:"DB_PASSWORD"`

	JwtSecret             string `env:"JWT_SECRET"`
	JwtAccessValidMinutes int    `env:"JWT_ACCESS_VALID_MINUTES" env-default:"15"`
	JwtRefreshValidDays   int    `env:"JWT_REFRESH_VALID_DAYS" env-default:"30"`
	JwtBlacklistFailMode  string `env:"JWT_BLACKLIST_FAIL_MODE" env-default:"open"`

	RedisHost     string `env:"REDIS_HOST" env-default:"localhost"`
	RedisPort     string `env:"REDIS_PORT" env-default:"6379"`
	RedisPassword string `env:"REDIS_PASSWORD"`
	RedisDb       string `env:"REDIS_DB"`
	RedisPoolSize string `env:"REDIS_POOL_SIZE"`

	CleanupIntervalHours int             `env:"CLEANUP_INTERVAL_HOURS" env-default:"6"`
	CtxTimeout           int             `env:"CTX_TIMEOUT" env-default:"5"`
	Gateway              GatewayConfig   `yaml:"gateway"`
	RateLimit            RateLimitConfig `yaml:"rate_limit"`
}
