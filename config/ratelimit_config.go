package config

type RateLimitConfig struct {
	Defaults  RateLimitSingleConfig `yaml:"defaults"`
	Endpoints RateLimitGroupConfig  `yaml:"endpoints"`
}

type RateLimitGroupConfig struct {
	Signup       RateLimitSingleConfig `yaml:"signup"`
	Login        RateLimitSingleConfig `yaml:"login"`
	Logout       RateLimitSingleConfig `yaml:"logout"`
	RefreshToken RateLimitSingleConfig `yaml:"refresh_token"`
}

type RateLimitSingleConfig struct {
	Max            int    `yaml:"max"`
	WindowSec      int    `yaml:"window_sec"`
	KeyStrategy    string `yaml:"key_strategy"`
	StatusCode     int    `yaml:"status_code"`
	Message        string `yaml:"message"`
	SkipFailed     *bool  `yaml:"skip_failed"`
	SkipSuccessful *bool  `yaml:"skip_successful"`
}
