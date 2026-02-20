package config

type ServiceRoute struct {
	Path         string `yaml:"path"`
	Target       string `yaml:"target"`
	StripPrefix  string `yaml:"strip_prefix"`
	AuthRequired bool   `yaml:"auth_required"`
	AdminOnly    bool   `yaml:"admin_only"`
}

type GatewayConfig struct {
	Routes []ServiceRoute `yaml:"routes"`
}
