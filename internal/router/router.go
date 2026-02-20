// Package router defines the HTTP routes for the application.
// Пакет router определяет HTTP-маршруты для приложения.
package router

import (
	"auth_gateway/internal/auth/handlers"
	authmw "auth_gateway/internal/auth/middlewares"
	"auth_gateway/internal/auth/services"
	appdeps "auth_gateway/internal/deps"
	proxymw "auth_gateway/internal/proxy/middlewares"

	"github.com/gofiber/fiber/v2"
)

// SetupRoutes configures the application routes.
// It sets up authentication endpoints.
// SetupRoutes настраивает маршруты приложения.
// Устанавливает эндпоинты аутентификации.
func SetupRoutes(app *fiber.App, deps *appdeps.AppDeps) {
	blacklistService := services.NewTokenBlacklistService(deps.Storage, &deps.AppConfig)

	authMiddleware := authmw.NewAuthMiddleware(deps, blacklistService)

	// Auth
	setupAuthRoutes(app, deps, authMiddleware, blacklistService)

	// Gateway
	setupGatewayRoutes(app, deps, authMiddleware)
}

func setupAuthRoutes(app *fiber.App, deps *appdeps.AppDeps, authMiddleware *authmw.AuthMiddleware, blacklistService *services.TokenBlacklistService) {

	// Setting up rate limits
	defaultLimiterPolicy := authmw.PolicyFromConfig("defaults", deps.AppConfig.RateLimit.Defaults, deps.AppConfig.RateLimit)
	limiterFactory := authmw.NewLimiterFactory(deps.Storage, defaultLimiterPolicy)

	signupPolicy := authmw.PolicyFromConfig("signup", deps.AppConfig.RateLimit.Endpoints.Signup, deps.AppConfig.RateLimit)
	loginPolicy := authmw.PolicyFromConfig("login", deps.AppConfig.RateLimit.Endpoints.Login, deps.AppConfig.RateLimit)
	logoutPolicy := authmw.PolicyFromConfig("logout", deps.AppConfig.RateLimit.Endpoints.Logout, deps.AppConfig.RateLimit)
	refreshPolicy := authmw.PolicyFromConfig("refresh_token", deps.AppConfig.RateLimit.Endpoints.RefreshToken, deps.AppConfig.RateLimit)

	signupLimiter := limiterFactory.Middleware(signupPolicy)
	loginLimiter := limiterFactory.Middleware(loginPolicy)
	logoutLimiter := limiterFactory.Middleware(logoutPolicy)
	refreshLimiter := limiterFactory.Middleware(refreshPolicy)

	// Setting up services
	userService := services.NewUserService(deps.DB)
	refreshTokenService := services.NewRefreshTokenService(deps, userService)

	authHandler := handlers.NewAuthHandler(
		userService,
		blacklistService,
		refreshTokenService,
		deps,
	)

	auth := app.Group("/auth")
	auth.Post("/login", loginLimiter, authHandler.Login)
	auth.Post("/signup", signupLimiter, authHandler.Signup)
	auth.Post("/refresh", refreshLimiter, authHandler.RefreshToken)
	auth.Post("/logout", logoutLimiter, authMiddleware.Protected(), authHandler.Logout)
}

func setupGatewayRoutes(app *fiber.App, deps *appdeps.AppDeps, authMiddleware *authmw.AuthMiddleware) {
	for _, route := range deps.AppConfig.Gateway.Routes {
		if route.AdminOnly {
			app.Use(route.Path, authMiddleware.IsAdmin(), proxymw.InjectUserHeaders())
		} else if route.AuthRequired {
			app.Use(route.Path, authMiddleware.Protected(), proxymw.InjectUserHeaders())
		}
		app.All(route.Path, proxymw.NewProxyHandler(route.Target, route.StripPrefix))
	}
}
