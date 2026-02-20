// Package main is the entry point of the Auth Gateway application.
// It handles initialization of configuration, database, and the HTTP server.
// Пакет main является точкой входа в приложение Auth Gateway.
// Он управляет инициализацией конфигурации, базы данных и HTTP-сервера.
package main

import (
	appdeps "auth_gateway/internal/deps"
	"auth_gateway/internal/router"
	"auth_gateway/internal/scheduler"
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/joho/godotenv"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
)

// main is the entry point of the application.
// It loads environment variables, initializes the database connection,
// sets up middleware and routes, and starts the server with graceful shutdown support.
// main — точка входа в приложение.
// Она загружает переменные окружения, инициализирует подключение к БД,
// настраивает middleware и маршруты, а также запускает сервер с поддержкой graceful shutdown.
func main() {
	_ = godotenv.Load()

	deps := &appdeps.AppDeps{}

	deps.Init()
	defer func() {
		deps.Close()
	}()

	app := fiber.New(fiber.Config{
		AppName: "auth-gateway",
	})

	app.Use(recover.New())
	app.Use(logger.New())

	router.SetupRoutes(app, deps)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cleanupScheduler := scheduler.NewCleanupScheduler(deps, time.Duration(deps.AppConfig.CleanupIntervalHours)*time.Hour)
	cleanupScheduler.Start(ctx)

	go func() {
		if err := app.Listen(":" + deps.AppConfig.Port); err != nil {
			log.Fatalf("failed to start server: %v", err)
		}
	}()

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := app.ShutdownWithContext(shutdownCtx); err != nil {
		log.Printf("graceful shutdown failed: %v", err)
	}
}
