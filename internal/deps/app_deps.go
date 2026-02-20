package appdeps

import (
	"auth_gateway/config"
	"database/sql"
	"fmt"
	"log"
	"strconv"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/storage/redis"
	"github.com/ilyakaznacheev/cleanenv"

	_ "github.com/lib/pq"
)

type AppDeps struct {
	AppConfig config.Config
	DB        *sql.DB
	Storage   fiber.Storage
}

func (deps *AppDeps) Init() {
	deps.initAppConfig()
	deps.connectDB()
	deps.connectRedisStorage()
}

func (deps *AppDeps) Close() {
	if deps.DB != nil {
		if err := deps.DB.Close(); err != nil {
			log.Printf("failed to close database connection: %v", err)
		}
	}

	if deps.Storage != nil {
		if err := deps.Storage.Close(); err != nil {
			log.Printf("failed to close redis connection: %v", err)
		}
	}
}

// Init initializes the application configuration by reading environment variables.
// It returns an error if reading the environment variables fails.
// Init инициализирует конфигурацию приложения, считывая переменные окружения.
// Возвращает ошибку, если чтение переменных окружения не удалось.
func (deps *AppDeps) initAppConfig() {
	err := cleanenv.ReadEnv(&deps.AppConfig)

	if err != nil {
		log.Fatal(err)
	}

	err = cleanenv.ReadConfig("config/routes.yaml", &deps.AppConfig)

	if err != nil {
		log.Fatal(err)
	}

	err = cleanenv.ReadConfig("config/ratelimit.yaml", &deps.AppConfig)

	if err != nil {
		log.Fatal(err)
	}
}

// ConnectDB establishes a connection to the PostgreSQL database.
// It uses configuration values from the global AppConfig.
// The function terminates the application if the connection fails.
// ConnectDB устанавливает соединение с базой данных PostgreSQL.
// Использует значения конфигурации из глобального AppConfig.
// Функция завершает работу приложения, если соединение не удалось.
func (deps *AppDeps) connectDB() {
	var (
		host     = deps.AppConfig.DbHost
		port, _  = strconv.Atoi(deps.AppConfig.DbPort)
		dbname   = deps.AppConfig.DbName
		username = deps.AppConfig.DbUser
		password = deps.AppConfig.DbPassword
	)

	var connect string = fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=disable",
		host, port, username, password, dbname)

	db, err := sql.Open("postgres", connect)

	if err != nil {
		log.Fatal(err)
	}

	if err := db.Ping(); err != nil {
		log.Fatal(err)
	}

	deps.DB = db
}

func (deps *AppDeps) connectRedisStorage() {
	var (
		host        = deps.AppConfig.RedisHost
		port, _     = strconv.Atoi(deps.AppConfig.RedisPort)
		password    = deps.AppConfig.RedisPassword
		database, _ = strconv.Atoi(deps.AppConfig.RedisDb)
		poolSize, _ = strconv.Atoi(deps.AppConfig.RedisPoolSize)
	)

	redisStorage := redis.New(redis.Config{
		Host:     host,
		Port:     port,
		Password: password,
		Database: database,
		PoolSize: poolSize,
	})

	deps.Storage = redisStorage
}
