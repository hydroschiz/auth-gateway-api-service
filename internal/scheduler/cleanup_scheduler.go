package scheduler

import (
	"auth_gateway/internal/database/sqlc"
	appdeps "auth_gateway/internal/deps"
	"context"
	"time"

	"github.com/gofiber/fiber/v2/log"
)

type CleanupScheduler struct {
	deps     *appdeps.AppDeps
	queries  *sqlc.Queries
	interval time.Duration
}

func NewCleanupScheduler(deps *appdeps.AppDeps, interval time.Duration) *CleanupScheduler {
	return &CleanupScheduler{
		deps:     deps,
		queries:  sqlc.New(deps.DB),
		interval: interval,
	}
}

func (s *CleanupScheduler) Start(ctx context.Context) {
	s.runCleanup(ctx)

	ticker := time.NewTicker(s.interval)

	go func() {
		for {
			select {
			case <-ticker.C:
				s.runCleanup(ctx)
			case <-ctx.Done():
				ticker.Stop()
				return
			}
		}
	}()
}

func (s *CleanupScheduler) runCleanup(parentCtx context.Context) {
	ctx, cancel := context.WithTimeout(parentCtx, time.Duration(s.deps.AppConfig.CtxTimeout)*time.Second)
	defer cancel()

	err := s.queries.DeleteExpiredRefreshTokens(ctx)
	if err != nil {
		log.Errorf("error running cleanup schedule job: %v", err)
	} else {
		log.Info("successfully ran cleanup scheduler job")
	}
}
