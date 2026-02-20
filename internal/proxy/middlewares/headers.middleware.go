package proxymw

import (
	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
)

func InjectUserHeaders() fiber.Handler {
	return func(c *fiber.Ctx) error {
		token, ok := c.Locals("user").(*jwt.Token)
		if !ok {
			return fiber.ErrUnauthorized
		}
		
		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			return fiber.ErrUnauthorized
		}

		userId, ok := claims["user_id"].(string)
		if !ok {
			return fiber.ErrUnauthorized
		}

		isAdmin, ok := claims["is_admin"].(bool)
		if !ok {
			return fiber.ErrUnauthorized
		}

		c.Request().Header.Set("X-User-ID", userId)

		if isAdmin {
			c.Request().Header.Set("X-User-Role", "admin")
		} else {
			c.Request().Header.Set("X-User-Role", "user")
		}

		return c.Next()
	}
}