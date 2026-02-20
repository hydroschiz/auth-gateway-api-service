package proxymw

import (
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/proxy"
)

func NewProxyHandler(target string, stripPrefix string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		originalPath := c.Path()
		targetPath := strings.TrimPrefix(originalPath, stripPrefix)

		targetURL := target + targetPath
		var separator string

		if len(c.Request().URI().QueryString()) > 0 {
			if strings.Contains(targetURL, "?") {
				separator = "&"
			} else {
				separator = "?"
			}

			targetURL += separator + string(c.Request().URI().QueryString())
		}

		return proxy.Do(c, targetURL)
	}
}
