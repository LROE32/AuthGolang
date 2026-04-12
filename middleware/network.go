package middleware

import (
	"fmt"
	"log"
	"net/url"
	"strings"

	"integradora_fiber_version/handlers"

	"github.com/gofiber/fiber/v2"
)

var AllowedIP = struct{}{}

func NetworkAccessControl(macCache *handlers.MacCache) fiber.Handler {
	const localRelayIP = "192.168.1.100" // Cambiar por la IP real del Relay local

	return func(c *fiber.Ctx) error {
		sessionID := c.Cookies("session_id")
		if sessionID == "" {
			return c.Next()
		}

		validatedMac := macCache.IsSessionValidated(sessionID)

		if validatedMac == "" {
			ec2DashboardURL := c.BaseURL() + c.Path()
			verifyURL := fmt.Sprintf("http://%s:8080/verify?token=%s&next=%s", 
				localRelayIP, sessionID, url.QueryEscape(ec2DashboardURL))
			
			log.Printf("Redirigiendo a validación local: %s", verifyURL)
			return c.Redirect(verifyURL)
		}

		c.Locals("clientMac", validatedMac)
		return c.Next()
	}
}

func getClientIP(c *fiber.Ctx) string {
	xff := c.Get("X-Forwarded-For")
	if xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}
	return c.IP()
}

// getMacAddress is no longer used directly within NetworkAccessControl, as macCache.GetMac is used instead.
// Keeping it here for reference or if other parts of the codebase still use it directly,
// but its functionality related to exec.Command is now superseded by the external reporting mechanism.
func getMacAddress(ip string) string {
	if ip == "" || ip == "127.0.0.1" || strings.HasPrefix(ip, "127.") ||
		strings.HasPrefix(ip, "::1") || ip == "0.0.0.0" {
		return ""
	}

	return ""
}
