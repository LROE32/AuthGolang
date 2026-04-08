package middleware

import (
	"strings"

	"integradora_fiber_version/handlers" // Import the handlers package to use MacCache

	"github.com/gofiber/fiber/v2"
)

var AllowedIP = struct{}{}

// NetworkAccessControl returns a Fiber middleware that checks network access based on MAC address.
// It now takes a *handlers.MacCache to retrieve MAC addresses from.
func NetworkAccessControl(macCache *handlers.MacCache) fiber.Handler {
	const (
		routerMacInside  = "82:3f:5d:0c:e7:8b"
		routerMacOutside = "f2:f6:2d:95:28:a6"
		allowedStaticIP  = "100.64.160.127"
	)

	return func(c *fiber.Ctx) error {
		clientIP := getClientIP(c)
		clientMac := macCache.GetMac(clientIP) // Use the MacCache to get the MAC address

		var allowed bool

		if clientIP == allowedStaticIP {
			allowed = true
		} else if clientMac == "" ||
			strings.EqualFold(clientMac, routerMacInside) ||
			strings.EqualFold(clientMac, routerMacOutside) {
			allowed = false
		} else {
			allowed = true
		}

		c.Locals(AllowedIP, allowed)

		if !allowed {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error":   true,
				"message": "Se requiere conexión directa a la red designada para usar esta función.",
			})

			// Alternativa: redirección (descomentar si prefieres comportamiento web)
			// return c.Redirect("/inicio?error=Se+requiere+conexi%C3%B3n+directa+a+la+red+designada")
		}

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

	// This part is being removed/commented out as per the new requirement
	// cmd := exec.Command("ip", "neigh", "show", ip)
	// output, err := cmd.Output()
	// if err != nil {
	// 	return ""
	// }

	// re := regexp.MustCompile(`(?i)\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b`)
	// if match := re.FindString(string(output)); match != "" {
	// 	return strings.ToLower(match)
	// }

	return "" // Return empty as this function is effectively deprecated for the new flow
}
