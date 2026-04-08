package handlers

import (
	"encoding/json"
	"log"
	"sync"
	"time"

	"integradora_fiber_version/database"
	"integradora_fiber_version/models"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/websocket/v2"
)

// WSMessage defines the structure for WebSocket messages.
type WSMessage struct {
	Type string          `json:"type"` // "network_update" or "log"
	Data json.RawMessage `json:"data"`
}

// WSLogData defines the structure for log messages received via WebSocket.
type WSLogData struct {
	Level     string    `json:"level"`
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
}

// HandleWebSocket handles WebSocket connections from the Remote_Auth client.
func HandleWebSocket(macCache *MacCache, expectedAPIKey string) fiber.Handler {
	return websocket.New(func(c *websocket.Conn) {
		// API Key authentication (passed as query parameter for handshake)
		apiKey := c.Query("apiKey")
		if apiKey == "" || apiKey != expectedAPIKey {
			log.Printf("Unauthorized WebSocket attempt. Provided API Key: %s", apiKey)
			c.WriteJSON(fiber.Map{"error": true, "message": "Unauthorized"})
			c.Close()
			return
		}

		log.Printf("Remote_Auth client connected: %s", c.RemoteAddr())

		defer func() {
			log.Printf("Remote_Auth client disconnected: %s", c.RemoteAddr())
			c.Close()
		}()

		for {
			messageType, msg, err := c.ReadMessage()
			if err != nil {
				if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
					log.Printf("WebSocket read error: %v", err)
				}
				break
			}

			if messageType == websocket.TextMessage {
				var wsMsg WSMessage
				if err := json.Unmarshal(msg, &wsMsg); err != nil {
					log.Printf("Error unmarshaling WebSocket message: %v", err)
					continue
				}

				switch wsMsg.Type {
				case "network_update":
					var update map[string]string
					if err := json.Unmarshal(wsMsg.Data, &update); err != nil {
						log.Printf("Error unmarshaling network update: %v", err)
						continue
					}
					macCache.UpdateCache(update)
					log.Printf("Processed network update via WebSocket")

				case "log":
					var logData WSLogData
					if err := json.Unmarshal(wsMsg.Data, &logData); err != nil {
						log.Printf("Error unmarshaling log data: %v", err)
						continue
					}
					// Save to database
					systemLog := models.SystemLog{
						Source:    "Remote_Auth",
						Level:     logData.Level,
						Message:   logData.Message,
						Timestamp: logData.Timestamp,
					}
					if err := database.DB.Create(&systemLog).Error; err != nil {
						log.Printf("Error saving remote log to DB: %v", err)
					} else {
						log.Printf("Saved remote log: [%s] %s", logData.Level, logData.Message)
					}

				default:
					log.Printf("Unknown WebSocket message type: %s", wsMsg.Type)
				}
			}
		}
	})
}

// CacheEntry stores a MAC address and its last update time.
type CacheEntry struct {
	MAC         string
	LastUpdated time.Time
}

// MacCache stores IP to MAC address mappings.
// It should be initialized in main and passed to handlers/middleware.
type MacCache struct {
	mu    sync.RWMutex
	cache map[string]CacheEntry // IP -> CacheEntry
}

// NewMacCache initializes and returns a new MacCache.
func NewMacCache() *MacCache {
	return &MacCache{
		cache: make(map[string]CacheEntry),
	}
}

const (
	// cleanupInterval defines how often the cache cleanup routine runs.
	cleanupInterval = 2 * time.Minute
	// expirationDuration defines how long an entry remains valid without being updated.
	expirationDuration = 5 * time.Minute
)

// UpdateCache receives IP-MAC pairs and updates the cache.
func (mc *MacCache) UpdateCache(updates map[string]string) {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	for ip, mac := range updates {
		mc.cache[ip] = CacheEntry{MAC: mac, LastUpdated: time.Now()}
		log.Printf("MAC Cache updated: IP %s -> MAC %s (Last Updated: %s)", ip, mac, mc.cache[ip].LastUpdated.Format(time.RFC3339))
	}
}

// GetMac retrieves a MAC address for a given IP from the cache.
// It also checks if the entry has expired.
func (mc *MacCache) GetMac(ip string) string {
	mc.mu.RLock()
	defer mc.mu.RUnlock()
	entry, found := mc.cache[ip]
	if !found {
		return ""
	}
	// Check if the entry has expired
	if time.Since(entry.LastUpdated) > expirationDuration {
		log.Printf("MAC Cache: Entry for IP %s expired. Last updated: %s", ip, entry.LastUpdated.Format(time.RFC3339))
		// Note: We don't remove it here, cleanup goroutine handles that.
		// Just return empty to block access.
		return ""
	}
	return entry.MAC
}

// HandleMacReport is the Fiber handler to receive MAC address reports from external devices.
// It now requires an expectedAPIKey for authentication.
func HandleMacReport(macCache *MacCache, expectedAPIKey string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		// API Key authentication
		apiKey := c.Get("X-API-KEY")
		if apiKey == "" || apiKey != expectedAPIKey {
			log.Printf("Unauthorized attempt to report MAC addresses. Provided API Key: %s", apiKey)
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error":   true,
				"message": "Unauthorized: Invalid or missing API Key",
			})
		}

		var report map[string]string // Expecting a JSON object of IP:MAC
		if err := c.BodyParser(&report); err != nil {
			log.Printf("Error parsing MAC report body: %v", err)
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error":   true,
				"message": "Invalid request body",
			})
		}

		if len(report) == 0 {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error":   true,
				"message": "No IP-MAC pairs provided",
			})
		}

		macCache.UpdateCache(report)

		return c.JSON(fiber.Map{
			"error":   false,
			"message": "MAC addresses reported successfully",
		})
	}
}

// StartCleanup starts a background goroutine to periodically clean up expired entries.
func (mc *MacCache) StartCleanup() {
	ticker := time.NewTicker(cleanupInterval)
	go func() {
		defer ticker.Stop()
		for range ticker.C {
			mc.mu.Lock()
			for ip, entry := range mc.cache {
				if time.Since(entry.LastUpdated) > expirationDuration {
					log.Printf("MAC Cache: Cleaning up expired entry for IP %s (Last Updated: %s)", ip, entry.LastUpdated.Format(time.RFC3339))
					delete(mc.cache, ip)
				}
			}
			mc.mu.Unlock()
		}
	}()
	log.Printf("MAC Cache cleanup routine started, running every %v, entries expire after %v", cleanupInterval, expirationDuration)
}
