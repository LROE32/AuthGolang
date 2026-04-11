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

type WSMessage struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

type WSLogData struct {
	Level     string    `json:"level"`
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
}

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

// MacCache stores IP to MAC address mappings and validated sessions.
type MacCache struct {
	mu             		sync.RWMutex
	cache          		map[string]CacheEntry
	validatedSessions 	map[string]string
}

func NewMacCache() *MacCache {
	return &MacCache{
		cache:             make(map[string]CacheEntry),
		validatedSessions: make(map[string]string),
	}
}

func (mc *MacCache) ValidateSession(token, mac string) {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	mc.validatedSessions[token] = mac
	log.Printf("Session Validated: Token %s linked to MAC %s", token, mac)
}

// IsSessionValidated checks if a session has been verified by the Relay.
func (mc *MacCache) IsSessionValidated(token string) string {
	mc.mu.RLock()
	defer mc.mu.RUnlock()
	return mc.validatedSessions[token]
}

// HandleVerifySession is the endpoint for the Relay to confirm a session's physical presence.
func HandleVerifySession(macCache *MacCache, expectedAPIKey string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		// Auth check
		apiKey := c.Get("X-API-KEY")
		if apiKey == "" || apiKey != expectedAPIKey {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Unauthorized"})
		}

		var data struct {
			Token string `json:"token"`
			Mac   string `json:"mac"`
		}
		if err := c.BodyParser(&data); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Invalid body"})
		}

		if data.Token == "" || data.Mac == "" {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Missing token or mac"})
		}

		macCache.ValidateSession(data.Token, data.Mac)

		return c.JSON(fiber.Map{"status": "success", "message": "Session validated"})
	}
}

const (
	cleanupInterval = 2 * time.Minute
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

		var report map[string]string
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
