package handlers

import (
	"log"
	"time"
	"integradora_fiber_version/database"
	"integradora_fiber_version/models"

	"github.com/gofiber/fiber/v2"
	"gorm.io/gorm"
)

// HandleCheckIn records a user's check-in
func HandleCheckIn(c *fiber.Ctx) error {
	userID, ok := c.Locals("userID").(uint)
	if !ok {
		return c.Status(fiber.StatusInternalServerError).SendString("User ID not found in context")
	}

	var lastCheckLog models.CheckLog
	if err := database.DB.Where("user_id = ?", userID).Order("timestamp desc").First(&lastCheckLog).Error; err != nil {
		if err != gorm.ErrRecordNotFound {
			log.Printf("Error fetching last check log for user %d: %v", userID, err)
			return c.Status(fiber.StatusInternalServerError).SendString("Failed to check last activity")
		}
		// No previous logs, user can check in
	} else {
		if lastCheckLog.Type == "in" {
			return c.Status(fiber.StatusForbidden).SendString("You are already checked in. Please check out first.")
		}
	}

	checkLog := models.CheckLog{
		UserID:    userID,
		Timestamp: time.Now(),
		Type:      "in",
	}

	if err := database.DB.Create(&checkLog).Error; err != nil {
		log.Printf("Error recording check-in for user %d: %v", userID, err)
		return c.Status(fiber.StatusInternalServerError).SendString("Failed to record check-in")
	}

	return c.Status(fiber.StatusOK).SendString("Check-in recorded successfully!")
}

// HandleCheckOut records a user's check-out
func HandleCheckOut(c *fiber.Ctx) error {
	userID, ok := c.Locals("userID").(uint)
	if !ok {
		return c.Status(fiber.StatusInternalServerError).SendString("User ID not found in context")
	}

	var lastCheckLog models.CheckLog
	if err := database.DB.Where("user_id = ?", userID).Order("timestamp desc").First(&lastCheckLog).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return c.Status(fiber.StatusForbidden).SendString("You are not checked in. Please check in first.")
		}
		log.Printf("Error fetching last check log for user %d: %v", userID, err)
		return c.Status(fiber.StatusInternalServerError).SendString("Failed to check last activity")
	}

	if lastCheckLog.Type == "out" {
		return c.Status(fiber.StatusForbidden).SendString("You are already checked out. Please check in first.")
	}

	checkLog := models.CheckLog{
		UserID:    userID,
		Timestamp: time.Now(),
		Type:      "out",
	}

	if err := database.DB.Create(&checkLog).Error; err != nil {
		log.Printf("Error recording check-out for user %d: %v", userID, err)
		return c.Status(fiber.StatusInternalServerError).SendString("Failed to record check-out")
	}

	return c.Status(fiber.StatusOK).SendString("Check-out recorded successfully!")
}

// GetCheckLogs retrieves check-in/check-out logs for the authenticated user, with optional date filtering
func GetCheckLogs(c *fiber.Ctx) error {
	userID, ok := c.Locals("userID").(uint)
	if !ok {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "User ID not found in context"})
	}

	var checkLogs []models.CheckLog
	query := database.DB.Where("user_id = ?", userID)

	// Date filtering
	startDateStr := c.Query("start_date")
	endDateStr := c.Query("end_date")

	if startDateStr != "" {
		startDate, err := time.Parse("2006-01-02", startDateStr)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Invalid start_date format. Use YYYY-MM-DD."})
		}
		query = query.Where("timestamp >= ?", startDate)
	}

	if endDateStr != "" {
		endDate, err := time.Parse("2006-01-02", endDateStr)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Invalid end_date format. Use YYYY-MM-DD."})
		}
		// Add 24 hours to include the entire end date
		endDate = endDate.Add(24 * time.Hour).Add(-1 * time.Second)
		query = query.Where("timestamp <= ?", endDate)
	}

	if err := query.Order("timestamp desc").Find(&checkLogs).Error; err != nil {
		log.Printf("Error retrieving check logs for user %d: %v", userID, err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to retrieve check logs"})
	}

	return c.JSON(checkLogs)
}