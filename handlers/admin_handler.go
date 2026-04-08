package handlers

import (
	"log"

	"integradora_fiber_version/database"
	"integradora_fiber_version/models"

	"github.com/gofiber/fiber/v2"
	"gorm.io/gorm"
)

// AdminHandler holds any dependencies for admin-related handlers, if needed.
// For now, it mainly serves to group admin functionalities.
type AdminHandler struct {
	// Add dependencies here if needed, e.g., for specific services
}

// NewAdminHandler creates a new AdminHandler instance
func NewAdminHandler() *AdminHandler {
	return &AdminHandler{}
}

// HandleListUsers retrieves all regular users, with optional email filtering.
func (h *AdminHandler) HandleListUsers(c *fiber.Ctx) error {
	var users []models.User
	query := database.DB.Preload("CheckLogs") // Preload check logs for potential future use or eager loading

	// Filter by email if query parameter is provided
	emailFilter := c.Query("email")
	if emailFilter != "" {
		// Use LIKE for partial matching
		query = query.Where("email LIKE ?", "%"+emailFilter+"%")
	}

	if err := query.Find(&users).Error; err != nil {
		log.Printf("Error retrieving users for admin: %v", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to retrieve users"})
	}

	// Sanitize password field from users before sending to frontend
	for i := range users {
		users[i].Password = ""
	}

	return c.JSON(users)
}

// HandleAdminGetUserAndLogs retrieves a specific user's details and their check logs.
func (h *AdminHandler) HandleAdminGetUserAndLogs(c *fiber.Ctx) error {
	userID, err := c.ParamsInt("id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Invalid user ID"})
	}

	var user models.User
	if err := database.DB.First(&user, userID).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "User not found"})
		}
		log.Printf("Error retrieving user %d for admin: %v", userID, err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to retrieve user details"})
	}

	// Sanitize password field
	user.Password = ""

	var checkLogs []models.CheckLog
	if err := database.DB.Where("user_id = ?", userID).Order("timestamp desc").Find(&checkLogs).Error; err != nil {
		log.Printf("Error retrieving check logs for user %d (admin view): %v", userID, err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to retrieve check logs"})
	}

	return c.JSON(fiber.Map{
		"user":      user,
		"checkLogs": checkLogs,
	})
}

// HandleAdminDeleteUser deletes a user and all their associated check logs.
func (h *AdminHandler) HandleAdminDeleteUser(c *fiber.Ctx) error {
	userID, err := c.ParamsInt("id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Invalid user ID"})
	}

	// Start a transaction to ensure atomicity
	tx := database.DB.Begin()
	if tx.Error != nil {
		log.Printf("Error starting transaction for user deletion: %v", tx.Error)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to delete user"})
	}

	// Delete associated check logs first
	if err := tx.Where("user_id = ?", userID).Delete(&models.CheckLog{}).Error; err != nil {
		tx.Rollback()
		log.Printf("Error deleting check logs for user %d: %v", userID, err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to delete user's check logs"})
	}

	// Delete the user
	if err := tx.Delete(&models.User{}, userID).Error; err != nil {
		tx.Rollback()
		if err == gorm.ErrRecordNotFound {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "User not found"})
		}
		log.Printf("Error deleting user %d: %v", userID, err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to delete user"})
	}

	tx.Commit()
	return c.Status(fiber.StatusOK).JSON(fiber.Map{"message": "User and associated logs deleted successfully"})
}