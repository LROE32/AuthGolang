package handlers

import (
	"log"

	"integradora_fiber_version/database"
	"integradora_fiber_version/models"

	"github.com/gofiber/fiber/v2"
	"gorm.io/gorm"
)

type AdminHandler struct {
}

func NewAdminHandler() *AdminHandler {
	return &AdminHandler{}
}

func (h *AdminHandler) HandleListUsers(c *fiber.Ctx) error {
	var users []models.User
	query := database.DB.Preload("CheckLogs")

	emailFilter := c.Query("email")
	if emailFilter != "" {
		query = query.Where("email LIKE ?", "%"+emailFilter+"%")
	}

	if err := query.Find(&users).Error; err != nil {
		log.Printf("Error retrieving users for admin: %v", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to retrieve users"})
	}

	for i := range users {
		users[i].Password = ""
	}

	return c.JSON(users)
}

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

func (h *AdminHandler) HandleAdminDeleteUser(c *fiber.Ctx) error {
	userID, err := c.ParamsInt("id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Invalid user ID"})
	}

	tx := database.DB.Begin()
	if tx.Error != nil {
		log.Printf("Error starting transaction for user deletion: %v", tx.Error)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to delete user"})
	}

	if err := tx.Where("user_id = ?", userID).Delete(&models.CheckLog{}).Error; err != nil {
		tx.Rollback()
		log.Printf("Error deleting check logs for user %d: %v", userID, err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to delete user's check logs"})
	}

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