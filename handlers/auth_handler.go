package handlers

import (
	"log"
	"integradora_fiber_version/database"
	"integradora_fiber_version/models"
	"integradora_fiber_version/utils" // Import utils for HashPassword

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/session"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// AuthHandler holds the session store
type AuthHandler struct {
	Store *session.Store
}

// NewAuthHandler creates a new AuthHandler instance
func NewAuthHandler(store *session.Store) *AuthHandler {
	return &AuthHandler{Store: store}
}

// ShowLoginPage renders the regular user login form
func (h *AuthHandler) ShowLoginPage(c *fiber.Ctx) error {
	return c.Render("login", fiber.Map{
		"Title": "Login",
	})
}

// Login handles the regular user login form submission
func (h *AuthHandler) Login(c *fiber.Ctx) error {
	// Parse the form data
	email := c.FormValue("email")
	password := c.FormValue("password")

	// Find the user by email
	var user models.User
	if result := database.DB.Where("email = ?", email).First(&user); result.Error != nil {
		if result.Error == gorm.ErrRecordNotFound {
			log.Printf("Login failed for email %s: User not found", email)
			return c.Status(fiber.StatusUnauthorized).Render("login", fiber.Map{"Error": "Invalid credentials"})
		}
		log.Printf("Database error during login for email %s: %v", email, result.Error)
		return c.Status(fiber.StatusInternalServerError).Render("login", fiber.Map{"Error": "Internal server error"})
	}

	// Compare the provided password with the hashed password
	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(password)); err != nil {
		log.Printf("Login failed for email %s: Invalid password", email)
		return c.Status(fiber.StatusUnauthorized).Render("login", fiber.Map{"Error": "Invalid credentials"})
	}

	// Get session
	sess, err := h.Store.Get(c)
	if err != nil {
		log.Printf("Error getting session: %v", err)
		return c.Status(fiber.StatusInternalServerError).Render("login", fiber.Map{"Error": "Internal server error"})
	}

	// Set user ID in session
	sess.Set("userID", user.ID)
	if err := sess.Save(); err != nil {
		log.Printf("Error saving session: %v", err)
		return c.Status(fiber.StatusInternalServerError).Render("login", fiber.Map{"Error": "Internal server error"})
	}

	return c.Redirect("/app/dashboard") // Redirect to authenticated dashboard
}

// Logout destroys the user session
func (h *AuthHandler) Logout(c *fiber.Ctx) error {
	sess, err := h.Store.Get(c)
	if err != nil {
		log.Printf("Error getting session for logout: %v", err)
		return c.Status(fiber.StatusInternalServerError).SendString("Internal server error during logout")
	}

	if err := sess.Destroy(); err != nil {
		log.Printf("Error destroying session: %v", err)
		return c.Status(fiber.StatusInternalServerError).SendString("Internal server error during logout")
	}

	return c.Redirect("/login")
}

// AuthRequired is a middleware to check if a regular user is authenticated
func (h *AuthHandler) AuthRequired(c *fiber.Ctx) error {
	sess, err := h.Store.Get(c)
	if err != nil {
		log.Printf("Error getting session in AuthRequired: %v", err)
		return c.Status(fiber.StatusInternalServerError).Render("login", fiber.Map{"Error": "Internal server error"})
	}

	userID := sess.Get("userID")
	if userID == nil {
		log.Println("User not authenticated, redirecting to login")
		return c.Redirect("/login")
	}

	// Store userID in context for later use in handlers
	c.Locals("userID", userID.(uint))
	return c.Next()
}

// ShowAdminLoginPage renders the admin login form
func (h *AuthHandler) ShowAdminLoginPage(c *fiber.Ctx) error {
	return c.Render("admin_login", fiber.Map{
		"Title": "Admin Login",
	})
}

// AdminLogin handles the admin login form submission
func (h *AuthHandler) AdminLogin(c *fiber.Ctx) error {
	username := c.FormValue("username")
	password := c.FormValue("password")

	var adminUser models.AdminUser
	if result := database.DB.Where("username = ?", username).First(&adminUser); result.Error != nil {
		if result.Error == gorm.ErrRecordNotFound {
			log.Printf("Admin login failed for username %s: Admin not found", username)
			return c.Status(fiber.StatusUnauthorized).Render("admin_login", fiber.Map{"Error": "Invalid credentials"})
		}
		log.Printf("Database error during admin login for username %s: %v", username, result.Error)
		return c.Status(fiber.StatusInternalServerError).Render("admin_login", fiber.Map{"Error": "Internal server error"})
	}

	if err := bcrypt.CompareHashAndPassword([]byte(adminUser.Password), []byte(password)); err != nil {
		log.Printf("Admin login failed for username %s: Invalid password", username)
		return c.Status(fiber.StatusUnauthorized).Render("admin_login", fiber.Map{"Error": "Invalid credentials"})
	}

	sess, err := h.Store.Get(c)
	if err != nil {
		log.Printf("Error getting session for admin login: %v", err)
		return c.Status(fiber.StatusInternalServerError).Render("admin_login", fiber.Map{"Error": "Internal server error"})
	}

	sess.Set("adminUserID", adminUser.ID)
	if err := sess.Save(); err != nil {
		log.Printf("Error saving admin session: %v", err)
		return c.Status(fiber.StatusInternalServerError).Render("admin_login", fiber.Map{"Error": "Internal server error"})
	}

	return c.Redirect("/admin/dashboard")
}

// AdminLogout destroys the admin session
func (h *AuthHandler) AdminLogout(c *fiber.Ctx) error {
	sess, err := h.Store.Get(c)
	if err != nil {
		log.Printf("Error getting session for admin logout: %v", err)
		return c.Status(fiber.StatusInternalServerError).SendString("Internal server error during logout")
	}

	if err := sess.Destroy(); err != nil {
		log.Printf("Error destroying admin session: %v", err)
		return c.Status(fiber.StatusInternalServerError).SendString("Internal server error during logout")
	}

	return c.Redirect("/admin/login")
}

// AdminAuthRequired is a middleware to check if an admin user is authenticated
func (h *AuthHandler) AdminAuthRequired(c *fiber.Ctx) error {
	sess, err := h.Store.Get(c)
	if err != nil {
		log.Printf("Error getting session in AdminAuthRequired: %v", err)
		return c.Status(fiber.StatusInternalServerError).Render("admin_login", fiber.Map{"Error": "Internal server error"})
	}

	adminUserID := sess.Get("adminUserID")
	if adminUserID == nil {
		log.Println("Admin user not authenticated, redirecting to admin login")
		return c.Redirect("/admin/login")
	}

	c.Locals("adminUserID", adminUserID.(uint))
	return c.Next()
}

// HandleCreateUserByAdmin handles the creation of new regular users by an admin
func (h *AuthHandler) HandleCreateUserByAdmin(c *fiber.Ctx) error {
	name := c.FormValue("name")
	email := c.FormValue("email")
	password := c.FormValue("password")

	// Basic validation
	if name == "" || email == "" || password == "" {
		return c.Status(fiber.StatusBadRequest).SendString("Name, email, and password are required")
	}

	// Check if user with this email already exists
	var existingUser models.User
	if err := database.DB.Where("email = ?", email).First(&existingUser).Error; err != nil {
		if err != gorm.ErrRecordNotFound {
			log.Printf("Database error checking for existing user: %v", err)
			return c.Status(fiber.StatusInternalServerError).SendString("Internal server error")
		}
	} else {
		return c.Status(fiber.StatusConflict).SendString("User with this email already exists")
	}

	// Hash the password
	hashedPassword, err := utils.HashPassword(password)
	if err != nil {
		log.Printf("Error hashing password: %v", err)
		return c.Status(fiber.StatusInternalServerError).SendString("Failed to hash password")
	}

	newUser := models.User{
		Name:     name,
		Email:    email,
		Password: hashedPassword,
	}

	if err := database.DB.Create(&newUser).Error; err != nil {
		log.Printf("Error creating new user: %v", err)
		return c.Status(fiber.StatusInternalServerError).SendString("Failed to create user")
	}

	return c.Status(fiber.StatusOK).SendString("User created successfully!")
}
