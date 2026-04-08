package main

import (
	"log"
	"integradora_fiber_version/database"
	"integradora_fiber_version/handlers" // Import handlers to use MacCache and HandleMacReport
	"integradora_fiber_version/middleware"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/session"
	"github.com/gofiber/template/html/v2"
)

var store *session.Store

func main() {
	database.ConnectDB()

	store = session.New()
	macCache := handlers.NewMacCache() // Initialize the new MacCache
	macCache.StartCleanup()             // Start the background cleanup goroutine
	const API_KEY = "your_super_secret_api_key_here" // TODO: Change this to a strong, random key and store securely

	engine := html.New("./views", ".html")

	app := fiber.New(fiber.Config{
		Views: engine,
	})

	app.Static("/static", "./public")

	// Add the new API endpoint for MAC reports, passing the API_KEY
	app.Post("/api/report-mac", handlers.HandleMacReport(macCache, API_KEY))

	// WebSocket endpoint for real-time network monitoring and logs
	app.Get("/ws/network-monitor", handlers.HandleWebSocket(macCache, API_KEY))

	authHandler := handlers.NewAuthHandler(store)
	adminHandler := handlers.NewAdminHandler() // Initialize the new AdminHandler

	app.Get("/", func(c *fiber.Ctx) error {
		return c.Redirect("/login")
	})
	app.Get("/login", authHandler.ShowLoginPage)
	app.Post("/login", authHandler.Login)
	app.Get("/logout", authHandler.Logout)

	// Authenticated routes group, now passing macCache to NetworkAccessControl
	authenticated := app.Group("/app", middleware.NetworkAccessControl(macCache), authHandler.AuthRequired)
	authenticated.Get("/dashboard", func(c *fiber.Ctx) error {
		return c.Render("dashboard", fiber.Map{
			"Title": "Dashboard",
		})
	})
	authenticated.Post("/checkin", handlers.HandleCheckIn)
	authenticated.Post("/checkout", handlers.HandleCheckOut)
	authenticated.Get("/checklogs", handlers.GetCheckLogs)

	// Admin routes
	app.Get("/admin/login", authHandler.ShowAdminLoginPage)
	app.Post("/admin/login", authHandler.AdminLogin)
	app.Get("/admin/logout", authHandler.AdminLogout)

	adminAuthenticated := app.Group("/admin", authHandler.AdminAuthRequired)
	adminAuthenticated.Get("/dashboard", func(c *fiber.Ctx) error {
		return c.Render("admin_dashboard", fiber.Map{
			"Title": "Admin Dashboard",
		})
	})
	adminAuthenticated.Post("/create-user", authHandler.HandleCreateUserByAdmin) // This was already added
	adminAuthenticated.Get("/users", adminHandler.HandleListUsers)
	adminAuthenticated.Get("/users/:id", adminHandler.HandleAdminGetUserAndLogs)
	adminAuthenticated.Delete("/users/:id", adminHandler.HandleAdminDeleteUser)

	log.Fatal(app.Listen(":3000"))
}