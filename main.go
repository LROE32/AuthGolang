package main

import (
	"flag"
	"log"
	"integradora_fiber_version/database"
	"integradora_fiber_version/handlers"
	"integradora_fiber_version/middleware"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/session"
	"github.com/gofiber/template/html/v2"
)

var store *session.Store

func main() {
	relayIP := flag.String("relay", "192.168.0.24", "Local Relay IP address")
	flag.Parse()

	database.ConnectDB()

	store = session.New()
	macCache := handlers.NewMacCache()
	macCache.StartCleanup()
	const API_KEY = "your_super_secret_api_key_here"
	engine := html.New("./views", ".html")

	app := fiber.New(fiber.Config{
		Views: engine,
	})

	app.Static("/static", "./public")

	// Add the new API endpoint for MAC reports, passing the API_KEY
	app.Post("/api/report-mac", handlers.HandleMacReport(macCache, API_KEY))

	// API Endpoint for verifying a specific session via local relay
	app.Post("/api/verify-session", handlers.HandleVerifySession(macCache, API_KEY))

	// WebSocket endpoint for real-time network monitoring and logs
	app.Get("/ws/network-monitor", handlers.HandleWebSocket(macCache, API_KEY))

	authHandler := handlers.NewAuthHandler(store)
	adminHandler := handlers.NewAdminHandler()

	app.Get("/", func(c *fiber.Ctx) error {
		return c.Redirect("/login")
	})
	app.Get("/login", authHandler.ShowLoginPage)
	app.Post("/login", authHandler.Login)
	app.Get("/logout", authHandler.Logout)

	// Authenticated routes group, now passing macCache and relayIP to NetworkAccessControl
	authenticated := app.Group("/app", middleware.NetworkAccessControl(macCache, *relayIP), authHandler.AuthRequired)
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
	adminAuthenticated.Post("/create-user", authHandler.HandleCreateUserByAdmin)
	adminAuthenticated.Get("/users", adminHandler.HandleListUsers)
	adminAuthenticated.Get("/users/:id", adminHandler.HandleAdminGetUserAndLogs)
	adminAuthenticated.Delete("/users/:id", adminHandler.HandleAdminDeleteUser)

	log.Fatal(app.Listen(":3000"))
}
