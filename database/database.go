package database

import (
	"log"
	"integradora_fiber_version/models"
	"integradora_fiber_version/utils"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var DB *gorm.DB

func ConnectDB() {
	var err error
	DB, err = gorm.Open(sqlite.Open("integradora.db"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Info),
	})
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}

	log.Println("Database connected successfully!")

	// Auto-migrate the models
	err = DB.AutoMigrate(&models.User{}, &models.CheckLog{}, &models.AdminUser{}, &models.SystemLog{})
	if err != nil {
		log.Fatalf("Failed to migrate database: %v", err)
	}

	log.Println("Database migrated successfully!")
	SeedUsers()    // Seed default users
	SeedAdminUser() // Seed default admin user
}

// SeedAdminUser creates a default admin user if one doesn't exist
func SeedAdminUser() {
	var admin models.AdminUser
	if err := DB.Where("username = ?", "admin").First(&admin).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			hashedPassword, err := utils.HashPassword("adminpassword")
			if err != nil {
				log.Fatalf("Failed to hash admin password for seeding: %v", err)
			}
			defaultAdmin := models.AdminUser{
				Username: "admin",
				Password: hashedPassword,
			}
			if err := DB.Create(&defaultAdmin).Error; err != nil {
				log.Fatalf("Failed to create default admin user: %v", err)
			}
			log.Println("Default admin user 'admin' created.")
		} else {
			log.Fatalf("Error checking for default admin user: %v", err)
		}
	} else {
		log.Println("Default admin user 'admin' already exists.")
	}
}

// SeedUsers creates a default user if one doesn't exist
func SeedUsers() {
	var user models.User
	if err := DB.Where("email = ?", "test@example.com").First(&user).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			hashedPassword, err := utils.HashPassword("password") // Use the HashPassword from utils
			if err != nil {
				log.Fatalf("Failed to hash password for seeding: %v", err)
			}
			defaultUser := models.User{
				Name:     "Test User",
				Email:    "test@example.com",
				Password: hashedPassword,
			}
			if err := DB.Create(&defaultUser).Error; err != nil {
				log.Fatalf("Failed to create default user: %v", err)
			}
			log.Println("Default user 'test@example.com' created.")
		} else {
			log.Fatalf("Error checking for default user: %v", err)
		}
	} else {
		log.Println("Default user 'test@example.com' already exists.")
	}
}
