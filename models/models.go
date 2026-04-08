package models

import (
	"time"

	"gorm.io/gorm"
)

type AdminUser struct {
	gorm.Model
	Username string `gorm:"unique;type:varchar(255);not null"`
	Password string `gorm:"type:varchar(255);not null"`
}

type User struct {
	gorm.Model
	Name            string `gorm:"type:varchar(255);not null"`
	Email           string `gorm:"unique;type:varchar(255);not null"`
	EmailVerifiedAt *time.Time
	Password        string `gorm:"type:varchar(255);not null"`
	RememberToken   *string `gorm:"type:varchar(100)"`
	CheckLogs       []CheckLog `gorm:"foreignKey:UserID"`
}

type CheckLog struct {
	gorm.Model
	UserID    uint      `gorm:"not null"`
	Timestamp time.Time `gorm:"not null;default:CURRENT_TIMESTAMP"`
	Type      string    `gorm:"type:varchar(10);not null"` // "in" or "out"
}

type SystemLog struct {
	gorm.Model
	Source    string    `gorm:"type:varchar(50);not null"` // e.g., "Remote_Auth"
	Level     string    `gorm:"type:varchar(10);not null"` // "info", "warn", "error"
	Message   string    `gorm:"type:text;not null"`
	Timestamp time.Time `gorm:"not null"`
}
