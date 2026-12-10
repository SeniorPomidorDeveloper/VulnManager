package auth

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	ErrIdentityConflict = errors.New("auth: identity already linked")
	ErrSessionNotFound  = errors.New("auth: session not found")
)

type Identity struct {
	Issuer      string
	Subject     string
	DisplayName string
	Email       string
}

type User struct {
	ID                uuid.UUID
	DisplayName       string
	Email             string
	CanCreateProjects bool
}

type Session struct {
	TenantID          string
	UserID            uuid.UUID
	CSRFToken         string
	ExpiresAt         time.Time
	DisplayName       string
	Email             string
	CanCreateProjects bool
}
