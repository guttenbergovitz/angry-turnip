package github

import (
	"net/http"
	"time"
)

// Client provides access to GitHub Security Advisories API
type Client struct {
	endpoint   string
	token      string
	timeout    int
	httpClient *http.Client
}

// New creates a new GitHub client
func New(token string, timeout int) *Client {
	return &Client{
		endpoint:   "https://api.github.com",
		token:      token,
		timeout:    timeout,
		httpClient: &http.Client{Timeout: time.Duration(timeout) * time.Second},
	}
}
