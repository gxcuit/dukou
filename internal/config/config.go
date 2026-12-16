package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Config struct {
	Addr       string
	BaseDomain string
	Scheme     string
	DataDir    string
	MasterKey  []byte
	AdminUser  string
	AdminPass  string
	SessionTTL time.Duration
	DemoTarget bool
}

func Load() (*Config, error) {
	cfg := &Config{
		Addr:       getEnv("DUKOU_ADDR", ":8080"),
		BaseDomain: strings.ToLower(strings.TrimSpace(getEnv("DUKOU_BASE_DOMAIN", "localhost"))),
		Scheme:     strings.ToLower(strings.TrimSpace(getEnv("DUKOU_SCHEME", "http"))),
		DataDir:    getEnv("DUKOU_DATA_DIR", "./data"),
		AdminUser:  getEnv("DUKOU_ADMIN_USER", "admin"),
		AdminPass:  os.Getenv("DUKOU_ADMIN_PASS"),
		SessionTTL: 7 * 24 * time.Hour,
		DemoTarget: strings.EqualFold(os.Getenv("DUKOU_DEMO_TARGET"), "true") || os.Getenv("DUKOU_DEMO_TARGET") == "1",
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	key, err := loadOrCreateMasterKey(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	cfg.MasterKey = key
	return cfg, nil
}

func loadOrCreateMasterKey(dataDir string) ([]byte, error) {
	if raw := strings.TrimSpace(os.Getenv("DUKOU_MASTER_KEY")); raw != "" {
		key, err := hex.DecodeString(raw)
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("DUKOU_MASTER_KEY must be a 64-char hex string (32 bytes)")
		}
		return key, nil
	}

	keyPath := filepath.Join(dataDir, "master.key")
	if data, err := os.ReadFile(keyPath); err == nil {
		key, decErr := hex.DecodeString(strings.TrimSpace(string(data)))
		if decErr != nil || len(key) != 32 {
			return nil, fmt.Errorf("invalid master key in %s", keyPath)
		}
		return key, nil
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(key)), 0o600); err != nil {
		return nil, fmt.Errorf("persist master key: %w", err)
	}
	return key, nil
}

func (c *Config) DBPath() string {
	return filepath.Join(c.DataDir, "dukou.db")
}

func (c *Config) ListenPort() string {
	if idx := strings.LastIndex(c.Addr, ":"); idx >= 0 {
		return c.Addr[idx+1:]
	}
	return "8080"
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
