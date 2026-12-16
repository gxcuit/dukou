package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dukou/internal/admin"
	"dukou/internal/auth"
	"dukou/internal/config"
	"dukou/internal/credential"
	"dukou/internal/crypto"
	"dukou/internal/model"
	"dukou/internal/proxy"
	"dukou/internal/store"
	"dukou/internal/testutil"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer st.Close()

	cipher, err := crypto.NewCipher(cfg.MasterKey)
	if err != nil {
		log.Fatalf("init cipher: %v", err)
	}

	if err := ensureDefaultAdmin(cfg, st); err != nil {
		log.Fatalf("bootstrap admin: %v", err)
	}

	authMgr := auth.NewManager(st, cfg.SessionTTL, cfg.Scheme == "https")
	credMgr := credential.NewManager(st, cipher)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	credMgr.StartBackgroundMonitor(ctx)

	if cfg.DemoTarget {
		startDemoTarget(st, credMgr)
	}

	adminSrv := admin.NewServer(cfg, st, authMgr, credMgr)
	gw := proxy.NewGateway(st, credMgr)
	router := proxy.NewRouter(cfg, st, authMgr, gw, adminSrv)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           router,
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		log.Printf("==================================================")
		log.Printf("  渡口 (Dukou) 凭证共享网关已启动")
		log.Printf("  管理台地址: %s://%s:%s", cfg.Scheme, cfg.BaseDomain, cfg.ListenPort())
		log.Printf("  代理子域格式: %s://<slug>.%s:%s", cfg.Scheme, cfg.BaseDomain, cfg.ListenPort())
		log.Printf("==================================================")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("shutting down dukou...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	_ = srv.Shutdown(shutdownCtx)
}

func ensureDefaultAdmin(cfg *config.Config, st *store.Store) error {
	count, err := st.CountUsers()
	if err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	pass := cfg.AdminPass
	generated := false
	if pass == "" {
		raw, err := crypto.RandomHex(8)
		if err != nil {
			return err
		}
		pass = raw
		generated = true
	}

	hash, err := crypto.HashPassword(pass)
	if err != nil {
		return err
	}
	if err := st.CreateUser(&model.User{
		Username:     cfg.AdminUser,
		PasswordHash: hash,
		Role:         model.RoleAdmin,
		Enabled:      true,
	}); err != nil {
		return err
	}

	if generated {
		log.Printf("[INIT] 已创建默认管理员账号 -> 用户名: %s | 初始密码: %s (请登录后及时修改)", cfg.AdminUser, pass)
	} else {
		log.Printf("[INIT] 已创建默认管理员账号 -> 用户名: %s (密码来自 DUKOU_ADMIN_PASS)", cfg.AdminUser)
	}
	return nil
}

func startDemoTarget(st *store.Store, credMgr *credential.Manager) {
	mock := testutil.NewMockTargetSite()
	go func() {
		log.Printf("[DEMO] 启动内置演示目标网站 A: http://127.0.0.1:18081")
		if err := http.ListenAndServe("127.0.0.1:18081", mock.Handler()); err != nil {
			log.Printf("[DEMO] mock target error: %v", err)
		}
	}()

	if _, err := st.GetSiteBySlug("demo"); errors.Is(err, store.ErrNotFound) {
		site := &model.Site{
			Name:               "演示目标站 A",
			Slug:               "demo",
			Description:        "内置演示目标网站，验证 Cookie/Bearer 隔离代填与敏感路径拦截",
			TargetURL:          "http://127.0.0.1:18081",
			AuthMode:           model.AuthModeBoth,
			RewriteBody:        true,
			LoginDetectPattern: "/login",
			HeartbeatPath:      "/api/secret",
			Enabled:            true,
		}
		if err := st.CreateSite(site); err == nil {
			_ = credMgr.SaveCredential(site.ID, model.ProviderManual, &model.CredentialPayload{
				Cookies:     map[string]string{"target_sid": mock.ValidCookie},
				BearerToken: mock.ValidBearer,
			})
			for _, rule := range proxy.DefaultBlockRules(site.ID) {
				_ = st.CreateBlockRule(rule)
			}
			log.Printf("[DEMO] 已自动配置演示站点: http://demo.localhost:8080/")
		}
	}
}
