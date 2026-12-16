# 渡口（Dukou）— 多站点凭证共享反向代理网关

**渡口（Dukou）** 是一个基于 Go `httputil.ReverseProxy` 构建的轻量级多站点凭证共享与代填网关。管理员在渡口后台托管目标网站 A 的登录凭证（Cookie / Bearer Token 或 HTTP 自动登录配置），获得授权的渡口用户在登录渡口（网站 B）后，可通过专属子域名透明访问目标网站 A 登录后才能查看的内容，且页面界面与交互保持一致。

## 核心特性

- **多站点子域名透明代理**：每个目标网站映射独立子域名（如 `sitea.localhost:8080` 或 `sitea.dukou.example.com`），完整兼容 SPA 路由、WebSocket 与 SSE 流式响应。
- **凭证完全隔离与代填**：
  - 支持 **Cookie 共享**、**Bearer Token 代填** 及 **两者同时注入**；
  - 自动剥离渡口自身 `__dukou_sid` 避免泄露给目标站；
  - 拦截目标站返回的 `Set-Cookie`，自动回写更新服务端凭证池，**绝不下发给客户端浏览器**；
  - 数据库内所有凭证与自动登录密码均采用 **AES-256-GCM** 加密存储。
- **手动导入 + HTTP 自动登录保活**：
  - 手动导入支持 `Cookie:` 请求头串、浏览器扩展（Cookie-Editor / EditThisCookie）JSON 数组及 Bearer Token；
  - 支持配置目标站 HTTP 登录接口，遇 `401` / 登录跳转时通过 `singleflight` 自动刷新并透明重试。
- **敏感路径安全拦截**：按站点配置前缀/正则拦截规则（内置防退出登录、防修改密码、防账单操作模板），拦截后返回友好 403 提示并写入审计日志。
- **渡口独立账号与跨子域 SSO**：基于 One-Time Ticket 回调实现跨子域无缝单点登录，无需修改本地 `hosts` 文件即可使用 `*.localhost`。
- **单文件部署**：纯 Go SQLite（零 CGO）+ `go:embed` 内嵌 React 管理台，编译为单个可执行文件。

## 快速开始

### 1. 构建前端与 Go 二进制

```powershell
cd web
npm install
npm run build
cd ..
go build -o dukou.exe ./cmd/dukou
```

### 2. 启动渡口（含内置演示目标网站 A）

```powershell
$env:DUKOU_DEMO_TARGET="true"
.\dukou.exe
```

启动后控制台会打印自动生成的管理员账号与初始密码：
1. 访问管理台：`http://localhost:8080`
2. 登录后在「我的渡口」点击 **演示目标站 A**（`http://demo.localhost:8080/`），即可体验透明代理、Bearer 自动代填、Cookie 隔离及 `/api/logout` 敏感路径拦截。

## 环境变量配置

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `DUKOU_ADDR` | `:8080` | 网关监听地址 |
| `DUKOU_BASE_DOMAIN` | `localhost` | 基础域名（管理台为 `<base>`，站点为 `<slug>.<base>`） |
| `DUKOU_SCHEME` | `http` | 外部访问协议（反代 HTTPS 时可设为 `https`） |
| `DUKOU_DATA_DIR` | `./data` | SQLite 数据库与主密钥存放目录 |
| `DUKOU_MASTER_KEY` | 自动生成 | 64 位 Hex 编码的 32 字节 AES-256 主密钥 |
| `DUKOU_ADMIN_USER` | `admin` | 首次启动创建的管理员用户名 |
| `DUKOU_ADMIN_PASS` | 随机生成 | 首次启动创建的管理员密码 |
| `DUKOU_DEMO_TARGET` | `false` | 设为 `true` 时启动内置模拟目标站 A 便于体验 |
