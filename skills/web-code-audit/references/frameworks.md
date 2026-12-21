# 框架认证中间件入口参考

按语言/框架列出定位认证配置的关键文件和方法。

## Java / Spring

- **Spring Security**: `SecurityConfig.java` 或 `WebSecurityConfig.java` → `SecurityFilterChain` Bean → `requestMatchers("/admin/**").authenticated()`
- **Shiro**: `ShiroConfig.java` → `shiroFilterFactoryBean()` → `filterChainDefinitionMap` → anon 豁免路径
- **注解**: `@PreAuthorize`, `@RolesAllowed`, `@RequiresPermissions`, `@IgnoreAuth`（反模式）

白名单通常出现在 `shiroFilterChainDefinitionMap.put("/path", "anon")` 或 Spring Security 的 `permitAll()`。

## PHP

- **Laravel**: `app/Http/Kernel.php` → `$middlewareGroups` / `$routeMiddleware`；路由文件 `routes/web.php` 中的 `->middleware('auth')`
- **ThinkPHP**: `config/middleware.php`；Controller 基类的 `_initialize()` 方法
- **Symfony**: `config/packages/security.yaml` → `access_control` 白名单
- **原生 PHP**: 搜索 `$_SESSION`/`session_start()`, `.htaccess` IP 限制, `header('Location: login.php')` 跳转

## Python

- **Django**: `settings.py` → `MIDDLEWARE` 列表；`@login_required` 装饰器；DRF `permission_classes`
- **Flask**: `@app.before_request`；`flask_login` 的 `@login_required`；`@app.route` 路由定义
- **FastAPI**: `app.add_middleware()`；路径装饰器的 `dependencies=[Depends(get_current_user)]`

## Go

- **Gin**: `router.Use(middleware)` 全局注册；`router.Group("/admin", middleware)` 分组
- **Echo**: `e.Use(middleware)`；`e.Group("/api", middleware)`
- **Beego**: `beego.InsertFilter` 全局过滤器；Controller 的 `Prepare()` 方法

## Node.js

- **Express**: `app.use(authMiddleware)`；`router.use(authMiddleware)`；passport 的 `passport.authenticate()`
- **NestJS**: `@UseGuards(AuthGuard)`；`app.module.ts` 的全局 Guard 注册
- **Koa**: `app.use(authMiddleware)`；`koa-passport`

## C# / .NET

- **ASP.NET Core**: `Program.cs` → `app.UseAuthentication()` / `app.UseAuthorization()`；`[Authorize]` 属性；`[AllowAnonymous]` 豁免
- **Policy**: `services.AddAuthorization(options => options.AddPolicy(...))`

## Ruby

- **Rails**: `app/controllers/application_controller.rb` → `before_action :authenticate_user!`；Devise gem
- **Sinatra**: `before { authenticate! }` 过滤器
