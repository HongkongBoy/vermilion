# replayd 第三方依赖说明

本目录的 `replayd.exe` 从 `Full-Chain-Sentinel-System` 的 `MITM_Fuzz_Render` 模块构建，replayd 自身使用 MIT 许可证（见 `LICENSE`）。二进制同时链接/打包了以下第三方组件；这些组件不属于 replayd，请以其上游许可证和版权声明为准。

## Go 模块（按 `MITM_Fuzz_Render/go.mod`）

- `github.com/go-chi/chi/v5` — MIT
- `github.com/gorilla/websocket` — BSD-3-Clause
- `golang.org/x/net` — BSD-3-Clause
- `modernc.org/sqlite` — BSD-3-Clause
- `github.com/dop251/goja` — MIT
- `github.com/dlclark/regexp2/v2` — MIT
- `github.com/google/uuid` — BSD-3-Clause
- `github.com/mattn/go-isatty` — MIT
- `github.com/dustin/go-humanize` — MIT
- `github.com/google/pprof` — Apache-2.0
- `github.com/go-sourcemap/sourcemap` — BSD-2-Clause
- `modernc.org/libc` / `mathutil` / `memory` — BSD-3-Clause
- `golang.org/x/sys`、`golang.org/x/text`、`golang.org/x/exp`、`golang.org/x/mod`、`golang.org/x/sync`、`golang.org/x/tools` — BSD-3-Clause

## 前端运行时（按内嵌的 `web/package.json`）

- React / ReactDOM — MIT
- react-router-dom — MIT
- Tailwind CSS / `@tailwindcss/vite` — MIT
- Vite — MIT
- TypeScript — Apache-2.0
- `@vitejs/plugin-react` — MIT

如对外分发二进制，请同时保留 replayd 的 MIT 声明，并按各上游项目的 LICENSE/NOTICE 文件履行署名义务。首次使用取证渲染时按需下载的 Chrome headless shell 属于独立第三方组件，不包含在本二进制中。
