# 预构建适配器

`chains-adapter-linux-amd64` 由同目录上一级的 Go 源码构建，用于避免安装插件时再拉取
`golang` 基础镜像和从 goproxy 下载模块。适配器本身很小，构建方法：

```powershell
cd security-plugins/java-chains
$env:GOOS = "linux"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "0"
$env:GOTOOLCHAIN = "go1.26.3"
go build -trimpath -ldflags "-s -w" -o prebuilt/chains-adapter-linux-amd64 .
```

- 源码模块：`github.com/zgsfsec/sentinel-java-chains`（Sentinel 适配层，MIT；许可文本见
  `../THIRD_PARTY_LICENSES/Sentinel-MIT.txt`）
- 构建时 Go 版本：go1.26.3；目标：`linux/amd64`，静态链接（`CGO_ENABLED=0`）
- 当前二进制 SHA-256：`80c791468a79e6eae004b38e6c23146e8ee22d86fadd5f877cc6b424d0de7b0c`

如需支持其它架构或重新构建，请使用对应 GOOS/GOARCH 覆盖该文件。Dockerfile 只复制这个
预构建文件，不执行 Go 构建；Java Chains CLI 的 tarball 由 vermilion 主机端下载、校验
SHA-256 后暂存到 `.cache/`。
