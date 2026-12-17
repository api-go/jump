# v0.0.1 验证

在模块目录使用 Go 1.25+ 和非 root 账号。OpenSSH 集成测试需要 ssh、sshd、ssh-keygen、scp、curl、htpasswd 和 Python 3。测试使用临时目录、回环地址和独立密钥。

```sh
GOWORK=off go vet ./...
GOWORK=off go test -v ./...
GOWORK=off go test -bench=. ./...
python3 tests/openssh.py
JUMP_TEST_EXPIRY=1 python3 tests/openssh.py
```

- 单元测试覆盖旧策略 ID 迁移、重复加载和跨组共享人员的授权边界。
- OpenSSH 测试覆盖密钥加密、注册、默认拒绝、改名、重启后重连、授权变更、命令、交互输入、SCP 上传下载和审计。安装脚本测试替代了 systemd、登录会话和 HTTPS 传输，SSH 使用真实本机进程。
- 临时通道覆盖同机并行、主动撤销、授权文件清理。设置 JUMP_TEST_EXPIRY 后仅测试构建使用 3 秒时限，验证首次无人使用、并发会话和最后一个会话退出后的清理。
- API 覆盖子账号、密码修改、撤权、禁止越权、动态创建组、获取命令和删除组。浏览器人工或自动验证选择不同组时显示命令与剪贴板一致。
- Darwin arm64、Apple M3 Max，BenchmarkDelegatedView 约 102 ns/op，样本含两组、一位共享人员，仅测内存过滤。
- 当前工作区无 ai/tools/getExports，使用 GOWORK=off go doc . 和源码路由交叉核对。服务为 main 包，无供外部导入的 Go API。
