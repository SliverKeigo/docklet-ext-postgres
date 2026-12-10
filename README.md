# docklet-ext-postgres

Docklet 的 PostgreSQL 驱动，基于纯 Rust `postgres` 与 `postgres-native-tls` 实现，无需安装 `libpq` 客户端。支持 PostgreSQL 10 至 17，覆盖 macOS（arm64 / x64）、Linux（x64）与 Windows（x64）。

可在 Docklet 的「设置 → 驱动」中手动下载安装或升级，也可以本地构建后选择「从目录安装…」。

驱动作为独立进程运行，实现 [docklet-driver-api](https://github.com/SliverKeigo/docklet-driver-api) 协议，支持：

- TLS / SSL 加密连接（`sslMode`: `disable` / `prefer` / `require`）
- `pg_catalog` 元数据读取（模式、表、视图、列、索引、约束、外键、被引用外键、触发器、统计信息与 DDL）
- 查询执行、取消（`CancelToken`）、手动提交 / 自动提交事务管理与批量 DDL 导出

## 开发

```sh
cargo test
./scripts/package.sh    # 打包到 dist/postgres，可在 Docklet 设置里「从目录安装」
```

## 发布

同步更新 `Cargo.toml` 与 `manifest.json` 中的 `version`，推送后打 tag `v<version>`。GitHub Actions 会构建多平台安装包并连同 `driver.json` 发布到 Releases。

## License

MIT OR Apache-2.0
