# docklet-ext-postgres

[Docklet](https://github.com/SliverKeigo/docklet-app) 的 PostgreSQL 数据库驱动，基于纯 Rust `postgres` 与 `postgres-native-tls` 实现，**无需安装 `libpq` 客户端**。支持 PostgreSQL 10 至 17，预编译发布覆盖 macOS（`arm64` / `x64`）、Linux（`x64`）与 Windows（`x64`）。

## 安装

在 Docklet 的 **设置 → 驱动** 中手动下载安装或升级（永不静默自动更新），也可以本地构建后选择 **从目录安装…**。

## 功能特性

驱动作为独立进程运行，实现 [docklet-driver-api](https://github.com/SliverKeigo/docklet-driver-api) 协议，支持：

- **连接与加密**：TLS / SSL 加密连接（`sslMode`: `disable` / `prefer` / `require`）。
- **完整元数据**：通过 `pg_catalog` 读取模式、表、视图、列、索引、约束、外键、被引用外键、触发器（含触发事件位掩码解析）、表统计信息与 DDL。
- **查询与事务**：查询执行、基于 `CancelToken` 的即时取消、手动提交 / 自动提交事务管理与批量 DDL 导出。
- **安全护栏**：支持嵌套注释、美元引号与修改型 CTE 的 SQL 读写安全守卫、非有限浮点安全编码，附带契约与属性测试。

## 本地开发与测试

```sh
cargo test
./scripts/package.sh    # 打包到 dist/postgres，可在 Docklet 设置里「从目录安装」
```

## 发布

同步更新 `Cargo.toml` 与 `manifest.json` 中的 `version`，推送后打 tag `v<version>`。GitHub Actions 会构建多平台安装包并连同 `driver.json` 发布到 Releases。

## License

[MIT](./LICENSE)
