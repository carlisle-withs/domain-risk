# 迁移包说明

这个目录用于生成发给新机器的完整迁移包。

核心内容：

- `docker-compose.yml`: 新机 Docker 部署入口
- `.env*.example`: 环境变量模板
- 根目录 `docker/backend/Dockerfile`: Django / Celery 镜像构建文件（前端镜像在 `docker/frontend/Dockerfile`）
- `docker/scripts/export_databases.sh`: 源机流式导出数据库
- `docker/scripts/import_databases.sh`: 新机导入数据库
- `docs/DEPLOYMENT.md`: 完整部署流程
- `source_manifest/rsync_excludes.txt`: 打包排除规则

数据库数据不随本压缩包提供。

如果后续需要迁库，在源机单独执行：

```bash
bash migration_bundle/docker/scripts/export_databases.sh ./migration_bundle/artifacts/db
```

它会单独输出压缩后的 `sql.gz` 文件，你可以再按需传到新机器。
