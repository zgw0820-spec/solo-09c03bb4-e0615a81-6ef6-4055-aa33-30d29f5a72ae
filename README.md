# h2c 明文 HTTP/2 抓包工作台

零第三方依赖（仅 Python 3.11 标准库）的明文 HTTP/2（h2c）抓包核验与复现集
构建工作台。抓包是**只读输入**：工作台绝不删帧、不改原文件，而是流式重编出
一个仅含所选奇数流的新 `.h2c` 文件，避免直接删帧导致的 HPACK 动态表索引错位
与流控窗口透支。

## 能力对照

| 需求 | 实现 |
| --- | --- |
| 24 字节前导核验（RFC 9113 §3.5） | `h2c/parser.py` 逐字节比对 `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` |
| 仅允许 DATA / HEADERS / CONTINUATION / RST_STREAM / SETTINGS / WINDOW_UPDATE，禁填充禁优先级 | 帧类型白名单 + `PADDED(0x8)` / `PRIORITY(0x20)` 标志检查 |
| RFC 7541 动态表多流共用、有界 | `h2c/hpack.py` 单一 `Decoder` 随连接演进，表上限 4096 |
| 静态表限 1..7、禁哈夫曼 | `STATIC_INDEX_LIMIT = 7`；字符串高位置位即报 `HPACK_ERROR` |
| 奇数新流递增 | 偶数报 `STREAM_ID_EVEN`，非递增报 `STREAM_ID_ORDER` |
| 未完头块须同流连续 CONTINUATION 闭合 | 异帧插入报 `HEADER_BLOCK_OPEN`，断尾报 `HEADER_BLOCK_TRUNCATED` |
| DATA 同扣连接与流窗 | 双窗口独立记账，透支分别报 `WINDOW_OVERDRAWN_CONNECTION/STREAM` |
| 单帧上限 | 超 `MAX_FRAME_SIZE` 报 `FRAME_TOO_LARGE`（含帧号、字节偏移） |
| 违规定位 | 每条违规带 1 基帧号、绝对字节偏移、代码与原因 |
| 选奇数流 + 目标并发/动态表/单帧上限建复现集 | `h2c/exporter.py`，原序在途流超限或缺流即拒收 |
| 流式重编首部、拆帧、补窗 | HEADERS 超 cap 拆 CONTINUATION；DATA 超 cap 拆帧；先补连接/流 `WINDOW_UPDATE` 再发帧 |
| 重导入仅含所选流且首部/终态/正文一致 | `reimport_verify()` 比对首部、终态原因与正文 SHA-256 |
| 32 MiB 正文内存增幅 ≤ 8 MiB | DATA 以 64 KiB 流式分块哈希/拷贝，实测峰值增幅约 2.3 MiB |
| 合法及越界/透支/失配/断尾样本 | `h2c/samples.py` 15 个确定性样本（13 违规 + 2 常规合法，另可按需生成 32 MiB 大正文样本），可网页试跑或上传 |
| 服务存活且现态不变 | 全局异常兜底，`/api/health` 只读；测试覆盖拒收后存活 |
| Docker Compose 启动 | 见下文 |

## 目录结构

```
app/
  h2c/
    frames.py      # RFC 9113 常量、9 字节帧头读写
    hpack.py       # RFC 7541 受限编解码（无哈夫曼、静态 1..7、有界动态表）
    parser.py      # 流式解析/核验，DATA 不入内存，违规带帧号与偏移
    exporter.py    # 复现集流式导出 + 重导入一致性校验
    samples.py     # 合法与违规样本生成器
    server.py      # http.server 实现的 JSON/上传 API
    cli.py         # 命令行入口
  static/index.html# 单页工作台
  run.py           # 兼容 python -I 的启动器
  tests/test_h2c.py
Dockerfile
docker-compose.yml
```

## Docker Compose 启动

```bash
docker compose up --build
# 打开 http://localhost:8080
```

容器以非 root 用户运行，上传物、导出物与样本落在独立卷 `h2c-data`
（容器内 `/data`），健康检查每 10 秒探测 `/api/health`。

## 本地直接运行

```bash
# 服务（-I 隔离模式，忽略环境变量与用户 site-packages）
python3 -I app/run.py            # 默认 0.0.0.0:8080
H2C_PORT=9090 python3 -I app/run.py

# 命令行
python3 -m h2c.cli samples ./samples
python3 -m h2c.cli analyze ./samples/legal_multistream.h2c
python3 -m h2c.cli export capture.h2c rep.h2c \
    --streams 1 3 --concurrent 8 --table-size 1024 --frame-cap 16384
```

## HTTP API

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/health` | 存活探针，返回当前分析标签（不改变现态） |
| `GET /api/samples` | 内置样本清单（含合法/违规标记与大小） |
| `POST /api/analyze` | multipart 上传 `.h2c`，返回摘要、流视图与违规 |
| `POST /api/analyze/sample` | 按名称分析内置样本 |
| `POST /api/export` | 入参 `source_token, streams, max_concurrent, table_size, frame_cap`；拒收返回 422 |
| `POST /api/reimport` | 重新解析导出文件 |
| `GET /api/download/<token>` | 下载导出的 `.h2c` |
| `GET /api/state` | 查看当前工件与现态 |

## 测试

```bash
cd app
python3 -I -m unittest discover -s tests -v
```

35 个用例覆盖 HPACK 整数/字符串、全部违规样本、导出重导入闭环、拒收规则、
32 MiB 内存约束、24 字节前导以及 HTTP API 存活不变性。

## 安全与不可信输入约定

* 上传文件保存到独立数据目录，文件名做字符白名单清洗，禁止路径穿越；
* 解析器以固定分块读取 DATA，正文只增量更新 SHA-256，不整体驻留内存；
* 所有请求异常都返回 JSON 错误且不终止工作线程；
* 处理外来数据的 Python 进程统一以 `python -I` 启动，避免从 cwd 加载
  被植入的模块。
