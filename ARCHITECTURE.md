# 项目架构说明

## 目录结构

```
Auto-WebLogicScanner/
├── main.py                 # 主程序入口
├── config.yaml             # 配置文件（需自行创建）
├── config.yaml.example     # 配置文件示例
├── ips.txt                 # 目标列表文件
├── requirements.txt        # Python 依赖
├── README.md              # 项目说明
├── QUICKSTART.md          # 快速启动指南
├── ARCHITECTURE.md        # 架构说明（本文件）
├── utils/                 # 工具模块
│   ├── __init__.py
│   ├── logger.py          # 日志模块（彩色输出）
│   ├── cdn_checker.py     # CDN 检测模块
│   ├── asset_collector.py # 资产收集模块（端口扫描）
│   └── fofa_searcher.py   # FOFA API 集成
├── pocs/                  # POC 插件目录
│   ├── __init__.py
│   ├── base_poc.py        # POC 基类
│   └── cve_2019_2725.py   # CVE-2019-2725 POC
└── engine/                # 检测引擎
    ├── __init__.py
    └── poc_engine.py      # POC 检测引擎（并发控制）
```

## 核心模块说明

### 1. 主程序 (main.py)

`AutoWebLogicScanner` 类负责整个工作流的协调：

1. **初始化**：加载配置文件，初始化各个组件
2. **资产输入**：从文件或 FOFA 获取目标
3. **预处理**：CDN 检测、存活检测、端口扫描
4. **漏洞扫描**：调用 POC 引擎进行批量检测
5. **结果输出**：保存漏洞结果，打印摘要

### 2. CDN 检测模块 (utils/cdn_checker.py)

**功能**：
- 通过 DNS 解析判断目标是否部署 CDN
- 检查 IP 是否属于知名 CDN 服务商网段
- 获取真实 IP（如果未部署 CDN）

**实现方式**：
- 使用 `dnspython` 查询 DNS A 记录
- 备用方案：使用 `socket.gethostbyname`
- 检查 IP 数量阈值（默认 10 个）
- 匹配 CDN IP 段（Cloudflare、Akamai、Fastly 等）

### 3. 资产收集模块 (utils/asset_collector.py)

**功能**：
- 端口扫描（基于 python-nmap）
- 存活检测
- Weblogic 服务识别

**实现方式**：
- 优先使用 nmap 进行端口扫描（TCP 连接扫描，兼容 Windows）
- 如果 nmap 不可用，降级到 Socket 连接检测
- 通过 HTTP 响应特征识别 Weblogic 服务

### 4. FOFA 集成模块 (utils/fofa_searcher.py)

**功能**：
- 通过 FOFA API 获取资产
- 解析 Base64 编码的搜索结果
- 清洗和去重目标列表

**实现方式**：
- 调用 FOFA API v1
- 支持自定义搜索语法
- 自动解析 IP、端口、主机信息

### 5. POC 插件化结构

#### 基类 (pocs/base_poc.py)

所有 POC 必须继承 `BasePoc` 类，实现以下方法：

- `verify()`: 验证漏洞是否存在
- `generate_payload()`: 生成攻击载荷

**提供的工具方法**：
- `_get_url()`: 构建完整 URL
- `_send_request()`: 发送 HTTP 请求（支持重试、SSL 忽略）

#### CVE-2019-2725 POC (pocs/cve_2019_2725.py)

**验证逻辑**：
1. 生成包含 `work:WorkContext` 标签的恶意 XML 载荷
2. 向 `/_async/AsyncResponseService` 发送 POST 请求
3. 检查 HTTP 状态码（202 或 500）
4. 深度解析响应体，查找 Weblogic 特征字符串
5. 降低误报率

### 6. 检测引擎 (engine/poc_engine.py)

**功能**：
- 批量并发检测
- 任务队列管理
- 结果收集和保存

**实现方式**：
- 使用 `ThreadPoolExecutor` 实现多线程并发
- 自动将目标分发到空闲线程
- 实时保存漏洞结果到文件
- 显示扫描进度

## 工作流程

```
开始
  ↓
加载配置
  ↓
获取目标（文件/FOFA）
  ↓
预处理阶段
  ├─ CDN 检测（如启用）
  ├─ 存活检测
  ├─ 端口扫描
  └─ Weblogic 识别
  ↓
漏洞扫描阶段
  ├─ 创建线程池
  ├─ 分发任务
  ├─ 执行 POC 验证
  └─ 收集结果
  ↓
结果输出
  ├─ 保存到文件
  ├─ 打印摘要
  └─ 显示漏洞目标
  ↓
结束
```

## 扩展指南

### 添加新的 POC

1. 在 `pocs/` 目录下创建新文件，如 `cve_2020_xxx.py`
2. 继承 `BasePoc` 类
3. 实现 `verify()` 和 `generate_payload()` 方法
4. 在 `main.py` 中导入并使用：

```python
from pocs.cve_2020_xxx import CVE_2020_XXX

# 在 run() 方法中
results = self.poc_engine.scan(self.alive_targets, CVE_2020_XXX)
```

### 添加新的资产源

1. 在 `utils/` 目录下创建新的搜索器类
2. 实现 `search()` 方法，返回目标列表
3. 在 `main.py` 中集成

### 自定义检测逻辑

修改 `main.py` 中的 `preprocess_targets()` 方法，添加自定义的预处理逻辑。

## 技术栈

- **Python 3.7+**
- **requests**: HTTP 请求
- **python-nmap**: 端口扫描
- **dnspython**: DNS 解析
- **PyYAML**: 配置文件解析
- **colorama**: 彩色日志输出
- **ThreadPoolExecutor**: 并发控制

## 安全注意事项

1. **仅用于授权测试**：本工具仅供安全研究和授权测试使用
2. **遵守法律法规**：使用者需遵守相关法律法规
3. **责任声明**：不得用于非法用途，作者不承担任何责任

