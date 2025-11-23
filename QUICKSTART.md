# 快速启动指南

## 1. 安装依赖

```bash
pip install -r requirements.txt
```

**注意**：使用 `python-nmap` 需要系统已安装 nmap。如果未安装，工具会自动降级到简单的 Socket 连接检测。

### Windows 安装 nmap
- 下载：https://nmap.org/download.html
- 或使用 Chocolatey: `choco install nmap`

### Linux 安装 nmap
```bash
# Ubuntu/Debian
sudo apt-get install nmap

# CentOS/RHEL
sudo yum install nmap
```

## 2. 配置

### 方式一：使用配置文件

复制示例配置文件：
```bash
cp config.yaml.example config.yaml
```

编辑 `config.yaml`，填写 FOFA API 信息（可选）：
```yaml
fofa:
  email: "your_email@example.com"
  api_key: "your_api_key"
```

### 方式二：仅使用文件输入

如果不想使用 FOFA，只需创建 `ips.txt` 文件，每行一个目标：
```
192.168.1.1
example.com:7001
10.0.0.1:8080
```

## 3. 运行

```bash
python main.py
```

## 4. 查看结果

- 漏洞目标保存在 `result_vuln.txt`
- 详细日志保存在 `scanner.log`

## 功能说明

### CDN 检测
工具会自动检测目标是否部署了 CDN。如果检测到 CDN，会跳过直接扫描，避免误报。

### 端口扫描
工具会扫描配置的端口（默认 7001, 8080），并尝试识别 Weblogic 服务。

### FOFA 资产拓展
如果配置了 FOFA API，工具会自动从 FOFA 获取资产并加入扫描队列。

### 并发检测
使用多线程并发检测，默认 20 个线程，可在配置文件中调整。

## 常见问题

### Q: nmap 未安装怎么办？
A: 工具会自动降级到 Socket 连接检测，功能不受影响，只是速度稍慢。

### Q: 如何添加新的 POC？
A: 在 `pocs/` 目录下创建新文件，继承 `BasePoc` 类，实现 `verify()` 和 `generate_payload()` 方法。

### Q: 如何调整并发数？
A: 编辑 `config.yaml` 中的 `scan.threads` 参数。

