# GitHub 上传指南

## 方法一：使用 Git 命令行（推荐）

### 1. 初始化 Git 仓库

在项目根目录打开终端/命令行，执行：

```bash
# 初始化 Git 仓库
git init

# 添加所有文件到暂存区
git add .

# 查看将要提交的文件（确认敏感文件不会被提交）
git status
```

### 2. 创建首次提交

```bash
# 创建首次提交
git commit -m "Initial commit: Auto-WebLogicScanner - 自动化 Weblogic 漏洞检测工具"
```

### 3. 在 GitHub 上创建仓库

1. 登录 GitHub
2. 点击右上角的 **+** 号，选择 **New repository**
3. 填写仓库信息：
   - **Repository name**: `Auto-WebLogicScanner`（或你喜欢的名字）
   - **Description**: `自动化 Weblogic 漏洞检测工具，支持批量扫描、CDN 识别、FOFA 资产拓展和插件化 POC 验证`
   - **Visibility**: 选择 Public（公开）或 Private（私有）
   - **不要**勾选 "Initialize this repository with a README"（因为我们已经有了）
4. 点击 **Create repository**

### 4. 连接远程仓库并推送

GitHub 创建仓库后会显示命令，复制并执行：

```bash
# 添加远程仓库（将 YOUR_USERNAME 替换为你的 GitHub 用户名）
git remote add origin https://github.com/YOUR_USERNAME/Auto-WebLogicScanner.git

# 或者使用 SSH（如果你配置了 SSH key）
# git remote add origin git@github.com:YOUR_USERNAME/Auto-WebLogicScanner.git

# 推送代码到 GitHub
git branch -M main
git push -u origin main
```

### 5. 验证上传

刷新 GitHub 仓库页面，应该能看到所有文件都已上传。

---

## 方法二：使用 GitHub Desktop（图形界面）

### 1. 安装 GitHub Desktop

从 [GitHub Desktop 官网](https://desktop.github.com/) 下载并安装。

### 2. 登录 GitHub 账号

打开 GitHub Desktop，使用你的 GitHub 账号登录。

### 3. 添加本地仓库

1. 点击 **File** → **Add Local Repository**
2. 选择项目目录：`E:\ALL_resouces\Code\Py-project\Auto-WebLogicScanner`
3. 点击 **Add repository**

### 4. 提交更改

1. 在左侧会显示所有更改的文件
2. 在底部填写提交信息：`Initial commit: Auto-WebLogicScanner`
3. 点击 **Commit to main**

### 5. 发布到 GitHub

1. 点击右上角的 **Publish repository**
2. 填写仓库名称和描述
3. 选择是否公开（Public/Private）
4. 点击 **Publish repository**

---

## 方法三：使用 VS Code 内置 Git（最简单）

### 1. 在 VS Code 中打开项目

### 2. 初始化仓库

1. 点击左侧的 **源代码管理** 图标（或按 `Ctrl+Shift+G`）
2. 点击 **初始化存储库**

### 3. 暂存并提交

1. 点击 **+** 号暂存所有更改
2. 在消息框输入：`Initial commit: Auto-WebLogicScanner`
3. 点击 **✓** 提交

### 4. 发布到 GitHub

1. 点击左下角的 **...** 菜单
2. 选择 **发布到 GitHub**
3. 选择仓库名称和可见性
4. 点击 **确定**

---

## 重要提示

### ✅ 已自动忽略的文件

以下文件**不会**被上传到 GitHub（已在 `.gitignore` 中配置）：

- `config.yaml` - 配置文件（可能包含 API Key）
- `ips.txt` - 目标列表（可能包含敏感信息）
- `*.log` - 日志文件
- `result_*.txt` - 扫描结果文件
- `__pycache__/` - Python 缓存文件
- `venv/` - 虚拟环境

### ⚠️ 安全建议

1. **检查敏感信息**：上传前确认 `config.yaml` 和 `ips.txt` 不会被提交
2. **使用示例文件**：`config.yaml.example` 会被上传，这是安全的
3. **API Key 安全**：如果意外提交了包含 API Key 的配置文件，立即：
   - 在 GitHub 上删除该文件
   - 重新生成 API Key
   - 更新本地配置文件

### 📝 后续更新代码

```bash
# 添加更改的文件
git add .

# 提交更改
git commit -m "描述你的更改"

# 推送到 GitHub
git push
```

### 🔄 从 GitHub 拉取更新

```bash
# 拉取最新代码
git pull
```

---

## 添加项目描述和标签

上传后，建议在 GitHub 仓库页面：

1. 点击 **Settings** → **General**
2. 在 **Topics** 中添加标签：
   - `security`
   - `weblogic`
   - `vulnerability-scanner`
   - `penetration-testing`
   - `python`
   - `cve-2019-2725`

3. 在 README 中添加徽章（可选）：

```markdown
![Python](https://img.shields.io/badge/python-3.7+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
```

---

## 常见问题

### Q: 提示需要身份验证？

**A**: 使用 Personal Access Token（推荐）：
1. GitHub → Settings → Developer settings → Personal access tokens → Tokens (classic)
2. 生成新 token，勾选 `repo` 权限
3. 使用 token 作为密码

### Q: 如何删除已上传的敏感文件？

**A**: 
```bash
# 从 Git 历史中删除文件
git rm --cached config.yaml
git commit -m "Remove sensitive config file"
git push
```

### Q: 如何添加 LICENSE？

**A**: 在 GitHub 仓库页面点击 **Add file** → **Create new file**，文件名输入 `LICENSE`，GitHub 会自动提示选择许可证模板。

---

祝上传顺利！🎉

