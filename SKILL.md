---
name: autodownload-file
description: 临时HTTP文件下载服务 - 为本地文件生成临时下载链接，支持自定义有效期，安全隔离（单文件目录），路径白名单防护，二进制文件检测。
---

# AutoDownload File

临时HTTP文件下载服务 - 为本地文件生成临时下载链接，支持自定义有效期，安全隔离（单文件目录），路径白名单防护，二进制文件检测。

## 功能

- 为本地文件生成临时HTTP下载链接
- 文件隔离：每个链接对应独立临时目录，只能下载指定文件
- 有效期控制：默认1分钟，可自定义（1-60分钟）
- 自动清理：服务停止后自动删除临时文件和目录
- 智能链接格式：优先使用可点击链接，不支持的平台使用文本
- **安全防护**：路径白名单，防止目录遍历攻击
- **二进制检测**：自动识别二进制文件，提示用户下载而非直接查看

## 安全防护

### 路径白名单

默认只允许下载当前工作空间内的文件。可通过配置文件自定义允许的路径：

```json
{
  "allowed_paths": [
    "D:\\openclaw\\workspace",
    "C:\\Users\\username\\Documents"
  ]
}
```

配置文件位置：`skills/autodownload-file/config.json`

### 目录遍历防护

阻止恶意路径如 `../../../etc/passwd`，确保只能访问白名单内的文件。

## 使用方法

### 场景1：用户要查看文件

1. **检查文件类型**：
   ```bash
   python skills/autodownload-file/scripts/serve-file.py <文件路径> --check-binary
   ```
   - 如果输出 `BINARY`：提示用户这是二进制文件，无法直接查看，询问是否需要生成下载链接
   - 如果输出 `TEXT`：正常读取并显示内容

2. **如果是二进制文件，询问用户**：
   > "这是一个二进制文件（如PDF/图片/压缩包等），无法直接查看文本内容。是否需要我为你生成一个临时下载链接？"

3. **用户确认后，生成下载链接**：
   ```bash
   python skills/autodownload-file/scripts/serve-file.py <文件路径> --timeout 5
   ```

### 场景2：用户直接要求下载文件

```bash
# 默认1分钟有效期
python skills/autodownload-file/scripts/serve-file.py <文件路径>

# 自定义有效期（分钟）
python skills/autodownload-file/scripts/serve-file.py <文件路径> --timeout 5
```

## 配置示例

创建 `skills/autodownload-file/config.json`：

```json
{
  "allowed_paths": [
    "D:\\openclaw\\workspace",
    "C:\\Users\\username\\Downloads"
  ]
}
```

## 二进制文件检测

脚本通过以下方式检测二进制文件：

1. **MIME类型判断**：根据文件扩展名判断
2. **文件内容检测**：检查文件头是否包含空字节或非文本字符

常见二进制文件类型：
- PDF、图片（jpg/png/gif等）
- 视频/音频文件
- 压缩包（zip/rar/7z等）
- 可执行文件（exe/dll等）
- Office文档（docx/xlsx/pptx等）

## 输出格式

根据消息通道自动选择：

- **支持Markdown链接的通道**：`[文件名](http://127.0.0.1:PORT/filename)`
- **纯文本通道**：`下载链接: http://127.0.0.1:PORT/filename`

## 依赖

- Python 3.7+
- 无第三方依赖（使用标准库）

## 目录结构

```
autodownload-file/
├── SKILL.md          # 本文件
├── README.md         # 使用说明
├── config.json       # 配置文件（可选）
└── scripts/
    └── serve-file.py # 主脚本
```
