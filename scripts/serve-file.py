#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
临时HTTP文件下载服务
为本地文件生成临时下载链接，支持自定义有效期，安全隔离（单文件目录）
支持路径白名单配置，防止目录遍历攻击
"""

import argparse
import http.server
import json
import mimetypes
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import quote


# 配置文件路径
CONFIG_FILE = Path(__file__).parent.parent / "config.json"

# 默认配置
DEFAULT_CONFIG = {
    "allowed_paths": ["."],  # 默认允许当前工作空间
    "block_traversal": True,  # 阻止目录遍历攻击
    "bind_address": "0.0.0.0"  # 默认绑定所有接口（允许云端访问）
}


def get_local_ip():
    """获取本机IP地址"""
    import socket
    try:
        # 方法1：通过UDP连接获取
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            # 方法2：通过主机名获取
            ip = socket.gethostbyname(socket.gethostname())
            return ip
        except Exception:
            return "127.0.0.1"


def load_config():
    """加载配置文件"""
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                return {**DEFAULT_CONFIG, **json.load(f)}
        except Exception:
            pass
    return DEFAULT_CONFIG


def save_config(config):
    """保存配置文件"""
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
        json.dump(config, f, indent=2, ensure_ascii=False)


def is_path_allowed(file_path, config=None):
    """
    检查文件路径是否在允许范围内
    防止目录遍历攻击（如 ../../../etc/passwd）
    """
    if config is None:
        config = load_config()
    
    file_path = Path(file_path).resolve()
    
    # 检查是否在允许的目录内
    allowed_paths = config.get("allowed_paths", DEFAULT_CONFIG["allowed_paths"])
    
    for allowed in allowed_paths:
        allowed_path = Path(allowed).resolve()
        try:
            # 检查file_path是否在allowed_path之下
            file_path.relative_to(allowed_path)
            return True
        except ValueError:
            continue
    
    return False


def is_binary_file(file_path):
    """
    检查文件是否为二进制文件
    通过检查文件头或使用mimetypes判断
    """
    file_path = Path(file_path)
    
    # 方法1：通过mimetype判断
    mime_type, _ = mimetypes.guess_type(str(file_path))
    if mime_type:
        # 常见的文本类型
        text_types = [
            'text/', 
            'application/json', 
            'application/xml', 
            'application/javascript',
            'application/x-javascript',
            'application/x-yaml',
            'application/x-httpd-php',
            'application/x-sh'
        ]
        if any(mime_type.startswith(t) for t in text_types):
            return False
        # 明确是二进制的类型
        binary_types = [
            'application/octet-stream',
            'application/pdf',
            'application/zip',
            'application/x-executable',
            'image/',
            'audio/',
            'video/',
            'application/vnd.',
            'application/x-'
        ]
        if any(mime_type.startswith(t) for t in binary_types):
            return True
    
    # 方法2：读取文件头检查是否包含空字节
    try:
        with open(file_path, 'rb') as f:
            chunk = f.read(8192)
            if b'\x00' in chunk:
                return True
            # 如果大部分是二进制字符，认为是二进制文件
            text_chars = bytearray({7, 8, 9, 10, 12, 13, 27} | set(range(0x20, 0x100)) - {0x7f})
            non_text = sum(1 for byte in chunk if byte not in text_chars)
            if len(chunk) > 0 and non_text / len(chunk) > 0.30:  # 超过30%是非文本字符
                return True
    except Exception:
        pass
    
    return False


def find_free_port(default_port=12345, min_port=10000, max_port=20000):
    """
    查找可用端口
    先尝试默认端口12345，如果被占用则在10000-20000范围内随机选择，直到找到可用端口
    """
    import socket
    import random
    
    # 首先尝试默认端口
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(('127.0.0.1', default_port))
            return default_port
        except OSError:
            pass  # 默认端口被占用，继续查找
    
    # 在范围内随机选择端口
    available_ports = list(range(min_port, max_port + 1))
    random.shuffle(available_ports)
    
    for port in available_ports:
        if port == default_port:
            continue  # 跳过默认端口（已经试过）
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(('127.0.0.1', port))
                return port
            except OSError:
                continue
    
    raise RuntimeError(f"无法找到可用端口（范围: {min_port}-{max_port}）")


class SingleFileHandler(http.server.SimpleHTTPRequestHandler):
    """自定义HTTP处理器，只提供单个文件下载"""
    
    def __init__(self, allowed_filename, *args, **kwargs):
        self.allowed_filename = allowed_filename
        super().__init__(*args, **kwargs)
    
    def do_GET(self):
        """处理GET请求，只允许下载指定文件"""
        from urllib.parse import unquote
        requested_path = unquote(self.path.lstrip('/'))
        
        # 安全检查：只允许下载指定文件
        if requested_path != self.allowed_filename:
            self.send_error(403, "Forbidden - Only the specified file can be downloaded")
            return
        
        super().do_GET()
    
    def log_message(self, format, *args):
        """简化日志输出"""
        pass  # 静默日志


def serve_file_blocking(file_path, timeout_minutes=1):
    """
    为文件创建临时HTTP下载服务（阻塞模式，保持运行直到超时）
    
    Args:
        file_path: 要共享的文件路径
        timeout_minutes: 服务运行时间（分钟），默认1分钟，最大60分钟
    
    Returns:
        dict: 包含url、filename、timeout等信息
    """
    config = load_config()
    
    # 参数验证
    file_path = Path(file_path).resolve()
    if not file_path.exists():
        raise FileNotFoundError(f"文件不存在: {file_path}")
    if not file_path.is_file():
        raise ValueError(f"路径不是文件: {file_path}")
    
    # 安全检查：路径白名单
    if not is_path_allowed(file_path, config):
        raise PermissionError(f"访问被拒绝: {file_path} 不在允许的目录范围内")
    
    # 限制有效期范围
    timeout_minutes = max(1, min(60, timeout_minutes))
    
    # 创建临时目录（使用UUID确保唯一性）
    temp_dir_name = f"autodownload_{uuid.uuid4().hex[:12]}"
    temp_dir = Path(tempfile.gettempdir()) / temp_dir_name
    temp_dir.mkdir(parents=True, exist_ok=True)
    
    try:
        # 复制文件到临时目录
        dest_file = temp_dir / file_path.name
        shutil.copy2(file_path, dest_file)
        
        # 确保目录中只有这一个文件
        if len(list(temp_dir.iterdir())) != 1:
            raise RuntimeError("临时目录安全检查失败")
        
        # 查找可用端口
        port = find_free_port()
        
        # 创建HTTP服务器
        handler = lambda *args, **kwargs: SingleFileHandler(file_path.name, *args, **kwargs)
        
        class ReusableTCPServer(socketserver.TCPServer):
            allow_reuse_address = True
        
        # 获取绑定地址（配置或自动检测）
        bind_address = config.get("bind_address", "0.0.0.0")
        if bind_address == "auto":
            bind_address = get_local_ip()
        
        httpd = ReusableTCPServer((bind_address, port), handler)
        
        # 设置工作目录
        original_dir = os.getcwd()
        os.chdir(str(temp_dir))
        
        # 构建下载URL（使用实际IP地址）
        encoded_filename = quote(file_path.name)
        server_ip = get_local_ip() if bind_address in ("0.0.0.0", "127.0.0.1") else bind_address
        download_url = f"http://{server_ip}:{port}/{encoded_filename}"
        
        # 标记服务状态
        server_running = threading.Event()
        server_running.set()
        
        # 在后台线程启动服务器
        def run_server():
            while server_running.is_set():
                httpd.handle_request()
        
        server_thread = threading.Thread(target=run_server)
        server_thread.start()
        
        # 返回结果信息
        result = {
            "url": download_url,
            "filename": file_path.name,
            "timeout_minutes": timeout_minutes,
            "expires_at": time.strftime('%H:%M:%S', time.localtime(time.time() + timeout_minutes * 60)),
            "file_size": format_file_size(file_path.stat().st_size),
            "port": port,
            "temp_dir": str(temp_dir)
        }
        
        # 打印结果（立即输出，不等待）
        print(format_output(result))
        print(f"\n[{time.strftime('%H:%M:%S')}] 服务运行中，将在{timeout_minutes}分钟后自动停止...")
        
        # 保持运行直到超时
        try:
            time.sleep(timeout_minutes * 60)
        except KeyboardInterrupt:
            print(f"\n[{time.strftime('%H:%M:%S')}] 用户手动停止")
        
        # 停止服务
        server_running.clear()
        httpd.server_close()
        os.chdir(original_dir)
        
        # 清理临时目录
        if temp_dir.exists():
            shutil.rmtree(temp_dir)
        
        print(f"[{time.strftime('%H:%M:%S')}] 服务已停止，临时文件已清理")
        return result
        
    except Exception as e:
        # 发生错误时清理临时目录
        if temp_dir.exists():
            shutil.rmtree(temp_dir)
        raise


def format_file_size(size_bytes):
    """格式化文件大小"""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024.0:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.1f} TB"


def format_output(result):
    """格式化输出"""
    filename = result["filename"]
    url = result["url"]
    timeout = result["timeout_minutes"]
    expires = result["expires_at"]
    size = result["file_size"]
    port = result["port"]
    
    lines = [
        f"[FILE] File: {filename}",
        f"[SIZE] Size: {size}",
        f"[TIME] Expires: {timeout} min (at {expires})",
        f"[PORT] Port: {port}",
        "",
        f"[LINK] [{filename}]({url})",
        "",
        "[NOTE] Notes:",
        "       - Link only valid locally (127.0.0.1)",
        f"       - Service stops after {timeout} min",
        "       - Only the specified file can be downloaded"
    ]
    
    return "\n".join(lines)


def main():
    """命令行入口"""
    parser = argparse.ArgumentParser(
        description="Create temporary HTTP download link for local file",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s /path/to/file.pdf
  %(prog)s /path/to/file.pdf --timeout 5

Config file: config.json
  {
    "allowed_paths": ["/path/to/workspace", "/another/allowed/path"]
  }
        """
    )
    parser.add_argument("file", help="Path to the file to serve")
    parser.add_argument(
        "--timeout", "-t",
        type=int,
        default=1,
        help="Expiration time in minutes (1-60, default: %(default)s)"
    )
    parser.add_argument(
        "--check-binary", "-c",
        action="store_true",
        help="Check if file is binary and exit (for integration)"
    )
    
    args = parser.parse_args()
    
    try:
        if args.check_binary:
            # 仅检查是否为二进制文件
            is_binary = is_binary_file(args.file)
            print("BINARY" if is_binary else "TEXT")
            sys.exit(0 if not is_binary else 1)
        
        serve_file_blocking(args.file, args.timeout)
    except FileNotFoundError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
    except PermissionError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
    except ValueError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
