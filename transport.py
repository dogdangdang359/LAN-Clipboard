"""
LAN Clipboard - 文件传输模块
===========================
基于 TCP + 自定义分帧协议实现可靠的文件传输。

发送端流程:
  1. 连接目标设备
  2. 发送文件列表 (MSG_FILE_LIST)
  3. 等待 ACK
  4. 逐文件分块发送 (MSG_FILE_CHUNK)
  5. 发送完成通知 (MSG_TRANSFER_DONE)

接收端流程:
  1. 监听 TCP 端口
  2. 接收连接 → 启动处理线程
  3. 接收文件列表 → 发送 ACK
  4. 接收数据块 → 写入文件
  5. 收到完成通知 → 注入剪贴板
"""

import socket
import threading
import os
import hashlib
import traceback

from protocol import (
    MSG_FILE_LIST,
    MSG_FILE_CHUNK,
    MSG_TRANSFER_DONE,
    MSG_ACK,
    MSG_ERROR,
    CHUNK_SIZE,
    create_frame,
    recv_frame,
    pack_file_list_msg,
    unpack_file_list_msg,
    pack_chunk_header,
    unpack_chunk_header,
    long_path,
    encrypt_payload,
    decrypt_payload,
    FLAG_ENCRYPTED,
)


def _scan_transfer_root(transfer_root: str) -> list[str]:
    """扫描传输根目录的顶层内容，返回用户在剪贴板中看到的内容。"""
    print(f"[扫描] 扫描目录: {transfer_root}")
    try:
        lp = long_path(transfer_root)
        print(f"[扫描] 长路径: {lp}")
        entries = []
        for name in os.listdir(lp):
            full = os.path.join(transfer_root, name)
            entries.append(full)
            print(f"[扫描] 发现: {full}")
        if entries:
            return entries
    except Exception as e:
        print(f"[扫描] 扫描失败: {e}")
    # 兜底：什么都没扫到就返回 transfer_root
    print(f"[扫描] 兜底返回: {transfer_root}")
    return [transfer_root]


class TransportServer:
    """TCP 传输服务器：在每台设备上监听，接收其他设备发来的文件"""

    def __init__(self, host: str, port: int, on_transfer_complete=None, key: bytes | None = None):
        self.host = host
        self.port = port
        self._key = key               # AES-256 密钥，None = 不加密
        self._on_transfer_complete = on_transfer_complete
        self._running = False
        self._sock = None
        self._thread = None

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self):
        if self._running:
            return
        self._running = True

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(5)
        self._sock.settimeout(1.0)

        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        print(f"[传输] 服务器监听 {self.host}:{self.port}")

    def stop(self):
        self._running = False
        try:
            if self._sock:
                self._sock.close()
        except Exception:
            pass
        print("[传输] 服务器已停止")

    def _accept_loop(self):
        while self._running:
            try:
                conn, addr = self._sock.accept()
                print(f"[传输] 收到连接: {addr}")
                t = threading.Thread(
                    target=self._handle_connection,
                    args=(conn, addr),
                    daemon=True
                )
                t.start()
            except socket.timeout:
                continue
            except Exception as e:
                if self._running:
                    print(f"[传输] accept 异常: {e}")
                continue

    def _handle_connection(self, conn: socket.socket, addr):
        """处理单个传输连接"""
        received_files = []

        try:
            # 1. 接收文件列表（检测加密标志）
            result = recv_frame(conn, timeout=30)
            if result is None:
                print(f"[传输] 未收到有效的文件列表")
                conn.close()
                return
            msg_type, raw_payload, encrypted = result
            
            # 加密状态不匹配检测
            if encrypted and self._key is None:
                # 发送端加密，但本端无密钥
                print(f"[传输] 加密不匹配：发送端使用加密，本端未设置口令")
                try:
                    conn.sendall(create_frame(MSG_ERROR, b'ENCRYPTION_MISMATCH: receiver has no password'))
                    conn.shutdown(socket.SHUT_WR)
                except Exception:
                    pass
                conn.close()
                return
            if not encrypted and self._key is not None:
                # 发送端未加密，但本端有密钥
                print(f"[传输] 加密不匹配：发送端未加密，本端设置了口令")
                try:
                    conn.sendall(create_frame(MSG_ERROR, b'ENCRYPTION_MISMATCH: receiver expects encryption'))
                    conn.shutdown(socket.SHUT_WR)
                except Exception:
                    pass
                conn.close()
                return
            
            # 解密（如果需要）
            if encrypted:
                payload = decrypt_payload(self._key, raw_payload)
                if payload is None:
                    print(f"[传输] 解密失败（口令不匹配？）")
                    try:
                        conn.sendall(create_frame(MSG_ERROR, b'DECRYPTION_FAILED: password mismatch'))
                        conn.shutdown(socket.SHUT_WR)
                    except Exception:
                        pass
                    conn.close()
                    return
            else:
                payload = raw_payload
                
            if msg_type != MSG_FILE_LIST:
                print(f"[传输] 无效的消息类型: {msg_type}")
                conn.close()
                return

            file_list = unpack_file_list_msg(payload)
            if not file_list:
                print(f"[传输] 文件列表为空")
                conn.close()
                return

            # 检测是否为文件夹传输（文件名含 /）
            is_folder = any('/' in fname for fname, _ in file_list)
            print(f"[传输] 收到{'文件夹' if is_folder else '文件'}列表: {len(file_list)} 个")
            for fname, fsize in file_list[:8]:
                print(f"       - {fname} ({fsize:,} bytes)")
            if len(file_list) > 8:
                print(f"       ... 共 {len(file_list)} 个")

            # 发送 ACK（加密状态与接收到的保持一致）
            ack_payload = encrypt_payload(self._key, b'OK') if self._key else b'OK'
            conn.sendall(create_frame(MSG_ACK, ack_payload, encrypted=bool(self._key)))

            # 2. 准备接收目录（使用短路径避免本身就很长）
            import uuid
            transfer_root = os.path.join(
                os.environ.get('TEMP', os.path.expanduser('~')),
                f'lct_{uuid.uuid4().hex[:8]}'
            )
            os.makedirs(long_path(transfer_root), exist_ok=True)

            # 3. 接收数据块
            open_files = {}
            transfer_error = None  # 记录传输过程中的错误
            
            for filename, _ in file_list:
                # 路径安全校验：防止 ../ 目录穿越攻击
                safe_name = filename.replace('\\', '/')
                if safe_name.startswith('/') or '..' in safe_name.split('/'):
                    safe_name = os.path.basename(safe_name)

                # 分离目录和文件名，只截断文件名部分（不破坏目录结构）
                safe_dir = ''
                safe_file = safe_name
                if '/' in safe_name:
                    idx = safe_name.rfind('/')
                    safe_dir = safe_name[:idx]
                    safe_file = safe_name[idx + 1:]

                # 对超长文件名做 hash 截断（仅截断文件名，不触碰目录路径）
                if len(safe_file) > 120:
                    base, ext = os.path.splitext(safe_file)
                    hash_suffix = hashlib.sha1(safe_file.encode()).hexdigest()[:8]
                    safe_file = base[:80] + '_' + hash_suffix + ext

                # 重组路径并统一为当前系统分隔符
                if safe_dir:
                    safe_name = safe_dir.replace('/', os.sep) + os.sep + safe_file
                else:
                    safe_name = safe_file

                dest_path = os.path.normpath(os.path.join(transfer_root, safe_name))
                os.makedirs(long_path(os.path.dirname(dest_path)), exist_ok=True)
                open_files[filename] = open(long_path(dest_path), 'wb')

            while True:
                result = recv_frame(conn, timeout=60)
                if result is None:
                    print(f"[传输] 连接中断")
                    transfer_error = "连接中断"
                    break

                msg_type, raw_payload, encrypted = result
                
                # 解密数据块
                if encrypted:
                    payload = decrypt_payload(self._key, raw_payload)
                    if payload is None:
                        print(f"[传输] 数据块解密失败")
                        transfer_error = "数据解密失败"
                        try:
                            conn.sendall(create_frame(MSG_ERROR, b'DECRYPTION_FAILED'))
                            conn.shutdown(socket.SHUT_WR)
                        except Exception:
                            pass
                        break
                else:
                    payload = raw_payload

                if msg_type == MSG_TRANSFER_DONE:
                    print(f"[传输] 传输完成，共 {len(file_list)} 个文件")
                    # 扫描 transfer_root 顶层，返回用户实际复制的内容
                    received_files = _scan_transfer_root(transfer_root)
                    print(f"[传输] 扫描到文件: {received_files}")
                    # 发送最终确认
                    done_ack = encrypt_payload(self._key, b'DONE_ACK') if self._key else b'DONE_ACK'
                    try:
                        conn.sendall(create_frame(MSG_ACK, done_ack, encrypted=bool(self._key)))
                        print(f"[传输] 最终确认已发送")
                    except Exception as e:
                        print(f"[传输] 发送最终确认失败: {e}")
                    break

                elif msg_type == MSG_FILE_CHUNK:
                    result = unpack_chunk_header(payload)
                    if result is None:
                        print(f"[传输] 解析块头部失败")
                        continue
                    header, data = result
                    fp = open_files.get(header.filename)
                    if fp:
                        fp.seek(header.offset)
                        fp.write(data)

                elif msg_type == MSG_ERROR:
                    try:
                        err_msg = payload.decode('utf-8', errors='replace')
                        print(f"[传输] 发送端错误: {err_msg}")
                        transfer_error = err_msg
                    except Exception:
                        pass
                    break

            # 清理
            for fp in open_files.values():
                fp.close()
                
            # 如果传输出错，删除已接收的不完整文件
            if transfer_error and not received_files:
                print(f"[传输] 传输失败，清理临时目录: {transfer_root}")
                import shutil
                try:
                    shutil.rmtree(long_path(transfer_root), ignore_errors=True)
                except Exception:
                    pass

        except Exception as e:
            print(f"[传输] 处理连接异常: {e}")
            traceback.print_exc()

        finally:
            try:
                conn.close()
            except Exception:
                pass

            # 只有成功接收才通知回调
            if received_files and self._on_transfer_complete:
                print(f"[传输] 通知回调: {len(received_files)} 个文件")
                self._on_transfer_complete(received_files)
            elif not received_files:
                print(f"[传输] 未收到有效文件，跳过回调")


class TransportClient:
    """TCP 传输客户端：连接到目标设备并发送文件"""

    def __init__(self, host: str, port: int, key: bytes | None = None):
        self.host = host
        self.port = port
        self._key = key               # AES-256 密钥，None = 不加密
        self._progress_callback = None

    def set_progress_callback(self, callback):
        """设置进度回调 callback(filename, sent_bytes, total_bytes)"""
        self._progress_callback = callback

    def send_files(self, transfer_items: list[tuple[str, str, int]]) -> bool:
        """发送文件列表到目标设备

        Args:
            transfer_items: [(相对路径, 绝对源路径, 文件大小), ...]
                           由 clipboard_utils.collect_transfer_paths() 生成

        Returns:
            bool: 是否成功
        """
        if not transfer_items:
            print(f"[传输] 传输列表为空")
            return False

        print(f"[传输] 开始发送 {len(transfer_items)} 个文件到 {self.host}:{self.port}")

        # 构建文件列表: [(rel_path, size), ...]
        file_list = [(rel, size) for rel, _, size in transfer_items]
        has_folder = any('/' in rel for rel, _, _ in transfer_items)

        sock = None
        try:
            # 1. 连接
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((self.host, self.port))
            print(f"[传输] 已连接到 {self.host}:{self.port}")

            # 2. 发送文件列表（标记加密状态）
            file_list_payload = pack_file_list_msg(file_list)
            encrypted_payload = encrypt_payload(self._key, file_list_payload)
            is_encrypted = bool(self._key)
            sock.sendall(create_frame(MSG_FILE_LIST, encrypted_payload, encrypted=is_encrypted))
            print(f"[传输] 文件列表已发送（{'加密' if is_encrypted else '明文'}）")

            # 3. 等待 ACK 或 MSG_ERROR（2s 超时，错误帧会立即到达）
            result = recv_frame(sock, timeout=2)
            if result is None:
                print(f"[传输] 未收到 ACK（连接中断或口令不匹配）")
                sock.close()
                return False
            msg_type, raw_payload, encrypted = result

            # 错误帧 — 对端发来的错误通知
            if msg_type == MSG_ERROR:
                err = raw_payload.decode('utf-8', errors='replace')
                print(f"[传输] 对端错误: {err}")
                sock.close()
                return False

            # 解密 ACK（如果需要）
            if encrypted:
                ack_payload = decrypt_payload(self._key, raw_payload)
                if ack_payload is None:
                    print(f"[传输] ACK 解密失败（口令不匹配）")
                    sock.close()
                    return False
            else:
                ack_payload = raw_payload
                
            if msg_type != MSG_ACK:
                print(f"[传输] 无效响应类型: {msg_type}")
                sock.close()
                return False
            print(f"[传输] 收到 ACK，开始发送数据")

            # 4. 逐文件发送（从 transfer_items 的绝对路径读取）
            total_size = sum(s for _, _, s in transfer_items)
            sent_total = 0

            for rel_path, abs_path, size in transfer_items:
                lp_abs = long_path(abs_path)
                if not os.path.isfile(lp_abs):
                    print(f"[传输] 文件不存在: {abs_path}")
                    continue
                print(f"[传输] 发送: {rel_path} ({size:,} bytes)")
                with open(lp_abs, 'rb') as f:
                    offset = 0
                    while offset < size:
                        data = f.read(CHUNK_SIZE)
                        if not data:
                            break
                        chunk_header = pack_chunk_header(rel_path, offset, len(data))
                        frame_payload = encrypt_payload(self._key, chunk_header + data)
                        frame = create_frame(MSG_FILE_CHUNK, frame_payload, encrypted=is_encrypted)
                        sock.sendall(frame)
                        offset += len(data)
                        sent_total += len(data)

                        if self._progress_callback:
                            self._progress_callback(rel_path, sent_total, total_size)

            # 5. 发送完成（标记加密状态）
            done_payload = encrypt_payload(self._key, b'DONE')
            sock.sendall(create_frame(MSG_TRANSFER_DONE, done_payload, encrypted=is_encrypted))
            print(f"[传输] 发送完成: {total_size:,} bytes，等待确认...")

            # 6. 等待最终确认（MSG_ACK）
            result = recv_frame(sock, timeout=5)
            if result is None:
                print(f"[传输] 未收到最终确认")
                sock.close()
                return False
            msg_type, raw_payload, encrypted = result
            
            if msg_type == MSG_ERROR:
                err = raw_payload.decode('utf-8', errors='replace')
                print(f"[传输] 接收端错误: {err}")
                sock.close()
                return False
                
            if msg_type != MSG_ACK:
                print(f"[传输] 无效的最终响应: {msg_type}")
                sock.close()
                return False
            
            print(f"[传输] 传输成功确认")
            return True

        except socket.timeout:
            print(f"[传输] 连接超时")
            return False
        except ConnectionRefusedError:
            print(f"[传输] 连接被拒绝: {self.host}:{self.port}")
            return False
        except Exception as e:
            print(f"[传输] 发送异常: {e}")
            traceback.print_exc()
            return False

        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
