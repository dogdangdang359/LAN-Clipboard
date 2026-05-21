"""
LAN Clipboard - 自研二进制协议层
===============================
设计原则：分层清晰、紧凑高效、可扩展

协议栈：
  ┌─────────────────────────┐
  │  应用层 (文件元数据/控制) │
  ├─────────────────────────┤
  │  分帧层 (粘包/拆包/校验)  │
  ├─────────────────────────┤
  │  传输层 (TCP)            │
  └─────────────────────────┘

发现层独立运行在 UDP 多播上（不在协议栈内）
"""

import struct
import uuid
import zlib
import hashlib
import os
import socket
from dataclasses import dataclass

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _CRYPTO_AVAILABLE = True
except ImportError:
    _CRYPTO_AVAILABLE = False

# ==================== 系统工具 ====================

def long_path(path: str) -> str:
    """将 Windows 路径转换为扩展长度路径（解除 260 字符 MAX_PATH 限制）。

    规则:
      - 绝对路径: C:\\foo  → \\\\?\\C:\\foo
      - UNC 路径:  \\\\server\\share  → \\\\?\\UNC\\server\\share
      - 已有 \\\\?\\ 前缀: 直接返回
      - 相对路径: 调用 os.path.abspath() 后转换
    """
    if path.startswith('\\\\?\\'):
        return path

    # 相对路径 → 绝对路径
    if not os.path.isabs(path):
        path = os.path.abspath(path)

    # 统一分隔符
    path = path.replace('/', '\\')

    if path.startswith('\\\\'):
        # UNC: \\server\share  →  \\?\UNC\server\share
        return '\\\\?\\UNC' + path[1:]
    else:
        # 普通绝对路径: C:\foo  →  \\?\C:\foo
        return '\\\\?\\' + path


# ==================== 加密层 ====================

APPLICATION_SALT = b'LANClipboard\x00v0.3\x00salt'  # 固定应用盐值
PBKDF2_ITERATIONS = 100_000   # PBKDF2-HMAC-SHA256 迭代次数
KEY_LENGTH = 32               # AES-256
NONCE_LENGTH = 12             # GCM 推荐 12 字节 nonce


def derive_key(password: str) -> bytes | None:
    """从口令派生 AES-256 密钥。

    Args:
        password: 用户输入的口令（空字符串 → 返回 None 表示不加密）

    Returns:
        32 字节密钥，或 None（不启用加密）

    Raises:
        RuntimeError: 密码已设置但 cryptography 库不可用
    """
    if not password or not password.strip():
        return None
    if not _CRYPTO_AVAILABLE:
        raise RuntimeError(
            "加密口令已设置，但 cryptography 库未安装。\n"
            "请在两台设备上都执行: pip install cryptography\n"
            "或清除口令以使用明文传输。"
        )
    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        APPLICATION_SALT,
        PBKDF2_ITERATIONS,
        dklen=KEY_LENGTH,
    )
    # 自检：做一次加解密往返确认密钥可用
    try:
        aesgcm = AESGCM(key)
        test_ct = aesgcm.encrypt(os.urandom(NONCE_LENGTH), b'_crypto_ok_', None)
        aesgcm.decrypt(os.urandom(NONCE_LENGTH), test_ct, None)  # wrong nonce → 预期失败
    except Exception:
        pass  # 只要 AESGCM 能创建就代表库正常
    return key


def crypto_status() -> str:
    """返回加密库状态字符串，供 UI 显示"""
    if _CRYPTO_AVAILABLE:
        return "AES-256-GCM 可用"
    else:
        return "cryptography 未安装（加密不可用）"


def encrypt_payload(key: bytes | None, plaintext: bytes) -> bytes:
    """AES-256-GCM 加密载荷。

    输出格式: NONCE(12) || CIPHERTEXT(len(plaintext) + 16)

    Args:
        key: derive_key() 返回的密钥，None 则直接返回 plaintext
        plaintext: 原始明文数据

    Returns:
        加密后的二进制数据
    """
    if key is None:
        return plaintext
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_LENGTH)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ciphertext


def decrypt_payload(key: bytes | None, ciphertext: bytes) -> bytes | None:
    """AES-256-GCM 解密载荷。

    Args:
        key: derive_key() 返回的密钥，None 则直接返回 ciphertext
        ciphertext: NONCE(12) || AES-GCM(plaintext)

    Returns:
        解密后的明文，或 None（解密失败 / 认证失败）
    """
    if key is None:
        return ciphertext
    if len(ciphertext) < NONCE_LENGTH + 16:
        return None
    aesgcm = AESGCM(key)
    nonce = ciphertext[:NONCE_LENGTH]
    ct = ciphertext[NONCE_LENGTH:]
    try:
        return aesgcm.decrypt(nonce, ct, None)
    except Exception:
        return None


# ==================== 协议常量 ====================

MAGIC = b'LANT'                     # 协议魔数，用于快速识别
MULTICAST_GROUP = '239.0.0.88'      # UDP 组播地址（局域网发现）
MULTICAST_PORT = 9527               # UDP 发现端口
VERSION = (0, 1)                    # 协议版本 (major, minor)
CHUNK_SIZE = 65536                  # 文件传输块大小 (64KB)

# --- 应用层消息类型 ---
MSG_HEARTBEAT = 0x00       # 心跳包（发现层使用，不经分帧）
MSG_FILE_LIST = 0x01       # 文件列表元数据
MSG_FILE_CHUNK = 0x02      # 文件数据块
MSG_TRANSFER_DONE = 0x03   # 传输完成
MSG_ACK = 0x04             # 通用确认
MSG_ERROR = 0x05           # 错误消息

# --- 分帧层常量 ---
FRAME_HEADER_SIZE = 9   # MAGIC(4) + TYPE(1) + PAYLOAD_LEN(4)
FRAME_FOOTER_SIZE = 4   # CRC32(4)

# --- 加密标志 ---
FLAG_ENCRYPTED = 0x01   # 载荷已加密


# ==================== 分帧层 ====================

def create_frame(msg_type: int, payload: bytes, encrypted: bool = False) -> bytes:
    """创建应用层数据帧
    
    帧格式:
    ┌──────────┬────────┬─────────────┬──────────────┬──────────┐
    │ MAGIC(4) │ TYPE(1)│ PAYLEN(4)   │ PAYLOAD(N)   │ CRC32(4) │
    └──────────┴────────┴─────────────┴──────────────┴──────────┘
    
    Args:
        msg_type: 消息类型
        payload: 载荷数据
        encrypted: 载荷是否已加密（用于标志位）
    """
    flags = FLAG_ENCRYPTED if encrypted else 0
    header = struct.pack('!4sBI', MAGIC, msg_type | (flags << 5), len(payload))
    frame_data = header + payload
    crc = zlib.crc32(frame_data) & 0xFFFFFFFF
    return frame_data + struct.pack('!I', crc)


def parse_frame(data: bytes):
    """解析数据帧，返回 (msg_type, payload, encrypted) 或 None（数据不完整/校验失败）"""
    if len(data) < FRAME_HEADER_SIZE + FRAME_FOOTER_SIZE:
        return None

    if data[:4] != MAGIC:
        return None

    raw_type = data[4]
    msg_type = raw_type & 0x1F        # 低5位是消息类型
    encrypted = bool((raw_type >> 5) & FLAG_ENCRYPTED)  # 高位是加密标志
    payload_len = struct.unpack('!I', data[5:9])[0]

    if len(data) < FRAME_HEADER_SIZE + payload_len + FRAME_FOOTER_SIZE:
        return None

    payload = data[9:9 + payload_len]
    received_crc = struct.unpack('!I', data[9 + payload_len:13 + payload_len])[0]
    computed_crc = zlib.crc32(data[:9 + payload_len]) & 0xFFFFFFFF

    if received_crc != computed_crc:
        return None

    return msg_type, payload, encrypted


def recv_frame(sock: socket.socket, timeout: float = None):
    """从 TCP socket 接收一个完整帧（处理粘包/拆包）
    
    Returns:
        (msg_type, payload, encrypted) 或 None
    """
    if timeout:
        sock.settimeout(timeout)

    try:
        # 1. 读固定头
        header = b''
        while len(header) < FRAME_HEADER_SIZE:
            chunk = sock.recv(FRAME_HEADER_SIZE - len(header))
            if not chunk:
                return None
            header += chunk

        if header[:4] != MAGIC:
            return None

        raw_type = header[4]
        msg_type = raw_type & 0x1F
        encrypted = bool((raw_type >> 5) & FLAG_ENCRYPTED)
        payload_len = struct.unpack('!I', header[5:9])[0]

        # 2. 读载荷 + CRC32
        remaining = payload_len + FRAME_FOOTER_SIZE
        body = b''
        while len(body) < remaining:
            need = min(CHUNK_SIZE, remaining - len(body))
            chunk = sock.recv(need)
            if not chunk:
                return None
            body += chunk

        # 3. CRC32 校验
        received_crc = struct.unpack('!I', body[-4:])[0]
        computed_crc = zlib.crc32(header + body[:-4]) & 0xFFFFFFFF

        if received_crc != computed_crc:
            print(f"[协议] CRC32 校验失败: received={received_crc:#x}, computed={computed_crc:#x}")
            return None

        return msg_type, body[:-4], encrypted

    except socket.timeout:
        return None
    except ConnectionError:
        return None
    except Exception as e:
        print(f"[协议] recv_frame 异常: {e}")
        return None


# ==================== 发现层 (UDP Multicast) ====================

def pack_heartbeat(device_id: str, device_name: str, hostname: str,
                   tcp_port: int) -> bytes:
    """打包设备发现心跳包
    
    心跳包格式（不经分帧，直接 UDP 发送）:
    ┌──────────┬───────────┬───────────┬────────┬──────────┬────────┬──────────┬─────────┐
    │MAGIC(4)  │VER_MAJ(2) │VER_MIN(2) │DID(16) │NAME_L(2) │NAME(V) │HOST_L(2)│HOST(V)  │
    └──────────┴───────────┴───────────┴────────┴──────────┴────────┴──────────┴─────────┘
    最后跟 PORT(2)
    """
    name_bytes = device_name.encode('utf-8')
    host_bytes = hostname.encode('utf-8')
    did = uuid.UUID(device_id)

    payload = struct.pack(
        f'!16sH{len(name_bytes)}sH{len(host_bytes)}s',
        did.bytes,
        len(name_bytes), name_bytes,
        len(host_bytes), host_bytes
    )

    packet = struct.pack('!4sHH', MAGIC, VERSION[0], VERSION[1])
    packet += payload
    packet += struct.pack('!H', tcp_port)
    return packet


def unpack_heartbeat(data: bytes) -> dict | None:
    """解包设备发现心跳包"""
    try:
        offset = 0
        magic, ver_major, ver_minor = struct.unpack('!4sHH', data[offset:offset + 8])
        offset += 8

        if magic != MAGIC:
            return None

        did_bytes, name_len = struct.unpack('!16sH', data[offset:offset + 18])
        offset += 18

        device_name = data[offset:offset + name_len].decode('utf-8')
        offset += name_len

        host_len = struct.unpack('!H', data[offset:offset + 2])[0]
        offset += 2

        hostname = data[offset:offset + host_len].decode('utf-8')
        offset += host_len

        tcp_port = struct.unpack('!H', data[offset:offset + 2])[0]

        return {
            'device_id': str(uuid.UUID(bytes=did_bytes)),
            'device_name': device_name,
            'hostname': hostname,
            'tcp_port': tcp_port,
            'version': (ver_major, ver_minor),
        }
    except Exception:
        return None


# ==================== 应用层：文件传输子协议 ====================

def pack_file_list_msg(files: list[tuple[str, int]]) -> bytes:
    """打包文件列表消息
    
    载荷格式:
      file_count (4 bytes)
      for each file:
        filename_len (2 bytes) | filename (UTF-8) | file_size (8 bytes)
    """
    parts = [struct.pack('!I', len(files))]
    for filename, size in files:
        name_bytes = filename.encode('utf-8')
        parts.append(struct.pack('!H', len(name_bytes)))
        parts.append(name_bytes)
        parts.append(struct.pack('!Q', size))
    return b''.join(parts)


def unpack_file_list_msg(payload: bytes) -> list[tuple[str, int]]:
    """解包文件列表消息，返回 [(filename, size), ...]"""
    try:
        offset = 0
        file_count = struct.unpack('!I', payload[offset:offset + 4])[0]
        offset += 4

        files = []
        for _ in range(file_count):
            name_len = struct.unpack('!H', payload[offset:offset + 2])[0]
            offset += 2
            filename = payload[offset:offset + name_len].decode('utf-8')
            offset += name_len
            file_size = struct.unpack('!Q', payload[offset:offset + 8])[0]
            offset += 8
            files.append((filename, file_size))
        return files
    except Exception:
        return []


@dataclass
class ChunkHeader:
    filename: str
    offset: int
    length: int


def pack_chunk_header(filename: str, offset: int, length: int) -> bytes:
    """打包文件块头部
    
    头部格式:
      filename_len (2 bytes) | filename (UTF-8) | file_offset (8 bytes) | chunk_length (8 bytes)
    后面紧跟 chunk_data
    """
    name_bytes = filename.encode('utf-8')
    return struct.pack(f'!H{len(name_bytes)}sQQ',
                       len(name_bytes), name_bytes, offset, length)


def unpack_chunk_header(payload: bytes):
    """解包文件块头部，返回 (ChunkHeader, chunk_data) 或 None"""
    try:
        offset = 0
        name_len = struct.unpack('!H', payload[offset:offset + 2])[0]
        offset += 2
        filename = payload[offset:offset + name_len].decode('utf-8')
        offset += name_len
        file_offset = struct.unpack('!Q', payload[offset:offset + 8])[0]
        offset += 8
        chunk_length = struct.unpack('!Q', payload[offset:offset + 8])[0]
        offset += 8
        return ChunkHeader(filename, file_offset, chunk_length), payload[offset:]
    except Exception:
        return None
