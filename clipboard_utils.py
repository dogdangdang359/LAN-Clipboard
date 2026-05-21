"""
LAN Clipboard - Windows 剪贴板工具模块
====================================
使用 ctypes 直接操作 CF_HDROP（文件拖放）剪贴板格式。

CF_HDROP 格式 ID = 15
读取：OpenClipboard → GetClipboardData(15) → DragQueryFileW 提取文件路径
写入：GlobalAlloc → 构造 DROPFILES 结构 → SetClipboardData(15)

DROPFILES 内存布局:
  ┌──────────────┬────────┬──────────┬───────┬──────────────────────────┐
  │  pFiles(4B)  │ pt(8B) │ fNC(4B)  │fWide(4B)│ 文件路径列表 (双\0结尾)    │
  └──────────────┴────────┴──────────┴───────┴──────────────────────────┘
  sizeof(DROPFILES) = 20 bytes
"""

import ctypes
from ctypes import wintypes
import os
import time
import threading

from protocol import long_path

# ==================== Win32 API 声明 ====================

kernel32 = ctypes.windll.kernel32
user32 = ctypes.windll.user32
shell32 = ctypes.windll.shell32

# --- 剪贴板 API ---
# BOOL OpenClipboard(HWND hWndNewOwner);
user32.OpenClipboard.argtypes = [wintypes.HWND]
user32.OpenClipboard.restype = wintypes.BOOL

# BOOL CloseClipboard();
user32.CloseClipboard.argtypes = []
user32.CloseClipboard.restype = wintypes.BOOL

# BOOL EmptyClipboard();
user32.EmptyClipboard.argtypes = []
user32.EmptyClipboard.restype = wintypes.BOOL

# HANDLE GetClipboardData(UINT uFormat);
user32.GetClipboardData.argtypes = [wintypes.UINT]
user32.GetClipboardData.restype = wintypes.HANDLE

# HANDLE SetClipboardData(UINT uFormat, HANDLE hMem);
user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
user32.SetClipboardData.restype = wintypes.HANDLE

# BOOL IsClipboardFormatAvailable(UINT format);
user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
user32.IsClipboardFormatAvailable.restype = wintypes.BOOL

# UINT RegisterClipboardFormatW(LPCWSTR lpszFormat);
user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
user32.RegisterClipboardFormatW.restype = wintypes.UINT

# int GetClipboardSequenceNumber();
user32.GetClipboardSequenceNumber.argtypes = []
user32.GetClipboardSequenceNumber.restype = wintypes.DWORD

# --- 全局内存 API ---
# HGLOBAL GlobalAlloc(UINT uFlags, SIZE_T dwBytes);
kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
kernel32.GlobalAlloc.restype = wintypes.HGLOBAL

# HGLOBAL GlobalFree(HGLOBAL hMem);
kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalFree.restype = wintypes.HGLOBAL

# LPVOID GlobalLock(HGLOBAL hMem);
kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalLock.restype = wintypes.LPVOID

# BOOL GlobalUnlock(HGLOBAL hMem);
kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalUnlock.restype = wintypes.BOOL

# --- 拖放文件 API ---
# UINT DragQueryFileW(HDROP hDrop, UINT iFile, LPWSTR lpszFile, UINT cch);
shell32.DragQueryFileW.argtypes = [wintypes.HANDLE, wintypes.UINT,
                                    wintypes.LPWSTR, wintypes.UINT]
shell32.DragQueryFileW.restype = wintypes.UINT

# --- 常量 ---
CF_HDROP = 15
GHND = 0x0042  # GMEM_MOVEABLE | GMEM_ZEROINIT
GMEM_MOVEABLE = 0x0002
GMEM_ZEROINIT = 0x0040

# ==================== DROPFILES 结构 ====================

class DROPFILES(ctypes.Structure):
    _fields_ = [
        ("pFiles", wintypes.DWORD),   # 文件路径列表的偏移量（从结构体开头算起）
        ("pt",     wintypes.POINT),   # 拖放点坐标
        ("fNC",    wintypes.BOOL),    # 是否在非客户区
        ("fWide",  wintypes.BOOL),    # 是否 Unicode 路径
    ]


# ==================== 公共 API ====================

def get_clipboard_files() -> list[str]:
    """从剪贴板读取文件列表 (CF_HDROP)"""
    files = []
    if not user32.OpenClipboard(None):
        return files

    try:
        h_data = user32.GetClipboardData(CF_HDROP)
        if not h_data:
            return files

        # 获取文件数量
        count = shell32.DragQueryFileW(h_data, 0xFFFFFFFF, None, 0)

        # 逐个获取文件路径
        for i in range(count):
            # 先获取路径长度
            buf_size = shell32.DragQueryFileW(h_data, i, None, 0) + 1
            buf = ctypes.create_unicode_buffer(buf_size)
            shell32.DragQueryFileW(h_data, i, buf, buf_size)
            files.append(buf.value)

    finally:
        user32.CloseClipboard()

    return files


def set_clipboard_files(file_paths: list[str]) -> bool:
    """将文件路径列表写入剪贴板 (CF_HDROP)"""
    if not file_paths:
        return False

    # 构建文件路径列表字符串（双 null 终止）
    # 格式: "path1\0path2\0\0"
    file_list_str = '\0'.join(file_paths) + '\0'
    file_list_bytes = file_list_str.encode('utf-16-le')

    # 计算所需内存
    dropfiles_size = ctypes.sizeof(DROPFILES)
    total_size = dropfiles_size + len(file_list_bytes)

    # 分配全局内存
    h_global = kernel32.GlobalAlloc(GHND, total_size)
    if not h_global:
        print("[剪贴板] GlobalAlloc 失败")
        return False

    try:
        # 锁定内存并写入数据
        ptr = kernel32.GlobalLock(h_global)
        if not ptr:
            print("[剪贴板] GlobalLock 失败")
            return False

        try:
            # 写入 DROPFILES 结构
            dropfiles = DROPFILES()
            dropfiles.pFiles = dropfiles_size  # 文件列表紧随结构体之后
            dropfiles.pt.x = 0
            dropfiles.pt.y = 0
            dropfiles.fNC = False
            dropfiles.fWide = True  # Unicode 路径
            ctypes.memmove(ptr, ctypes.addressof(dropfiles), dropfiles_size)

            # 写入文件路径列表
            file_ptr = ctypes.c_void_p(ptr + dropfiles_size)
            ctypes.memmove(file_ptr, file_list_bytes, len(file_list_bytes))
        finally:
            kernel32.GlobalUnlock(h_global)

        # 写入剪贴板
        if not user32.OpenClipboard(None):
            print("[剪贴板] OpenClipboard 失败")
            return False

        try:
            user32.EmptyClipboard()
            result = user32.SetClipboardData(CF_HDROP, h_global)
            if not result:
                # SetClipboardData 失败时不要 free，系统已接管或出错
                print("[剪贴板] SetClipboardData 失败")
                return False
            # 成功后 h_global 归系统管理，设为 None 防止 finally 中释放
            h_global = None
            return True
        finally:
            user32.CloseClipboard()

    finally:
        if h_global:
            kernel32.GlobalFree(h_global)


def clipboard_has_files() -> bool:
    """检查剪贴板是否包含文件"""
    return bool(user32.IsClipboardFormatAvailable(CF_HDROP))


def get_clipboard_sequence() -> int:
    """获取剪贴板变更序列号（用于检测剪贴板内容变化）"""
    return user32.GetClipboardSequenceNumber()


# ==================== 传输路径收集（文件 + 文件夹） ====================

def collect_transfer_paths(paths: list[str]) -> tuple[list[tuple[str, str, int]], bool]:
    """将用户选中的文件/文件夹路径展开为待传输列表。

    文件:   直接加入，相对路径 = 文件名
    文件夹: 递归扫描所有子文件，相对路径 = 文件夹名/子路径

    Args:
        paths: 剪贴板获取到的绝对路径列表

    Returns:
        items: [(相对路径, 绝对源路径, 文件大小), ...]
        has_folder: 是否包含文件夹
    """
    items: list[tuple[str, str, int]] = []
    has_folder = False

    for path in paths:
        lp = long_path(path)
        if os.path.isdir(lp):
            has_folder = True
            folder_name = os.path.basename(path.rstrip(os.sep))
            for dirpath, _, filenames in os.walk(lp):
                for fname in filenames:
                    abs_path = os.path.join(dirpath, fname)
                    # os.walk 返回的 dirpath 已带 \\?\ 前缀，去掉前缀给用户看
                    normal_dirpath = dirpath[4:] if dirpath.startswith('\\\\?\\') else dirpath
                    # 计算相对路径: folder_name/subdir/file.txt
                    rel_dir = os.path.relpath(normal_dirpath, path)
                    if rel_dir == '.':
                        rel_path = os.path.join(folder_name, fname)
                    else:
                        rel_path = os.path.join(folder_name, rel_dir, fname)
                    # 规范化路径分隔符为 /
                    rel_path = rel_path.replace(os.sep, '/')
                    items.append((rel_path, abs_path, os.path.getsize(long_path(abs_path))))
        elif os.path.isfile(lp):
            items.append((os.path.basename(path), path, os.path.getsize(lp)))

    return items, has_folder


def fmt_transfer_summary(items: list[tuple[str, str, int]], has_folder: bool) -> str:
    """格式化传输摘要（用于日志和UI显示）"""
    total_size = sum(s for _, _, s in items)
    file_count = len(items)

    if has_folder:
        # 找到根文件夹名
        roots: set[str] = set()
        for rel, _, _ in items:
            root = rel.split('/', 1)[0]
            roots.add(root)
        root_names = ', '.join(sorted(roots))
        return f"{root_names} ({file_count} 个文件, {total_size:,}B)"
    else:
        names = ', '.join(os.path.basename(rel) for rel, _, _ in items[:3])
        if file_count > 3:
            names += f" ... 共{file_count}个"
        return f"{names} ({total_size:,}B)"


# ==================== 剪贴板监控器 ====================

class ClipboardMonitor:
    """剪贴板轮询监控器

    定时检查剪贴板变更序列号，当检测到新的文件时通知回调。
    """

    def __init__(self, on_files_detected=None, poll_interval: float = 0.5):
        """
        Args:
            on_files_detected: 回调函数 callback(file_paths: list[str])
            poll_interval: 轮询间隔（秒）
        """
        self._on_files_detected = on_files_detected
        self._poll_interval = poll_interval
        self._running = False
        self._thread = None
        self._last_sequence = 0
        self._last_files: set = set()
        self._suppress = threading.Event()  # True = 暂停检测（自身写入剪贴板时）

    def start(self):
        if self._running:
            return
        self._running = True
        self._last_sequence = get_clipboard_sequence()
        # 注意：不在这里 clear suppress——外部可能在 start 前已有 pause 调用
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()
        print(f"[剪贴板] 开始监控 (间隔={self._poll_interval}s)")

    def stop(self):
        self._running = False
        print("[剪贴板] 停止监控")

    def pause(self):
        """暂停检测——在自身写入剪贴板前调用，避免回环"""
        self._suppress.set()

    def resume(self):
        """恢复检测——写入完成后调用，并跳过本次变更的序列号"""
        self._last_sequence = get_clipboard_sequence()
        self._suppress.clear()

    def _poll_loop(self):
        while self._running:
            time.sleep(self._poll_interval)

            # 暂停期间（自身正在写入剪贴板）跳过所有检测
            if self._suppress.is_set():
                continue

            try:
                seq = get_clipboard_sequence()
                if seq == self._last_sequence:
                    continue
                self._last_sequence = seq

                # 检测是否有文件
                if not clipboard_has_files():
                    continue

                files = get_clipboard_files()
                if not files:
                    continue

                # 去重：避免同一批文件重复触发
                file_set = frozenset(files)
                if file_set == self._last_files:
                    continue
                self._last_files = file_set

                print(f"[剪贴板] 检测到 {len(files)} 个文件: {[os.path.basename(f) for f in files]}")

                if self._on_files_detected:
                    self._on_files_detected(files)

            except Exception as e:
                print(f"[剪贴板] 轮询异常: {e}")
