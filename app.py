"""
LAN Clipboard - 主应用
=====================
tkinter GUI 应用，整合设备发现、剪贴板监控、文件传输三大模块。

MVP 功能:
  - 自动发现局域网内其他设备
  - 检测 Ctrl+C 复制的文件
  - 自动传输到选中的目标设备
  - 接收端自动注入剪贴板，实现 Ctrl+V 粘贴
"""

import os
import sys
import json
import uuid
import socket
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path
import traceback

# 全局异常捕获 - 写入崩溃日志
def _global_excepthook(etype, evalue, tb):
    crash_log = os.path.join(os.environ.get('TEMP', '.'), 'lan_clipboard_crash.log')
    with open(crash_log, 'a', encoding='utf-8') as f:
        f.write(f"=== CRASH {__import__('time').strftime('%Y-%m-%d %H:%M:%S')} ===\n")
        f.write(''.join(traceback.format_exception(etype, evalue, tb)))
        f.write('\n')
sys.excepthook = _global_excepthook

# 添加自身目录到 sys.path
sys.path.insert(0, str(Path(__file__).parent))

from discovery import DiscoveryService
from transport import TransportServer, TransportClient
from clipboard_utils import (ClipboardMonitor, set_clipboard_files, get_clipboard_files,
                              clipboard_has_files, collect_transfer_paths,
                              fmt_transfer_summary)
from protocol import derive_key, _CRYPTO_AVAILABLE, crypto_status

# ==================== 配置管理 ====================

CONFIG_PATH = Path(__file__).parent / 'config.json'


def load_config() -> dict:
    defaults = {
        'device_id': str(uuid.uuid4()),
        'device_name': socket.gethostname(),
        'tcp_port': 19527,
        'auto_send': True,
        'password': '',
    }
    if CONFIG_PATH.exists():
        try:
            data = json.loads(CONFIG_PATH.read_text('utf-8'))
            defaults.update(data)
        except Exception:
            pass
    return defaults


def save_config(config: dict):
    CONFIG_PATH.write_text(json.dumps(config, indent=2, ensure_ascii=False), 'utf-8')


# ==================== 主应用 ====================

class LanClipboardApp:
    def __init__(self):
        self.config = load_config()
        self.device_id = self.config['device_id']
        self.device_name = self.config['device_name']
        self.port = self.config['tcp_port']
        self.auto_send = self.config['auto_send']
        self._password = self.config.get('password', '')

        # 派生加密密钥（crypto 不可用时 derive_key 会抛 RuntimeError）
        try:
            self._encryption_key = derive_key(self._password)
            self._crypto_ok = True
        except RuntimeError as e:
            self._encryption_key = None
            self._crypto_ok = False
            # 日志稍后在 _build_ui 之后打印

        # 目标设备 IP（None = 不发送）
        self.target_address: tuple[str, int] | None = None

        # 服务组件
        self.transport_server = TransportServer(
            '0.0.0.0', self.port,
            on_transfer_complete=self._on_transfer_complete,
            key=self._encryption_key,
        )
        self.discovery = DiscoveryService(
            self.device_id, self.device_name, self.port
        )
        self.clipboard_monitor = ClipboardMonitor(
            on_files_detected=self._on_clipboard_files,
            poll_interval=0.5
        )

        # UI 就绪标记
        self._ui_ready = False
        self._transfer_lock = threading.Lock()

        # 构建 UI
        self._build_ui()
        self._ui_ready = True

        # 启动服务
        self._start_services()

        # 定期刷新设备列表
        self._poll_discovery_events()

    # ---- UI 构建 ----

    def _build_ui(self):
        self.root = tk.Tk()
        self.root.title(f"LAN Clipboard - {self.device_name}")
        self.root.geometry("520x460")
        self.root.minsize(420, 350)
        self.root.resizable(True, True)

        # 样式
        style = ttk.Style()
        style.theme_use('clam')

        # --- 顶栏 ---
        top_frame = ttk.Frame(self.root, padding=(12, 10, 12, 5))
        top_frame.pack(fill=tk.X)

        ttk.Label(top_frame, text="🖥  LAN Clipboard",
                  font=('Segoe UI', 14, 'bold')).pack(side=tk.LEFT)

        self.status_label = ttk.Label(top_frame, text="● 就绪",
                                      font=('Segoe UI', 10))
        self.status_label.pack(side=tk.RIGHT)

        # 名称编辑行
        name_frame = ttk.Frame(self.root, padding=(12, 0, 12, 8))
        name_frame.pack(fill=tk.X)
        ttk.Label(name_frame, text="设备名称:").pack(side=tk.LEFT)
        self.name_var = tk.StringVar(value=self.device_name)
        self.name_entry = ttk.Entry(name_frame, textvariable=self.name_var, width=20)
        self.name_entry.pack(side=tk.LEFT, padx=6)
        # 绑定回车键保存
        self.name_entry.bind('<Return>', lambda e: self._on_name_changed())

        # 口令编辑行
        pwd_frame = ttk.Frame(self.root, padding=(12, 0, 12, 8))
        pwd_frame.pack(fill=tk.X)
        ttk.Label(pwd_frame, text="加密口令:").pack(side=tk.LEFT)
        self.pwd_var = tk.StringVar(value=self._password)
        self.pwd_entry = ttk.Entry(pwd_frame, textvariable=self.pwd_var,
                                    width=20, show='•')
        self.pwd_entry.pack(side=tk.LEFT, padx=6)
        self.pwd_entry.bind('<Return>', lambda e: self._on_password_changed())
        hint_text = "(留空=不加密, 两台设备设相同的口令)"
        if not _CRYPTO_AVAILABLE:
            hint_text = "⚠ cryptography 未安装，加密不可用。pip install cryptography"
        ttk.Label(pwd_frame,
                  text=hint_text,
                  foreground='red' if not _CRYPTO_AVAILABLE else 'gray',
                  font=('Segoe UI', 8)).pack(side=tk.LEFT, padx=4)

        # --- 设备列表 ---
        list_frame = ttk.LabelFrame(self.root, text="发现的设备", padding=(8, 5))
        list_frame.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 5))

        columns = ('name', 'host', 'ip')
        self.device_tree = ttk.Treeview(list_frame, columns=columns,
                                         show='headings', height=6)
        self.device_tree.heading('name', text='设备名')
        self.device_tree.heading('host', text='主机名')
        self.device_tree.heading('ip', text='IP 地址')
        self.device_tree.column('name', width=140)
        self.device_tree.column('host', width=140)
        self.device_tree.column('ip', width=130)
        self.device_tree.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)

        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL,
                                  command=self.device_tree.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.device_tree.configure(yscrollcommand=scrollbar.set)

        self.device_tree.bind('<ButtonRelease-1>', self._on_device_selected)

        # --- 控制区 ---
        ctrl_frame = ttk.Frame(self.root, padding=(12, 5))
        ctrl_frame.pack(fill=tk.X)

        self.auto_var = tk.BooleanVar(value=self.auto_send)
        self.auto_cb = ttk.Checkbutton(
            ctrl_frame,
            text=f"自动传输到选中设备（Ctrl+C 复制文件 → 自动发送）",
            variable=self.auto_var,
            command=self._on_auto_toggle
        )
        self.auto_cb.pack(side=tk.LEFT)

        # 当前目标
        self.target_label = ttk.Label(
            ctrl_frame, text="目标: 未选中",
            foreground='gray'
        )
        self.target_label.pack(side=tk.RIGHT, padx=(10, 0))

        # --- 日志 ---
        log_frame = ttk.LabelFrame(self.root, text="日志", padding=(8, 5))
        log_frame.pack(fill=tk.BOTH, expand=True, padx=12, pady=(5, 0))

        self.log_text = tk.Text(log_frame, height=6, state=tk.DISABLED,
                                font=('Consolas', 9), wrap=tk.WORD)
        self.log_text.pack(fill=tk.BOTH, expand=True)

        # --- 底栏 ---
        bottom = ttk.Frame(self.root, padding=(12, 5, 12, 8))
        bottom.pack(fill=tk.X, side=tk.BOTTOM)

        ttk.Label(bottom, text="复制文件/文件夹 → 自动发送 → 目标设备 Ctrl+V 粘贴 | 或直接拖拽文件到窗口").pack(side=tk.LEFT)
        self.version_label = ttk.Label(bottom, text="v0.4.0",
                                       foreground='gray')
        self.version_label.pack(side=tk.RIGHT)

        # 窗口关闭
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        # --- 拖拽文件支持（窗口显示后再初始化，需要有效 hwnd）---
        self._drag_over = False
        self.root.after(100, self._setup_drag_drop)

    # ---- 服务生命周期 ----

    def _start_services(self):
        """启动所有后台服务"""
        self._log("启动 LAN Clipboard 服务...")
        try:
            self.transport_server.start()
            self.discovery.start()
            self.clipboard_monitor.start()
            self._log("所有服务已启动")
            if not _CRYPTO_AVAILABLE:
                self._log(f"⚠ {crypto_status()}。传输将使用明文。"
                          f"执行 pip install cryptography 启用加密。",
                          error=True)
            elif self._encryption_key:
                self._log("AES-256-GCM 加密已就绪", highlight=True)
            else:
                self._log("加密未启用（口令为空），传输使用明文")
            self._set_status("● 就绪", 'green')
        except Exception as e:
            self._log(f"启动失败: {e}", error=True)
            messagebox.showerror("启动失败", str(e))

    def _stop_services(self):
        self.clipboard_monitor.stop()
        self.discovery.stop()
        self.transport_server.stop()
        self._log("所有服务已停止")

    # ---- 事件处理 ----

    def _on_clipboard_files(self, file_paths: list[str]):
        """剪贴板检测到文件/文件夹"""
        if not file_paths:
            return

        # 防止并发传输（上一轮还没结束就不启动新传输）
        if self._transfer_lock.locked():
            self._log("上一轮传输尚未完成，跳过本次", error=True)
            return

        # 展开文件夹 → 收集所有待传输文件
        transfer_items, has_folder = collect_transfer_paths(file_paths)
        if not transfer_items:
            self._log("未找到有效文件", error=True)
            return

        summary = fmt_transfer_summary(transfer_items, has_folder)
        self._log(f"检测到 {'文件夹' if has_folder else '文件'}: {summary}")

        if not self.auto_send:
            self._log("自动发送已关闭，跳过")
            return

        if not self.target_address:
            self._log("未选择目标设备", error=True)
            return

        # 在后台线程执行传输
        t = threading.Thread(target=self._do_transfer,
                             args=(transfer_items, has_folder), daemon=True)
        t.start()

    def _do_transfer(self, transfer_items: list[tuple[str, str, int]], has_folder: bool):
        """执行文件传输（在后台线程中运行）"""
        print(f"[传输] _do_transfer 开始, {len(transfer_items)} 个文件")
        with self._transfer_lock:
            host, port = self.target_address
            item_count = len(transfer_items)
            total_bytes = sum(s for _, _, s in transfer_items)
            print(f"[传输] 目标: {host}:{port}, 总大小: {total_bytes}")
            self._set_status(f"● 发送{'文件夹' if has_folder else '文件'}中...", 'orange')

            client = TransportClient(host, port, key=self._encryption_key)
            client.set_progress_callback(
                lambda fn, sent, total:
                self.root.after(0, self._set_status,
                                f"⏳ {sent // 1024}/{total // 1024} KB", 'orange')
            )

            ok = client.send_files(transfer_items)
            print(f"[传输] send_files 返回: {ok}")

            if ok:
                self.root.after(0, self._set_status, "● 已发送 ✓", 'green')
                self._log(f"传输完成 → {host}:{port} ({item_count}个文件, {total_bytes:,}B)")
            else:
                self.root.after(0, self._set_status, "● 发送失败 ✗", 'red')
                self._log(f"传输失败 → {host}:{port}", error=True)

    def _on_transfer_complete(self, file_paths: list[str]):
        """接收到文件后的回调（在传输线程中调用）"""
        self.root.after(0, self._handle_received_files, file_paths)

    def _handle_received_files(self, file_paths: list[str]):
        """将接收到的文件/文件夹注入剪贴板"""
        print(f"[接收] _handle_received_files 被调用: {file_paths}")
        # 验证接收到的路径
        valid = []
        for p in file_paths:
            if os.path.isdir(p):
                # 文件夹：直接注入文件夹路径
                valid.append(p)
            elif os.path.isfile(p):
                valid.append(p)

        if not valid:
            self._log("接收到的文件不存在", error=True)
            return

        # 生成摘要
        for p in valid:
            if os.path.isdir(p):
                # 统计文件夹内容
                file_count = sum(1 for _ in os.walk(p) for __ in _[2])
                self._log(f"收到文件夹: {os.path.basename(p)} ({file_count} 个文件)", highlight=True)
            else:
                self._log(f"收到文件: {os.path.basename(p)} ({os.path.getsize(p):,}B)")

        # 注入剪贴板（先暂停自身监控，避免回环）
        self.clipboard_monitor.pause()
        ok = set_clipboard_files(valid)
        self.clipboard_monitor.resume()
        if ok:
            self._log(f"已写入剪贴板，现在可以 Ctrl+V 粘贴了！", highlight=True)
            self._set_status("● 已就绪 Ctrl+V 粘贴", 'green')
        else:
            self._log("写入剪贴板失败", error=True)

    def _on_device_selected(self, event):
        """用户点击设备列表"""
        selection = self.device_tree.selection()
        if not selection:
            return

        values = self.device_tree.item(selection[0], 'values')
        if not values:
            return

        device_name = values[0]
        ip = values[2]

        # 在 _devices 中查找该设备的端口
        for did, info in self.discovery.devices.items():
            if info.get('device_name') == device_name and info.get('ip') == ip:
                self.target_address = (ip, info['tcp_port'])
                self.target_label.config(
                    text=f"目标: {device_name} ({ip})",
                    foreground='blue'
                )
                self._log(f"已选择目标: {device_name} ({ip}:{info['tcp_port']})")
                break

    def _on_name_changed(self):
        new_name = self.name_var.get().strip()
        if new_name and new_name != self.device_name:
            self.device_name = new_name
            self.config['device_name'] = new_name
            save_config(self.config)
            self.root.title(f"LAN Clipboard - {new_name}")
            self._log(f"设备名称已更新: {new_name}")
            # 重启发现服务以广播新名称
            self.discovery.stop()
            self.discovery = DiscoveryService(
                self.device_id, self.device_name, self.port
            )
            self.discovery.start()

    def _on_password_changed(self):
        new_pwd = self.pwd_var.get()
        if new_pwd != self._password:
            self._password = new_pwd
            self.config['password'] = new_pwd
            save_config(self.config)
            try:
                self._encryption_key = derive_key(self._password)
            except RuntimeError as e:
                self._encryption_key = None
                self._log(str(e), error=True)
                messagebox.showwarning("加密不可用", str(e))
            # 重启传输服务器以使用新密钥
            self.transport_server.stop()
            self.transport_server = TransportServer(
                '0.0.0.0', self.port,
                on_transfer_complete=self._on_transfer_complete,
                key=self._encryption_key,
            )
            self.transport_server.start()
            if self._encryption_key:
                self._log("加密已启用 (AES-256-GCM)", highlight=True)
            else:
                self._log("加密已关闭")

    def _on_auto_toggle(self):
        self.auto_send = self.auto_var.get()
        self.config['auto_send'] = self.auto_send
        save_config(self.config)
        self._log(f"自动发送: {'开启' if self.auto_send else '关闭'}")

    def _on_close(self):
        self._stop_services()
        self.root.destroy()

    # ---- 拖拽文件支持 ----

    def _setup_drag_drop(self):
        """使用 Windows Shell API 实现拖拽文件支持"""
        try:
            import ctypes
            from ctypes import wintypes

            hwnd = self.root.winfo_id()
            if not hwnd:
                raise RuntimeError("窗口句柄无效")

            WM_DROPFILES = 0x0233
            GWL_WNDPROC = -4

            # 关键：使用独立的 windll 实例，避免修改全局 user32 的 restype/argtypes
            # 全局修改会破坏 tkinter 内部的 Win32 调用，导致 segfault
            user32_local = ctypes.WinDLL('user32')
            user32_local.GetWindowLongPtrW.restype = ctypes.c_void_p
            user32_local.GetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int]
            user32_local.SetWindowLongPtrW.restype = ctypes.c_void_p
            user32_local.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
            user32_local.CallWindowProcW.restype = ctypes.c_void_p
            user32_local.CallWindowProcW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]

            shell32_local = ctypes.WinDLL('shell32')
            shell32_local.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]
            shell32_local.DragAcceptFiles.restype = None
            shell32_local.DragQueryFileW.argtypes = [wintypes.HANDLE, wintypes.UINT, wintypes.LPWSTR, wintypes.UINT]
            shell32_local.DragQueryFileW.restype = wintypes.UINT
            shell32_local.DragFinish.argtypes = [wintypes.HANDLE]
            shell32_local.DragFinish.restype = None

            self._original_wndproc = user32_local.GetWindowLongPtrW(hwnd, GWL_WNDPROC)
            self._user32_local = user32_local
            self._shell32_local = shell32_local

            # 存储 hdrop 句柄，供 tkinter 定时器轮询处理
            self._pending_hdrop = None

            def wndproc(hwnd, msg, wparam, lparam):
                if msg == WM_DROPFILES:
                    # 仅保存句柄，不做任何其他 Python 操作
                    self._pending_hdrop = wparam
                    return 0
                return user32_local.CallWindowProcW(
                    self._original_wndproc, hwnd, msg, wparam, lparam
                )

            WNDPROC = ctypes.WINFUNCTYPE(
                ctypes.c_void_p, wintypes.HWND, wintypes.UINT,
                wintypes.WPARAM, wintypes.LPARAM
            )
            self._wndproc = WNDPROC(wndproc)
            fn_ptr = ctypes.cast(self._wndproc, ctypes.c_void_p)
            user32_local.SetWindowLongPtrW(hwnd, GWL_WNDPROC, fn_ptr)
            shell32_local.DragAcceptFiles(hwnd, True)
            self._drop_hwnd = hwnd
            self._windows_drop_enabled = True
            self._log("拖拽文件功能已启用")
            # 启动轮询，在 tkinter 主线程中安全处理拖拽
            self._poll_drop_pending()
        except Exception as e:
            self._windows_drop_enabled = False
            print(f"[拖拽] 初始化失败: {e}")
            import traceback
            traceback.print_exc()

    def _poll_drop_pending(self):
        """轮询检查是否有待处理的拖拽文件（在 tkinter 主线程中安全执行）"""
        if self._pending_hdrop is not None:
            hdrop = self._pending_hdrop
            self._pending_hdrop = None
            self._handle_wm_dropfiles(hdrop)
        # 每 100ms 轮询一次
        if self._windows_drop_enabled:
            self.root.after(100, self._poll_drop_pending)

    def _handle_wm_dropfiles(self, hdrop):
        """处理 Windows WM_DROPFILES 消息（在窗口过程中调用，必须捕获所有异常）"""
        import ctypes
        file_paths = []
        try:
            shell32 = getattr(self, '_shell32_local', ctypes.windll.shell32)
            file_count = shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
            for i in range(file_count):
                buf = ctypes.create_unicode_buffer(520)
                shell32.DragQueryFileW(hdrop, i, buf, 520)
                if buf.value:
                    file_paths.append(buf.value)
        except Exception as e:
            print(f"[拖拽] 提取文件路径失败: {e}")
        finally:
            try:
                shell32 = getattr(self, '_shell32_local', ctypes.windll.shell32)
                shell32.DragFinish(hdrop)
            except Exception:
                pass

        if file_paths:
            try:
                self.root.after_idle(self._process_dropped_files, file_paths)
            except Exception as e:
                print(f"[拖拽] 调度处理失败: {e}")

    def _process_dropped_files(self, file_paths: list[str]):
        """处理拖拽的文件/文件夹（在主线程中通过 after_idle 调用）"""
        print(f"[拖拽] _process_dropped_files 被调用: {file_paths}")
        try:
            valid_paths = [p for p in file_paths if os.path.exists(p)]
            print(f"[拖拽] 有效路径: {valid_paths}")
            for p in file_paths:
                if not os.path.exists(p):
                    self._log(f"路径不存在: {p}", error=True)

            if not valid_paths:
                self._log("没有有效的文件/文件夹", error=True)
                return

            if not self.target_address:
                self._log("请先选择目标设备再拖拽文件", error=True)
                messagebox.showwarning("未选择目标", "请先选择目标设备，然后再拖拽文件到窗口。")
                return

            # 防止并发传输
            if self._transfer_lock.locked():
                self._log("上一轮传输尚未完成，请稍后再试", error=True)
                return

            transfer_items, has_folder = collect_transfer_paths(valid_paths)
            print(f"[拖拽] 传输项: {len(transfer_items)} 个, has_folder={has_folder}")
            if not transfer_items:
                self._log("未找到有效文件", error=True)
                return

            summary = fmt_transfer_summary(transfer_items, has_folder)
            self._log(f"拖拽 {'文件夹' if has_folder else '文件'}: {summary}")

            t = threading.Thread(target=self._do_transfer,
                                 args=(transfer_items, has_folder), daemon=True)
            t.start()
            print(f"[拖拽] 传输线程已启动")
        except Exception as e:
            self._log(f"处理拖拽文件失败: {e}", error=True)
            import traceback
            traceback.print_exc()

    def _on_drag_enter(self, event):
        """拖拽进入窗口时的视觉反馈（仅 OLE DragEnter 触发）"""
        if not self._drag_over:
            self._drag_over = True
            self._show_drop_zone(True)

    def _on_drag_leave(self, event):
        """拖拽离开窗口时恢复（仅 OLE DragLeave 触发）"""
        if self._drag_over:
            self._drag_over = False
            self._show_drop_zone(False)

    def _show_drop_zone(self, show: bool):
        """显示/隐藏拖拽放置区域提示"""
        if show:
            self._set_status("● 释放以发送文件到目标设备", 'blue')
            if not hasattr(self, '_drop_hint'):
                self._drop_hint = tk.Label(
                    self.root,
                    text="📁 释放以发送文件",
                    font=('Segoe UI', 16, 'bold'),
                    bg='#2196F3', fg='white',
                    relief='solid', bd=2,
                    padx=20, pady=10
                )
            self._drop_hint.place(relx=0.5, rely=0.5, anchor='center')
            self._drop_hint.lift()
        else:
            self._set_status("● 就绪", 'green')
            if hasattr(self, '_drop_hint') and self._drop_hint.winfo_exists():
                self._drop_hint.place_forget()

    # ---- UI 更新 ----

    def _poll_discovery_events(self):
        """定期检查发现事件队列并更新设备列表"""
        try:
            for event_type, info in self.discovery.get_events():
                if event_type == 'device_found':
                    self._log(f"发现设备: {info['device_name']} @ {info['ip']}")
                elif event_type == 'device_lost':
                    self._log(f"设备离线: {info.get('device_name', '?')}")

            # 刷新设备列表
            self._refresh_device_list()
        except Exception as e:
            print(f"[UI] 刷新异常: {e}")

        self.root.after(2000, self._poll_discovery_events)

    def _refresh_device_list(self):
        """刷新设备 TreeView"""
        existing = {}
        for item in self.device_tree.get_children():
            values = self.device_tree.item(item, 'values')
            key = values[2] if values else None  # 以 IP 为键
            if key:
                existing[key] = item

        current_devices = self.discovery.devices
        current_ips = {info.get('ip') for info in current_devices.values()}

        # 移除不存在的设备
        for ip, item in list(existing.items()):
            if ip not in current_ips:
                self.device_tree.delete(item)
                # 如果目标设备离线，清除选择
                if self.target_address and self.target_address[0] == ip:
                    self.target_address = None
                    self.target_label.config(text="目标: 未选中", foreground='gray')

        # 添加/更新设备
        for did, info in current_devices.items():
            ip = info.get('ip', '?')
            values = (info['device_name'], info.get('hostname', '?'), ip)
            if ip in existing:
                self.device_tree.item(existing[ip], values=values)
            else:
                self.device_tree.insert('', tk.END, values=values)

    def _set_status(self, text: str, color: str = 'black'):
        """更新状态标签（线程安全）"""
        def _update():
            self.status_label.config(text=text, foreground=color)
        self.root.after(0, _update)

    def _log(self, message: str, error: bool = False, highlight: bool = False):
        """追加日志"""
        def _append():
            self.log_text.config(state=tk.NORMAL)
            tag = None
            if error:
                prefix = "[错误] "
                tag = 'error'
            elif highlight:
                prefix = "[🎉] "
                tag = 'highlight'
            else:
                prefix = "[信息] "

            self.log_text.insert(tk.END, f"{prefix}{message}\n", tag)

            # 配置标签样式
            if tag == 'error':
                self.log_text.tag_config('error', foreground='red')
            elif tag == 'highlight':
                self.log_text.tag_config('highlight', foreground='blue',
                                         font=('Consolas', 9, 'bold'))

            self.log_text.see(tk.END)
            self.log_text.config(state=tk.DISABLED)

        self.root.after(0, _append)

    def run(self):
        self.root.mainloop()


# ==================== 入口 ====================

def main():
    app = LanClipboardApp()
    app.run()


if __name__ == '__main__':
    main()
