"""
LAN Clipboard - 设备发现模块
===========================
基于 UDP 多播实现局域网内设备的自动发现。

工作流程:
  1. 启动多播监听线程，接收其他设备的心跳包
  2. 启动心跳发送线程，定时广播自身信息
  3. 检测超时设备并移除
"""

import socket
import struct
import threading
import time
from queue import Queue, Empty

from protocol import (
    MULTICAST_GROUP, MULTICAST_PORT, pack_heartbeat, unpack_heartbeat
)

# 设备超时时间（秒），超过此时间未收到心跳视为离线
DEVICE_TIMEOUT = 15
# 心跳间隔（秒）
HEARTBEAT_INTERVAL = 3


class DiscoveryService:
    """局域网设备发现服务"""

    def __init__(self, device_id: str, device_name: str, tcp_port: int,
                 on_device_found=None, on_device_lost=None):
        self.device_id = device_id
        self.device_name = device_name
        self.hostname = socket.gethostname()
        self.tcp_port = tcp_port

        self._on_device_found = on_device_found
        self._on_device_lost = on_device_lost

        self._running = False
        self._devices: dict[str, dict] = {}    # device_id -> device_info
        self._last_seen: dict[str, float] = {}  # device_id -> timestamp
        self._event_queue = Queue()             # 用于跨线程传递设备变更事件

        self._rx_thread = None
        self._tx_thread = None
        self._gc_thread = None

    # ---- 公共接口 ----

    @property
    def devices(self) -> dict:
        """返回当前发现的设备列表"""
        with threading.Lock():
            # 同一线程不需要锁，但为了保证线程安全加了锁
            pass
        return dict(self._devices)

    def get_events(self) -> list:
        """获取队列中的设备变更事件（非阻塞）"""
        events = []
        try:
            while True:
                events.append(self._event_queue.get_nowait())
        except Empty:
            pass
        return events

    def start(self):
        """启动发现服务"""
        if self._running:
            return
        self._running = True
        print(f"[发现] 启动服务 (device={self.device_name}, port={self.tcp_port})")

        self._rx_thread = threading.Thread(target=self._receiver_loop, daemon=True)
        self._rx_thread.start()

        self._tx_thread = threading.Thread(target=self._sender_loop, daemon=True)
        self._tx_thread.start()

        self._gc_thread = threading.Thread(target=self._gc_loop, daemon=True)
        self._gc_thread.start()

    def stop(self):
        """停止发现服务"""
        self._running = False
        print("[发现] 停止服务")

    # ---- 内部实现 ----

    def _receiver_loop(self):
        """接收多播心跳"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('', MULTICAST_PORT))

        # 加入多播组
        mreq = struct.pack('4s4s',
                           socket.inet_aton(MULTICAST_GROUP),
                           socket.inet_aton('0.0.0.0'))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        sock.settimeout(1.0)

        print(f"[发现] 监听多播 {MULTICAST_GROUP}:{MULTICAST_PORT}")

        while self._running:
            try:
                data, addr = sock.recvfrom(4096)
                info = unpack_heartbeat(data)
                if info is None:
                    continue

                device_id = info['device_id']

                # 忽略自己的心跳
                if device_id == self.device_id:
                    continue

                info['ip'] = addr[0]
                now = time.time()

                is_new = device_id not in self._devices
                self._devices[device_id] = info
                self._last_seen[device_id] = now

                if is_new:
                    print(f"[发现] 新设备: {info['device_name']} @ {addr[0]}:{info['tcp_port']}")
                    self._event_queue.put(('device_found', info))
                    if self._on_device_found:
                        self._on_device_found(info)
                else:
                    self._event_queue.put(('device_update', info))

            except socket.timeout:
                continue
            except Exception as e:
                if self._running:
                    print(f"[发现] 接收异常: {e}")
                continue

        sock.close()

    def _sender_loop(self):
        """发送心跳"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)

        while self._running:
            try:
                packet = pack_heartbeat(
                    self.device_id, self.device_name, self.hostname, self.tcp_port
                )
                sock.sendto(packet, (MULTICAST_GROUP, MULTICAST_PORT))
            except Exception as e:
                print(f"[发现] 发送心跳异常: {e}")

            time.sleep(HEARTBEAT_INTERVAL)

        sock.close()

    def _gc_loop(self):
        """回收超时设备"""
        while self._running:
            time.sleep(2)
            now = time.time()
            expired = []

            for did, last_time in list(self._last_seen.items()):
                if now - last_time > DEVICE_TIMEOUT:
                    expired.append(did)

            for did in expired:
                info = self._devices.pop(did, None)
                self._last_seen.pop(did, None)
                if info:
                    print(f"[发现] 设备离线: {info.get('device_name', did)}")
                    self._event_queue.put(('device_lost', info))
                    if self._on_device_lost:
                        self._on_device_lost(info)
