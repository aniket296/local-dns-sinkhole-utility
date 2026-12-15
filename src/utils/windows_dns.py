"""Non-destructive Windows DNS privilege, port, and netsh helper utilities."""

from __future__ import annotations

import ctypes
import socket
import sys


def is_windows_admin() -> bool:
    """Return True if the current Windows process has Administrator privileges."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_udp_port_available(host: str, port: int) -> bool:
    """Test whether a UDP socket can bind to (host, port) and immediately close it."""
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((host, int(port)))
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def get_windows_netsh_commands(
    interface_name: str = "Wi-Fi",
    port: int = 53,
) -> dict[str, str]:
    """Return copyable, non-destructive Windows netsh / nslookup / ipconfig commands."""
    iface = (interface_name or "Wi-Fi").strip().replace('"', "")
    safe_port = int(port) if port else 53
    return {
        "list_interfaces": "netsh interface show interface",
        "set_local_dns": f'netsh interface ip set dns name="{iface}" static 127.0.0.1',
        "revert_dhcp": f'netsh interface ip set dns name="{iface}" dhcp',
        "flush_cache": "ipconfig /flushdns",
        "test_nslookup": f"nslookup -port={safe_port} doubleclick.net 127.0.0.1",
    }
