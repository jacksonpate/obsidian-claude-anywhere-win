#!/usr/bin/env python3
"""
Claude Anywhere Relay Server (cross-platform: macOS / Linux / Windows)

WebSocket server that bridges remote clients to Claude Code CLI via PTY.
- Unix: uses pty/fcntl/termios + os.fork (stdlib only)
- Windows: uses pywinpty (ConPTY). Install with: pip install pywinpty
"""

import argparse
import asyncio
import base64
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import struct
import subprocess
import sys
import threading
from pathlib import Path

IS_WINDOWS = platform.system() == "Windows"

if not IS_WINDOWS:
    import fcntl
    import pty
    import select
    import termios

PORT = 8765
VAULT_PATH = None

SYNC_START = b'\x1b[?2026h'
SYNC_END = b'\x1b[?2026l'

def strip_sync_markers(data: bytes) -> bytes:
    return data.replace(SYNC_START, b'').replace(SYNC_END, b'')


def find_claude():
    """Find the claude executable."""
    found = shutil.which("claude")
    if found:
        return found
    if IS_WINDOWS:
        candidates = [
            os.path.expanduser(r"~\AppData\Roaming\npm\claude.cmd"),
            os.path.expanduser(r"~\AppData\Roaming\npm\claude.exe"),
            os.path.expanduser(r"~\AppData\Local\Programs\claude\claude.exe"),
            r"C:\Program Files\nodejs\claude.cmd",
        ]
    else:
        candidates = [
            "/opt/homebrew/bin/claude",
            "/usr/local/bin/claude",
            os.path.expanduser("~/.local/bin/claude"),
            "/usr/bin/claude",
        ]
    for p in candidates:
        if os.path.isfile(p) and (IS_WINDOWS or os.access(p, os.X_OK)):
            return p
    return "claude"

CLAUDE_PATH = find_claude()

WS_MAGIC = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
OPCODE_TEXT = 0x1
OPCODE_CLOSE = 0x8
OPCODE_PING = 0x9
OPCODE_PONG = 0xA


class WebSocketConnection:
    def __init__(self, reader, writer, remote_address):
        self.reader = reader
        self.writer = writer
        self.remote_address = remote_address
        self.open = True

    @classmethod
    async def accept(cls, reader, writer):
        remote_address = writer.get_extra_info('peername')
        request = b""
        while b"\r\n\r\n" not in request:
            chunk = await reader.read(1024)
            if not chunk:
                return None
            request += chunk
        headers = {}
        lines = request.decode('utf-8', errors='replace').split('\r\n')
        for line in lines[1:]:
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip().lower()] = value.strip()
        ws_key = headers.get('sec-websocket-key')
        if not ws_key:
            writer.close()
            return None
        accept_key = base64.b64encode(
            hashlib.sha1(ws_key.encode() + WS_MAGIC).digest()
        ).decode()
        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept_key}\r\n"
            "\r\n"
        )
        writer.write(response.encode())
        await writer.drain()
        return cls(reader, writer, remote_address)

    async def recv(self):
        if not self.open:
            raise ConnectionError("Connection closed")
        header = await self.reader.read(2)
        if len(header) < 2:
            self.open = False
            raise ConnectionError("Connection closed")
        opcode = header[0] & 0x0F
        masked = (header[1] >> 7) & 1
        payload_len = header[1] & 0x7F
        if payload_len == 126:
            ext = await self.reader.read(2)
            payload_len = struct.unpack(">H", ext)[0]
        elif payload_len == 127:
            ext = await self.reader.read(8)
            payload_len = struct.unpack(">Q", ext)[0]
        mask_key = None
        if masked:
            mask_key = await self.reader.read(4)
        payload = await self.reader.read(payload_len)
        if mask_key:
            payload = bytes(payload[i] ^ mask_key[i % 4] for i in range(len(payload)))
        if opcode == OPCODE_CLOSE:
            self.open = False
            raise ConnectionError("Connection closed by client")
        elif opcode == OPCODE_PING:
            await self._send_frame(OPCODE_PONG, payload)
            return await self.recv()
        elif opcode == OPCODE_PONG:
            return await self.recv()
        return payload.decode('utf-8', errors='replace')

    async def send(self, message):
        if not self.open:
            return
        if isinstance(message, str):
            message = message.encode('utf-8')
        await self._send_frame(OPCODE_TEXT, message)

    async def _send_frame(self, opcode, payload):
        frame = bytearray()
        frame.append(0x80 | opcode)
        length = len(payload)
        if length < 126:
            frame.append(length)
        elif length < 65536:
            frame.append(126)
            frame.extend(struct.pack(">H", length))
        else:
            frame.append(127)
            frame.extend(struct.pack(">Q", length))
        frame.extend(payload)
        self.writer.write(bytes(frame))
        await self.writer.drain()

    async def close(self):
        if self.open:
            self.open = False
            try:
                await self._send_frame(OPCODE_CLOSE, b"")
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass


def get_tailscale_ip():
    """Auto-detect Tailscale IP if running."""
    if IS_WINDOWS:
        ts_paths = [
            r"C:\Program Files\Tailscale\tailscale.exe",
            r"C:\Program Files (x86)\Tailscale\tailscale.exe",
            "tailscale.exe",
            "tailscale",
        ]
    else:
        ts_paths = [
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
            "/usr/local/bin/tailscale",
            "tailscale",
        ]
    for ts_path in ts_paths:
        try:
            result = subprocess.run(
                [ts_path, "ip", "-4"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                ip = result.stdout.strip().split('\n')[0]
                if ip.startswith("100."):
                    return ip
        except (FileNotFoundError, subprocess.TimeoutExpired, Exception):
            continue
    try:
        if IS_WINDOWS:
            result = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=5)
        else:
            result = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            matches = re.findall(r'(100\.\d+\.\d+\.\d+)', result.stdout)
            if matches:
                return matches[0]
    except Exception:
        pass
    return None


def _resolve_cwd_and_yolo(cwd):
    effective_cwd = cwd if (cwd and os.path.isdir(cwd)) else VAULT_PATH
    yolo_mode = False
    if effective_cwd:
        if not os.path.isabs(effective_cwd):
            base_paths = [
                os.path.expanduser(f"~/Github/{effective_cwd}"),
                os.path.expanduser(f"~/{effective_cwd}"),
                effective_cwd,
            ]
            for try_path in base_paths:
                if os.path.isdir(try_path):
                    effective_cwd = try_path
                    break
        try:
            settings_path = os.path.join(effective_cwd, ".obsidian", "plugins", "claude-anywhere", "data.json")
            if os.path.exists(settings_path):
                with open(settings_path, 'r') as f:
                    settings = json.load(f)
                    default_folder = settings.get("defaultFolder", "").strip()
                    if default_folder:
                        folder_path = os.path.join(effective_cwd, default_folder)
                        if os.path.isdir(folder_path):
                            effective_cwd = folder_path
                    yolo_mode = settings.get("yoloMode", False)
        except (OSError, json.JSONDecodeError):
            pass
    return effective_cwd, yolo_mode


class UnixClaudeSession:
    def __init__(self):
        self.master_fd = None
        self.pid = None
        self.websocket = None
        self.read_task = None

    async def start(self, websocket, cwd=None, cols=80, rows=24):
        self.websocket = websocket
        self.master_fd, slave_fd = pty.openpty()
        winsize = struct.pack("HHHH", rows, cols, 0, 0)
        fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, winsize)
        self.pid = os.fork()
        if self.pid == 0:
            os.close(self.master_fd)
            os.setsid()
            os.dup2(slave_fd, 0)
            os.dup2(slave_fd, 1)
            os.dup2(slave_fd, 2)
            os.close(slave_fd)
            effective_cwd, yolo_mode = _resolve_cwd_and_yolo(cwd)
            if effective_cwd:
                try:
                    os.chdir(effective_cwd)
                except OSError:
                    pass
            os.environ["TERM"] = "xterm-256color"
            claude_cmd = [CLAUDE_PATH]
            if yolo_mode:
                claude_cmd.append("--dangerously-skip-permissions")
            os.execvp(claude_cmd[0], claude_cmd)
        else:
            os.close(slave_fd)
            self.read_task = asyncio.create_task(self._read_pty())

    async def send_status(self, status, message=""):
        if self.websocket and self.websocket.open:
            await self.websocket.send(json.dumps({
                "type": "status", "status": status, "message": message
            }))

    async def _read_pty(self):
        loop = asyncio.get_event_loop()
        flags = fcntl.fcntl(self.master_fd, fcntl.F_GETFL)
        fcntl.fcntl(self.master_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        data_ready = asyncio.Event()
        loop.add_reader(self.master_fd, lambda: data_ready.set())
        try:
            while True:
                if not self.is_alive():
                    await self.send_status("session_ended", "Claude session ended")
                    break
                try:
                    await asyncio.wait_for(data_ready.wait(), timeout=1.0)
                    data_ready.clear()
                except asyncio.TimeoutError:
                    continue
                try:
                    data = os.read(self.master_fd, 4096)
                    if not data:
                        await self.send_status("session_ended", "Claude session ended")
                        break
                    data = strip_sync_markers(data)
                    if self.websocket and self.websocket.open:
                        await self.websocket.send(data.decode("utf-8", errors="replace"))
                except BlockingIOError:
                    continue
                except OSError as e:
                    await self.send_status("session_ended", f"Connection lost: {e}")
                    break
        except Exception as e:
            print(f"PTY read error: {e}", flush=True)
        finally:
            try:
                loop.remove_reader(self.master_fd)
            except Exception:
                pass
        self.pid = None

    def write(self, data: str):
        if self.master_fd:
            data = data.replace('�', '')
            if data:
                os.write(self.master_fd, data.encode("utf-8"))

    def resize(self, cols: int, rows: int):
        if self.master_fd:
            winsize = struct.pack("HHHH", rows, cols, 0, 0)
            fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, winsize)

    def is_alive(self) -> bool:
        if self.pid:
            try:
                pid, status = os.waitpid(self.pid, os.WNOHANG)
                if pid == 0:
                    return True
                self.pid = None
                return False
            except ChildProcessError:
                self.pid = None
                return False
        return False

    async def stop(self):
        if self.read_task:
            self.read_task.cancel()
            try:
                await self.read_task
            except asyncio.CancelledError:
                pass
            self.read_task = None
        if self.pid:
            try:
                os.kill(self.pid, signal.SIGTERM)
                await asyncio.sleep(0.5)
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.pid = None
        if self.master_fd:
            try:
                os.close(self.master_fd)
            except OSError:
                pass
            self.master_fd = None


class WindowsClaudeSession:
    """PTY session via pywinpty/ConPTY."""

    def __init__(self):
        self.pty = None
        self.websocket = None
        self._loop = None
        self._reader_thread = None
        self._stop_flag = False

    async def start(self, websocket, cwd=None, cols=80, rows=24):
        from winpty import PtyProcess
        self.websocket = websocket
        self._loop = asyncio.get_event_loop()
        effective_cwd, _ = _resolve_cwd_and_yolo(cwd)
        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        # Plain shell on Windows so user can launch WSL / claude / anything
        cmdline = os.environ.get("COMSPEC", "cmd.exe")
        self.pty = PtyProcess.spawn(
            cmdline,
            cwd=effective_cwd,
            env=env,
            dimensions=(rows, cols),
        )
        self._reader_thread = threading.Thread(target=self._reader_loop, daemon=True)
        self._reader_thread.start()

    def _reader_loop(self):
        try:
            while not self._stop_flag and self.pty and self.pty.isalive():
                try:
                    data = self.pty.read(4096)
                except EOFError:
                    break
                except Exception:
                    break
                if not data:
                    continue
                if isinstance(data, str):
                    payload = data.encode('utf-8', errors='replace')
                else:
                    payload = data
                payload = strip_sync_markers(payload)
                text = payload.decode('utf-8', errors='replace')
                if self.websocket and self.websocket.open and self._loop:
                    fut = asyncio.run_coroutine_threadsafe(
                        self.websocket.send(text), self._loop
                    )
                    try:
                        fut.result(timeout=5)
                    except Exception:
                        pass
        finally:
            if self.websocket and self.websocket.open and self._loop:
                try:
                    asyncio.run_coroutine_threadsafe(
                        self.send_status("session_ended", "Claude session ended"),
                        self._loop,
                    ).result(timeout=2)
                except Exception:
                    pass

    async def send_status(self, status, message=""):
        if self.websocket and self.websocket.open:
            await self.websocket.send(json.dumps({
                "type": "status", "status": status, "message": message
            }))

    def write(self, data: str):
        if self.pty:
            data = data.replace('�', '')
            if data:
                try:
                    self.pty.write(data)
                except Exception:
                    pass

    def resize(self, cols: int, rows: int):
        if self.pty:
            try:
                self.pty.setwinsize(rows, cols)
            except Exception:
                pass

    def is_alive(self) -> bool:
        return bool(self.pty and self.pty.isalive())

    async def stop(self):
        self._stop_flag = True
        if self.pty:
            try:
                self.pty.terminate(force=True)
            except Exception:
                pass
            self.pty = None


def make_session():
    return WindowsClaudeSession() if IS_WINDOWS else UnixClaudeSession()


async def handle_client(reader, writer):
    websocket = await WebSocketConnection.accept(reader, writer)
    if not websocket:
        return
    client_ip = websocket.remote_address[0]
    print(f"Client connected: {client_ip}", flush=True)
    session = None
    cwd = None
    cols = 80
    rows = 24
    try:
        init_msg = await asyncio.wait_for(websocket.recv(), timeout=5.0)
        if init_msg.startswith("{"):
            msg = json.loads(init_msg)
            if msg.get("type") == "init":
                cwd = msg.get("cwd")
                cols = msg.get("cols", 80)
                rows = msg.get("rows", 24)
                print(f"Init: cwd={cwd}, cols={cols}, rows={rows}", flush=True)
    except (asyncio.TimeoutError, json.JSONDecodeError) as e:
        print(f"No init message received: {e}", flush=True)

    async def send_status(status, message=""):
        await websocket.send(json.dumps({"type": "status", "status": status, "message": message}))

    async def start_new_session():
        nonlocal session
        if session:
            await session.stop()
        session = make_session()
        await session.start(websocket, cwd=cwd, cols=cols, rows=rows)
        await send_status("ready", "Claude is ready")

    print(f"Starting new Claude session in {cwd}...", flush=True)
    await start_new_session()
    try:
        while websocket.open:
            try:
                message = await asyncio.wait_for(websocket.recv(), timeout=30.0)
            except asyncio.TimeoutError:
                continue
            if message.startswith("{"):
                try:
                    msg = json.loads(message)
                    if msg.get("type") == "resize":
                        cols = msg["cols"]
                        rows = msg["rows"]
                        if session:
                            session.resize(cols, rows)
                        continue
                    elif msg.get("type") == "init":
                        continue
                    elif msg.get("type") == "restart":
                        await start_new_session()
                        continue
                    elif msg.get("type") == "ping":
                        await websocket.send(json.dumps({"type": "pong"}))
                        continue
                except json.JSONDecodeError:
                    pass
            if session:
                session.write(message)
    except ConnectionError:
        print(f"Client disconnected: {client_ip}", flush=True)
    except Exception as e:
        print(f"Error: {e}", flush=True)
    finally:
        if session:
            print(f"Stopping Claude session for {client_ip}...", flush=True)
            await session.stop()
        await websocket.close()
        print(f"Connection closed: {client_ip}", flush=True)


async def main():
    print("Claude Anywhere Relay Server")
    print("=" * 40)
    print(f"Platform: {platform.system()}")
    print(f"Claude path: {CLAUDE_PATH}")
    tailscale_ip = get_tailscale_ip()
    if not tailscale_ip:
        print("ERROR: Tailscale not connected!")
        return
    print(f"Tailscale IP: {tailscale_ip}")
    print(f"Listening on ws://{tailscale_ip}:{PORT}")
    print()
    server = await asyncio.start_server(handle_client, tailscale_ip, PORT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vault-path", help="Default working directory for Claude sessions")
    args = parser.parse_args()
    if args.vault_path:
        VAULT_PATH = args.vault_path
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nShutting down...")
