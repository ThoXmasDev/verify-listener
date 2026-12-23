"""
Windows 通知监听器 —— 自动提取验证码到剪贴板 (v3.0)

直接以只读模式监听 Windows 通知数据库 (wpndatabase.db) 的 WAL 版本变化
(PRAGMA data_version)，新通知提交后立即增量解析并提取验证码复制到剪贴板。

v3.0 改进:
  - 移除 WinRT 轮询与假全屏/空闲降频，零 winrt-* 依赖
  - 空转仅检测 PRAGMA data_version (~0.01ms)，CPU 占用趋近于 0
  - 不受最大化无边框窗口/全屏/空闲影响，延迟降至 ~0.2s
  - 支持一次性密码、中文多种语序及字母数字验证密钥
  - 默认关闭明文全量采样，仅写脱敏事件日志 (listener_events.log)
  - 默认邮件/短信应用白名单（QQ 仅放行邮件弹窗），支持 --setup 生成 config.json

运行方式:
    python verification_code_listener.py
    python verification_code_listener.py --setup

依赖安装:
    pip install pyperclip
"""

import argparse
import json
import logging
import math
import os
import random
import re
import sqlite3
import struct
import sys
import tempfile
import time
import traceback
import wave
import winsound
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime
from urllib.parse import quote

import pyperclip

# ── stdout/stderr 兜底 ────────────────────────────────────────────────
# pythonw.exe 是 GUI 子系统程序，没有控制台，CPython 初始化时
# sys.stdout / sys.stderr / sys.__stdout__ 全是 None。
# 此时 print() 自己会静默丢弃（不抛），但任何显式的
# sys.stdout.flush() / .write() 都会抛
#   AttributeError: 'NoneType' object has no attribute 'flush'
# 这里统一挂到 devnull，一处覆盖全文所有 print。
def _ensure_std_streams() -> None:
    for name in ("stdout", "stderr"):
        if getattr(sys, name, None) is None:
            try:
                setattr(sys, name, open(os.devnull, "w", encoding="utf-8", errors="replace"))
            except Exception:
                pass


_ensure_std_streams()

# ── 配置 ──────────────────────────────────────────────────────────────
CHECK_INTERVAL = 0.2    # PRAGMA data_version 检查间隔（秒）；无写入时不查通知表
ERROR_BACKOFF = 1.0     # 数据库瞬时异常时的重连等待（秒）
DEFAULT_WPN_DB = os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Windows\Notifications\wpndatabase.db")
CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
QQ_MAIL_MARKER = "新邮件来自"
DEFAULT_ALLOWED_APPS = [
    "QQ",
    "QQMail",
    "Outlook",
    "Thunderbird",
    "Foxmail",
    "windowscommunicationsapps",
    "YourPhone",
    "Phone Link",
    "KDEConnect",
    "KDE Connect",
]


def _default_config() -> dict:
    return {
        "mode": "allowlist",
        "allowed_apps": list(DEFAULT_ALLOWED_APPS),
        "qq_mail_only": True,
    }


def load_config(path: str | None = None) -> dict:
    cfg_path = CONFIG_PATH if path is None else path
    if not os.path.exists(cfg_path):
        return _default_config()
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            raise ValueError("config 根节点必须是 JSON 对象")
        cfg = _default_config()
        mode = raw.get("mode", cfg["mode"])
        if mode in ("allowlist", "all"):
            cfg["mode"] = mode
        allowed = raw.get("allowed_apps")
        if isinstance(allowed, list):
            cfg["allowed_apps"] = [str(item).strip() for item in allowed if str(item).strip()]
        if isinstance(raw.get("qq_mail_only"), bool):
            cfg["qq_mail_only"] = raw["qq_mail_only"]
        return cfg
    except Exception as exc:
        logging.warning(f"读取配置失败，改用默认白名单: {exc}")
        return _default_config()


def save_config(config: dict, path: str | None = None) -> str:
    cfg_path = CONFIG_PATH if path is None else path
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return cfg_path


def _app_matches_rule(app: str, rule: str) -> bool:
    app_l = app.strip().lower()
    rule_l = rule.strip().lower()
    if not rule_l:
        return False
    if len(rule_l) <= 3:
        return app_l == rule_l
    return rule_l in app_l


def is_app_allowed(app: str, text: str, config: dict) -> bool:
    if config.get("mode") == "all":
        return True
    allowed = config.get("allowed_apps", [])
    if not any(_app_matches_rule(app, rule) for rule in allowed):
        return False
    if config.get("qq_mail_only", True) and app.strip().lower() == "qq":
        return QQ_MAIL_MARKER in text
    return True


def _format_filter_summary(config: dict) -> str:
    if config.get("mode") == "all":
        return "全部应用"
    count = len(config.get("allowed_apps", []))
    qq_note = "，QQ 仅邮件" if config.get("qq_mail_only", True) else ""
    return f"白名单 ({count} 项{qq_note})"

# ── 验证码正则 ────────────────────────────────────────────────────────
_HSPACE = r'[ \t\u00a0\u3000]'
_SEP = rf'(?:[：:][ \t\u00a0\u3000\r\n]{{0,4}}|{_HSPACE}{{0,4}})'
_SEP_REQ = rf'(?:[：:][ \t\u00a0\u3000\r\n]{{0,4}}|{_HSPACE}+)'
_NUM_OR_ALNUM = r'(?:(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{4,12}|\d{4,8})'
_KEY_TOKEN = r'(?:(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{6,12}|[A-Z]{6,12}|\d{4,8})'
VERIFICATION_PATTERNS = [
    (re.compile(rf'(?:一次性)?验证密钥(?:[是为])?{_SEP}(?<![A-Za-z0-9])({_KEY_TOKEN})(?![A-Za-z0-9])'), '验证密钥'),
    (re.compile(rf'(?:一次性密码|验证码)(?:[是为])?{_SEP}(?<![A-Za-z0-9])({_NUM_OR_ALNUM})(?![A-Za-z0-9])'), '验证码/一次性密码'),
    (re.compile(rf'(?<![A-Za-z0-9])({_NUM_OR_ALNUM})(?![A-Za-z0-9]){_HSPACE}*为您的(?:[\u4e00-\u9fa5]{{0,6}})?(?:验证码|一次性密码|验证密钥)'), '验证码-后置'),
    (re.compile(rf'(?<![A-Za-z0-9])({_NUM_OR_ALNUM})(?![A-Za-z0-9]){_HSPACE}*[（(]{_HSPACE}*(?:您的?)?(?:验证码|一次性密码)'), '验证码-括号说明'),
    (re.compile(rf'(?i:(?:one[- \t]?time{_HSPACE}+)?verification{_HSPACE}+key){_SEP_REQ}(?<![A-Za-z0-9])({_KEY_TOKEN})(?![A-Za-z0-9])'), '英文验证密钥'),
    (re.compile(rf'(?i:(?:verification|authentication|security){_HSPACE}+code){_SEP_REQ}(?<![A-Za-z0-9])({_NUM_OR_ALNUM})(?![A-Za-z0-9])'), '英文验证码'),
    (re.compile(rf'(?i:verify{_HSPACE}+your{_HSPACE}+identity){_SEP_REQ}(?<![A-Za-z0-9])({_NUM_OR_ALNUM})(?![A-Za-z0-9])'), '英文身份验证'),
    (re.compile(rf'(?i:\b(?:security{_HSPACE}+)?code){_SEP_REQ}(?<![A-Za-z0-9])({_NUM_OR_ALNUM})(?![A-Za-z0-9])'), 'code'),
]

EXCLUDE_PATTERNS = [
    re.compile(r'^\d{4}-\d{2}-\d{2}'),
    re.compile(r'^\d{2}:\d{2}'),
    re.compile(r'^\d{10,}'),
    re.compile(r'^[01]{4,8}$'),
]


def extract_verification_code(text: str) -> tuple[str | None, str | None]:
    """从文本中提取验证码。返回 (验证码, 匹配模式名)"""
    if not text:
        return None, None
    for pattern, name in VERIFICATION_PATTERNS:
        match = pattern.search(text)
        if match:
            code = match.group(1)
            if any(excl.match(code) for excl in EXCLUDE_PATTERNS):
                continue
            return code, name
    return None, None


def extract_toast_text(payload: bytes | bytearray | str | None) -> str:
    """从 Toast XML Payload 提取所有 <text> 文本"""
    if not payload:
        return ""
    raw = payload.decode("utf-8", errors="replace") if isinstance(payload, (bytes, bytearray)) else str(payload)
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return ""
    texts = []
    for elem in root.iter():
        if elem.tag.rsplit("}", 1)[-1] == "text":
            value = "".join(elem.itertext())
            if value:
                texts.append(value)
    return " ".join(texts)


# ── 提示音（水滴声合成 + 播放）────────────────────────────────────

_chime_wav_path: str | None = None


def _generate_water_drop_wav() -> str:
    """合成水滴/气泡声 WAV 文件

    分两段：
    1. 撞击瞬间：极短白噪声（模拟水面破裂）
    2. 气泡振荡：低频阻尼正弦波（模拟气泡回弹）

    总长约 90ms，听起来像轻轻一滴水落入杯中。
    """
    global _chime_wav_path
    if _chime_wav_path and os.path.exists(_chime_wav_path):
        return _chime_wav_path

    sample_rate = 44100
    duration = 0.09

    all_samples = []
    n = int(sample_rate * duration)

    for i in range(n):
        t = i / sample_rate

        noise = 0.0
        if t < 0.012:
            noise = (random.random() * 2 - 1) * math.exp(-t * 250)

        freq = 250
        tone_env = math.exp(-t * 45)
        tone = math.sin(2 * math.pi * freq * t) * tone_env

        sample = noise * 0.35 + tone * 0.25
        all_samples.append(int(sample * 32767))

    total = len(all_samples)

    fd, tmp_path = tempfile.mkstemp(suffix='.wav')
    os.close(fd)

    with wave.open(tmp_path, 'wb') as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(struct.pack('<' + 'h' * total, *all_samples))

    _chime_wav_path = tmp_path
    return tmp_path


def play_gentle_chime():
    """播放水滴提示音"""
    try:
        wav_path = _generate_water_drop_wav()
        winsound.PlaySound(wav_path, winsound.SND_FILENAME | winsound.SND_ASYNC)
    except Exception:
        pass


# ── 通知数据库监听（只读 SQLite + PRAGMA data_version）────────────────

_TOAST_QUERY = """
    SELECT n.Id, n."Order", n.DataVersion, n.Payload,
           COALESCE(a.AssetValue, h.PrimaryId, '未知')
    FROM Notification n
    LEFT JOIN NotificationHandler h ON n.HandlerId = h.RecordId
    LEFT JOIN HandlerAssets a ON a.HandlerId = h.RecordId AND a.AssetKey = 'DisplayName'
    WHERE n.Type = 'toast' AND n.Payload IS NOT NULL
    ORDER BY n."Order" ASC, n.Id ASC
"""


def _sqlite_ro_uri(path: str) -> str:
    abs_path = os.path.abspath(path).replace("\\", "/")
    return "file:///" + quote(abs_path, safe="/:") + "?mode=ro"


def _payload_sig(payload: bytes | bytearray | str | None) -> tuple[int, int]:
    if isinstance(payload, str):
        raw = payload.encode("utf-8", errors="replace")
    elif payload is None:
        raw = b""
    else:
        raw = bytes(payload)
    return (len(raw), zlib.crc32(raw))


def _prune_seen(seen_sigs: dict[int, tuple[int, int]], current_ids: set[int], limit: int = 500) -> None:
    if len(seen_sigs) <= limit:
        return
    for nid in [key for key in seen_sigs if key not in current_ids]:
        del seen_sigs[nid]
        if len(seen_sigs) <= limit:
            break


class WpnDatabaseWatcher:
    """只读监听 wpndatabase.db；仅在 data_version 变更时读取 toast 快照。"""

    def __init__(self, db_path: str | None = None):
        self.db_path = DEFAULT_WPN_DB if db_path is None else db_path
        self._conn: sqlite3.Connection | None = None
        self._last_data_version: int | None = None
        self._seen_sigs: dict[int, tuple[int, int]] = {}
        self._last_max_id: int = 0
        self.initialized = False

    def _ensure_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            if not os.path.exists(self.db_path):
                raise FileNotFoundError(f"未找到通知数据库: {self.db_path}")
            conn = sqlite3.connect(_sqlite_ro_uri(self.db_path), uri=True, timeout=0.5, isolation_level=None)
            conn.execute("PRAGMA query_only = ON")
            self._conn = conn
            self._last_data_version = None
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
        self._last_data_version = None

    def _fetch_snapshot(self, conn: sqlite3.Connection) -> list[tuple[int, int, int, bytes | str, str]]:
        return conn.execute(_TOAST_QUERY).fetchall()

    def seed(self) -> int:
        conn = self._ensure_conn()
        dv = conn.execute("PRAGMA data_version").fetchone()[0]
        rows = self._fetch_snapshot(conn)
        self._seen_sigs = {int(nid): _payload_sig(payload) for nid, _order, _ver, payload, _app in rows}
        self._last_max_id = max(self._seen_sigs, default=0)
        self._last_data_version = dv
        self.initialized = True
        return len(self._seen_sigs)

    def poll_new(self) -> list[tuple[int, str, str]]:
        """返回本轮新增或内容变更的 (id, app, text)，按通知顺序升序排列。"""
        conn = self._ensure_conn()
        dv = conn.execute("PRAGMA data_version").fetchone()[0]
        if self.initialized and dv == self._last_data_version:
            return []

        rows = self._fetch_snapshot(conn)
        self._last_data_version = dv
        current_ids = {int(row[0]) for row in rows}
        cur_max_id = max(current_ids, default=0)

        # 启动首读失败后的首次成功读取，或数据库被重建（ID 整体回退且无交集）时仅建立基线
        if not self.initialized or (
            self._seen_sigs
            and current_ids
            and cur_max_id < self._last_max_id
            and current_ids.isdisjoint(self._seen_sigs)
        ):
            self._seen_sigs = {int(nid): _payload_sig(payload) for nid, _order, _ver, payload, _app in rows}
            self._last_max_id = cur_max_id
            self.initialized = True
            return []

        updates: list[tuple[int, str, str]] = []
        for nid_raw, _order, _ver, payload, app in rows:
            nid = int(nid_raw)
            sig = _payload_sig(payload)
            if self._seen_sigs.get(nid) == sig:
                continue
            self._seen_sigs[nid] = sig
            text = extract_toast_text(payload)
            if text:
                updates.append((nid, app or "未知", text))

        self._last_max_id = max(self._last_max_id, cur_max_id)
        _prune_seen(self._seen_sigs, current_ids)
        return updates


def list_recent_apps(db_path: str | None = None) -> list[tuple[str, int]]:
    target = DEFAULT_WPN_DB if db_path is None else db_path
    if not os.path.exists(target):
        return []
    conn = None
    try:
        conn = sqlite3.connect(_sqlite_ro_uri(target), uri=True, timeout=0.5, isolation_level=None)
        conn.execute("PRAGMA query_only = ON")
        rows = conn.execute("""
            SELECT COALESCE(a.AssetValue, h.PrimaryId, '未知') AS app_name, COUNT(*) AS cnt
            FROM Notification n
            LEFT JOIN NotificationHandler h ON n.HandlerId = h.RecordId
            LEFT JOIN HandlerAssets a ON a.HandlerId = h.RecordId AND a.AssetKey = 'DisplayName'
            WHERE n.Type = 'toast'
            GROUP BY app_name
            ORDER BY cnt DESC, app_name ASC
        """).fetchall()
        return [(str(name), int(cnt)) for name, cnt in rows if name]
    except Exception:
        return []
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def run_setup(config_path: str | None = None, db_path: str | None = None) -> int:
    print("=" * 60)
    print("  [*] Verification Code Listener 白名单配置")
    print("=" * 60)
    apps = list_recent_apps(db_path)
    if apps:
        print("检测到以下曾发送通知的应用：")
        for idx, (name, cnt) in enumerate(apps, 1):
            tag = " [默认]" if any(_app_matches_rule(name, r) for r in DEFAULT_ALLOWED_APPS) else ""
            print(f"  {idx:2d}. {name} ({cnt} 条){tag}")
    else:
        print("未在通知数据库中检测到历史应用，将提供默认邮件/短信白名单。")
    print()
    raw = input("输入要监听的编号（逗号分隔；回车=默认邮件/短信白名单；all=全部应用）: ").strip()

    if not raw:
        cfg = _default_config()
    elif raw.lower() == "all":
        cfg = {"mode": "all", "allowed_apps": list(DEFAULT_ALLOWED_APPS), "qq_mail_only": False}
    else:
        if not apps:
            print("[X] 当前没有可选的应用编号。")
            return 1
        selected: list[str] = []
        for part in re.split(r"[,，\s]+", raw):
            if not part:
                continue
            if not part.isdigit():
                print(f"[X] 无效编号: {part}")
                return 1
            idx = int(part)
            if not (1 <= idx <= len(apps)):
                print(f"[X] 编号超出范围: {idx}")
                return 1
            name = apps[idx - 1][0]
            if name not in selected:
                selected.append(name)
        if not selected:
            print("[X] 未选择任何应用。")
            return 1
        qq_mail_only = True
        if any(name.strip().lower() == "qq" for name in selected):
            ans = input("QQ 是否仅放行邮件弹窗（包含“新邮件来自”）？[Y/n]: ").strip().lower()
            qq_mail_only = ans not in ("n", "no", "0", "false")
        cfg = {"mode": "allowlist", "allowed_apps": selected, "qq_mail_only": qq_mail_only}

    saved = save_config(cfg, config_path)
    print(f"\n[OK] 已保存配置: {saved}")
    print(f"     监听范围: {_format_filter_summary(cfg)}")
    print("     如后台监听器已在运行，重启后生效。")
    return 0


def _copy_with_retry(code: str, retries: int = 5, delay: float = 0.05) -> bool:
    last_err = None
    for attempt in range(retries):
        try:
            pyperclip.copy(code)
            return True
        except Exception as exc:
            last_err = exc
            if attempt < retries - 1:
                time.sleep(delay)
    logging.warning(f"剪贴板写入失败 (len={len(code)}): {last_err}")
    return False


# ── 主循环 ────────────────────────────────────────────────────────────

_DEBUG = False  # 诊断模式已关闭

def _dbg(msg: str):
    if _DEBUG:
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "debug.log"), "a", encoding="utf-8") as f:
                f.write(f"{datetime.now().strftime('%H:%M:%S')} {msg}\n")
        except Exception:
            pass


# ── 脱敏事件日志 ──────────────────────────────────────────────────────
# 默认关闭明文采样（_DUMP_SEEN = False），仅在 _LOG_EVENTS = True 时
# 将命中与疑似验证码通知脱敏后写入 listener_events.log（不落盘验证码/邮箱/号码/链接）。
_DUMP_SEEN = False
_LOG_EVENTS = True
_EVENTS_LOG = "listener_events.log"

_OTP_CANDIDATE_RE = re.compile(
    r'验证码|一次性密码|验证密钥|动态码|动态密码|校验码|安全码|口令|'
    r'verification\s+(?:code|key)|authentication\s+code|security\s+code|'
    r'one[- ]?time\s+(?:password|passcode|code|key)|\botp\b|passcode',
    re.IGNORECASE,
)
_URL_RE = re.compile(r'https?://\S+')
_EMAIL_RE = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}')
_MASKED_PHONE_RE = re.compile(r'\d{2,4}\*{2,6}\d{2,4}')
_ALNUM_WITH_DIGIT_RE = re.compile(r'(?<![A-Za-z0-9])(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{4,}(?![A-Za-z0-9])')
_TOKEN_AFTER_SEP_RE = re.compile(r'([：:是为][ \t\u00a0\u3000]*)(?<![A-Za-z0-9])[A-Za-z]{5,16}(?![A-Za-z0-9])')
_DIGIT_RUN_RE = re.compile(r'\d{3,}')


def _code_kind(code: str) -> str:
    if code.isdigit():
        return "digits"
    if code.isalpha():
        return "alpha"
    return "alnum"


def mask_sensitive_text(text: str, code: str | None = None) -> str:
    """脱敏通知文本，保留模板结构以便排查新格式与截断"""
    masked = text
    if code:
        masked = re.sub(rf'(?<![A-Za-z0-9]){re.escape(code)}(?![A-Za-z0-9])', f'<CODE:{len(code)}>', masked)
    masked = _URL_RE.sub('<URL>', masked)
    masked = _EMAIL_RE.sub('<EMAIL>', masked)
    masked = _MASKED_PHONE_RE.sub('<PHONE>', masked)
    masked = _ALNUM_WITH_DIGIT_RE.sub(lambda m: f'<ALNUM:{len(m.group(0))}>', masked)
    masked = _TOKEN_AFTER_SEP_RE.sub(lambda m: f'{m.group(1)}<TOK:{len(m.group(0)) - len(m.group(1))}>', masked)
    masked = _DIGIT_RUN_RE.sub(lambda m: f'<NUM:{len(m.group(0))}>', masked)
    return masked.replace("\r", " ").replace("\n", "\\n")


def _looks_truncated_qq_email(text: str, app: str) -> bool:
    """检测 QQ 邮件弹窗是否触及 NTQQ 的预览字节上限（主题 ~80B / 正文 ~150B）"""
    if app != "QQ" or "新邮件来自" not in text:
        return False
    parts = text.split("\n", 1)
    if len(parts) < 2:
        return False
    subj_and_header, body = parts[0], parts[1]
    if len(body.encode("utf-8")) >= 145:
        return True
    # 标题元素后接主题行时，若整段包含多个空格分隔，按尾段粗略判定
    tail = subj_and_header.rsplit("> ", 1)[-1]
    return len(tail.encode("utf-8")) >= 78


def _log_event(text: str, app: str, code: str | None, pattern: str | None) -> None:
    if not _LOG_EVENTS:
        return
    if not code and (not text or not _OTP_CANDIDATE_RE.search(text)):
        return
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), _EVENTS_LOG)
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        trunc = 1 if _looks_truncated_qq_email(text, app) else 0
        raw_len = len(text)
        if code:
            sample = mask_sensitive_text(text, code)[:160]
            line = (
                f"{ts} MATCH[{pattern}] kind={_code_kind(code)} len={len(code)} "
                f"raw_len={raw_len} trunc={trunc} app={app!r} sample={sample!r}\n"
            )
        elif raw_len > 350:
            line = f"{ts} CANDIDATE_LONG raw_len={raw_len} trunc={trunc} app={app!r}\n"
        else:
            sample = mask_sensitive_text(text)[:160]
            line = f"{ts} CANDIDATE raw_len={raw_len} trunc={trunc} app={app!r} sample={sample!r}\n"
        with open(path, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


def main() -> int:
    log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "listener_errors.log")
    logging.basicConfig(
        filename=log_path,
        level=logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    config = load_config()

    print("=" * 60)
    print("  [*] Windows Verification Code Extractor v3.0")
    print("  只读监听 wpndatabase.db → 提取验证码 → 复制到剪贴板")
    print("=" * 60)
    print(f"  检查间隔: {CHECK_INTERVAL}s (仅 data_version 变化时读取通知表)")
    print(f"  监听范围: {_format_filter_summary(config)}")
    print("  Sound:    water drop")
    print()

    watcher = WpnDatabaseWatcher()
    try:
        skipped = watcher.seed()
        print(f"[startup] Skipped {skipped} existing notifications")
    except Exception as e:
        print(f"[启动] 读取通知数据库出错（将在运行中重试）: {e}")
        watcher.close()

    print("[OK] Listener started, waiting for verification codes...")
    print("   (code auto-copied to clipboard, just Ctrl+V)")
    print("   Press Ctrl+C to stop")
    print()

    last_code: str | None = None
    last_code_time: float = 0
    last_err_log = 0.0

    try:
        while True:
            try:
                updates = watcher.poll_new()
                if updates:
                    pending_match = None
                    for _nid, app, text in updates:
                        if not is_app_allowed(app, text, config):
                            continue
                        code, pattern = extract_verification_code(text)
                        _log_event(text, app, code, pattern)
                        if code:
                            pending_match = (code, pattern, app, text)

                    if pending_match:
                        code, pattern, app, text = pending_match
                        now = time.time()
                        if code == last_code and now - last_code_time < 3:
                            _dbg(f"SKIP duplicate code len={len(code)}")
                        elif _copy_with_retry(code):
                            last_code = code
                            last_code_time = now

                            _dbg(f"COPIED: len={len(code)} (from: {app}, pattern: {pattern})")
                            play_gentle_chime()

                            ts = datetime.now().strftime('%H:%M:%S')
                            print(f"[{ts}] [OK] Code copied to clipboard: <{len(code)} chars>")
                            print(f"  来源: {app}")
                            print(f"  文本: {mask_sensitive_text(text, code)[:150]}")
                            print()
                            sys.stdout.flush()

                    _dbg(f"updates={len(updates)} known={len(watcher._seen_sigs)}")

                time.sleep(CHECK_INTERVAL)
            except Exception as e:
                dt = datetime.now().strftime('%H:%M:%S')
                print(f"[{dt}] [WARN] Polling error: {e}")
                now = time.time()
                if now - last_err_log >= 30:
                    last_err_log = now
                    logging.warning(f"数据库监听出错: {e}\n{traceback.format_exc()}")
                watcher.close()
                time.sleep(ERROR_BACKOFF)

    except KeyboardInterrupt:
        print("\n[BYE] Listener stopped")
    finally:
        watcher.close()

    return 0


if __name__ == "__main__":
    try:
        parser = argparse.ArgumentParser(description="Windows 通知验证码自动提取器")
        parser.add_argument("--setup", action="store_true", help="交互式选择监听白名单并写入 config.json")
        args = parser.parse_args()
        sys.exit(run_setup() if args.setup else main())
    except Exception as e:
        log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "listener_errors.log")
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now()} [FATAL] {e}\n{traceback.format_exc()}\n")
        raise
