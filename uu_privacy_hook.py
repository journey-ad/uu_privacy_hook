#!/usr/bin/env python3
"""UU 远程桌面被控端黑屏防护纯黑运行期内存补丁工具"""

from __future__ import annotations

import argparse
import os
import platform
import plistlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

LABEL = "com.uu-privacy-hook.daemon"
DEFAULT_APP = "/Applications/UURemote.app"
OFFICIAL_TEAM = "PU9BNSBJW7"
INSTALL_DIR = Path("/Library/Application Support/uu-privacy-hook")
INSTALLED_SCRIPT = INSTALL_DIR / "uu_privacy_hook.py"
LOG_FILE = Path("/var/log/uu-privacy-hook.log")
ARM64_NOP = 0xD503201F
POLL_INTERVAL = 2.0
MAX_RETRIES = 3

INSTR_RE = re.compile(r"^([0-9a-f]{16})\t(.*)$")
SEL_RE = re.compile(r"Objc selector ref: (\S+)")
VMADDR_RE = re.compile(r"\bvmaddr\s+(0x[0-9a-fA-F]+)")

LLDB_SCRIPT = """
import struct
import lldb

target = lldb.debugger.GetSelectedTarget()
process = target.GetProcess()
module = target.GetModuleAtIndex(0)
base = module.GetObjectFileHeaderAddress().GetLoadAddress(target)
if base == lldb.LLDB_INVALID_ADDRESS:
    print("HOOK_ERR:invalid_base")
else:
    tgt = base + __OFFSET__
    err = lldb.SBError()
    raw = process.ReadMemory(tgt, 4, err)
    if err.Fail() or len(raw) != 4:
        print("HOOK_ERR:read:" + (err.GetCString() or "failed"))
    else:
        word = struct.unpack("<I", raw)[0]
        if word == 0xD503201F:
            print(f"HOOK_ALREADY:0x{tgt:x}")
        elif (word >> 26) not in (0x25, 0x05):
            print(f"HOOK_ERR:unexpected:0x{word:08x}@0x{tgt:x}")
        else:
            werr = lldb.SBError()
            written = process.WriteMemory(tgt, b"\\x1f\\x20\\x03\\xd5", werr)
            if werr.Fail() or written != 4:
                print("HOOK_ERR:write:" + (werr.GetCString() or "failed"))
            else:
                rerr = lldb.SBError()
                chk_raw = process.ReadMemory(tgt, 4, rerr)
                if rerr.Fail() or len(chk_raw) != 4:
                    print("HOOK_ERR:verify:" + (rerr.GetCString() or "failed"))
                else:
                    chk = struct.unpack("<I", chk_raw)[0]
                    if chk != 0xD503201F:
                        print(f"HOOK_ERR:verify_mismatch:0x{chk:08x}@0x{tgt:x}")
                    else:
                        print(f"HOOK_OK:0x{tgt:x}:0x{word:08x}->0x{chk:08x}")
""".strip()


def get_app_and_helper() -> tuple[Path, Path]:
    app = Path(os.environ.get("UU_APP", DEFAULT_APP))
    return app, app / "Contents/Helpers/UURemoteServer"


APP, HELPER = get_app_and_helper()


def log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"{ts} {msg}", flush=True)


def find_tool(name: str) -> str:
    sys_path = f"/usr/bin/{name}"
    if os.access(sys_path, os.X_OK):
        return sys_path
    found = shutil.which(name)
    if found:
        return found
    raise RuntimeError(f"缺少系统工具 {name}")


def read_text_vmaddr(helper: Path) -> int:
    otool = find_tool("otool")
    proc = subprocess.run(
        [otool, "-l", "-arch", "arm64", str(helper)],
        capture_output=True,
        text=True,
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"读取段表失败：{proc.stderr.strip() or proc.returncode}")

    in_text = False
    for line in proc.stdout.splitlines():
        if "segname __TEXT" in line:
            in_text = True
            continue
        if in_text:
            match = VMADDR_RE.search(line)
            if match:
                return int(match.group(1), 16)
            if "segname " in line:
                break
    raise RuntimeError("未找到 __TEXT 段的 vmaddr")


def locate_offset(helper: Path) -> int:
    """定位 buildOverlayWindows 内 NSImageView 的 addSubview: 对应 bl 指令偏移"""
    otool = find_tool("otool")
    proc = subprocess.run(
        [otool, "-arch", "arm64", "-tvV", str(helper)],
        capture_output=True,
        text=True,
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"反汇编失败：{proc.stderr.strip() or proc.returncode}")

    instr: list[tuple[int, str]] = []
    for line in proc.stdout.splitlines():
        match = INSTR_RE.match(line)
        if match:
            instr.append((int(match.group(1), 16), match.group(2)))

    cands: list[int] = []
    for idx, (_, text) in enumerate(instr):
        sel_match = SEL_RE.search(text)
        if not sel_match or sel_match.group(1) != "addSubview:":
            continue
        lookback_start = max(0, idx - 120)
        has_black_color = any(
            (m := SEL_RE.search(instr[j][1])) and m.group(1) == "blackColor"
            for j in range(idx - 1, lookback_start - 1, -1)
        )
        if not has_black_color:
            continue
        for j in range(idx + 1, min(len(instr), idx + 5)):
            next_addr, next_text = instr[j]
            if next_text.startswith(("bl ", "bl\t")):
                cands.append(next_addr)
                break
            if SEL_RE.search(next_text):
                break

    uniq = sorted(set(cands))
    if len(uniq) != 1:
        if uniq:
            addrs = ", ".join(hex(a) for a in uniq)
            raise RuntimeError(f"命中多个候选地址：{addrs}")
        raise RuntimeError("未定位到目标 bl 指令")

    vmaddr = read_text_vmaddr(helper)
    offset = uniq[0] - vmaddr
    if offset <= 0:
        raise RuntimeError(f"偏移计算异常：va={hex(uniq[0])}, vmaddr={hex(vmaddr)}")
    return offset


def patch_pid(pid: int, offset: int) -> tuple[bool, str]:
    """附加到目标进程并在内存写入 NOP 后回读校验"""
    lldb = find_tool("lldb")
    code = LLDB_SCRIPT.replace("__OFFSET__", str(offset))
    cmd = [
        lldb,
        "-b",
        "-p",
        str(pid),
        "-o",
        f"script exec({repr(code)})",
        "-o",
        "detach",
        "-o",
        "quit",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=15)
    except subprocess.TimeoutExpired:
        return False, "lldb 执行超时"

    output = "\n".join(filter(None, [proc.stdout, proc.stderr]))
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith(("HOOK_OK:", "HOOK_ALREADY:")):
            return True, stripped
        if stripped.startswith("HOOK_ERR:"):
            return False, stripped

    tail = output.strip().splitlines()[-1] if output.strip() else f"returncode={proc.returncode}"
    return False, f"lldb 未返回结果：{tail}"


def find_helper_pid(helper: Path) -> int | None:
    pgrep = find_tool("pgrep")
    proc = subprocess.run(
        [pgrep, "-f", str(helper)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        text = line.strip()
        if text.isdigit():
            return int(text)
    return None


def run_daemon(helper: Path) -> None:
    running = True

    def handle_signal(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    log(f"守护进程启动 目标={helper}")
    patched_pid: int | None = None
    failed_pid: int | None = None
    fail_count = 0
    cached_mtime: float | None = None
    cached_off: int | None = None

    while running:
        pid = find_helper_pid(helper)
        if pid is None:
            patched_pid = None
            failed_pid = None
            fail_count = 0
            time.sleep(POLL_INTERVAL)
            continue

        if pid != failed_pid:
            failed_pid = pid
            fail_count = 0

        if pid != patched_pid and fail_count < MAX_RETRIES:
            try:
                mtime = helper.stat().st_mtime
                if cached_off is None or mtime != cached_mtime:
                    cached_off = locate_offset(helper)
                    cached_mtime = mtime
                    log(f"已定位偏移 off={hex(cached_off)}")
                ok, detail = patch_pid(pid, cached_off)
            except Exception as exc:
                ok, detail = False, str(exc)

            if ok:
                patched_pid = pid
                fail_count = 0
                log(f"已应用内存补丁 pid={pid} {detail}")
            else:
                fail_count += 1
                log(f"内存补丁失败 pid={pid} 次数={fail_count}/{MAX_RETRIES} 原因={detail}")

        time.sleep(POLL_INTERVAL)

    log("守护进程退出")


def check_env(app: Path, helper: Path) -> None:
    if platform.machine() != "arm64":
        sys.exit(f"仅支持 Apple Silicon Mac，当前架构为 {platform.machine()}")

    clt = subprocess.run(["xcode-select", "-p"], capture_output=True, text=True)
    if clt.returncode != 0:
        sys.exit("未检测到 Xcode Command Line Tools，请先运行：xcode-select --install")

    for tool in ("lldb", "otool", "codesign"):
        try:
            find_tool(tool)
        except RuntimeError as exc:
            sys.exit(f"{exc}，请先运行：xcode-select --install")

    if not helper.is_file():
        sys.exit(f"未找到 UURemote 辅助程序：{helper}")

    cs = subprocess.run(
        ["codesign", "-dv", str(app)],
        capture_output=True,
        text=True,
        errors="replace",
    )
    team = ""
    for line in (cs.stdout + "\n" + cs.stderr).splitlines():
        if line.startswith("TeamIdentifier="):
            team = line.split("=", 1)[1].strip()
            break
    if team != OFFICIAL_TEAM:
        print(f"警告：UURemote 当前签名 TeamIdentifier={team or '空'}，官方签名为 {OFFICIAL_TEAM}")
        print("      内存补丁仍可生效；若遇到联网或系统权限异常，请从官网重装原版")

    csr = subprocess.run(["csrutil", "status"], capture_output=True, text=True, errors="replace")
    if "status: disabled" not in csr.stdout:
        print("警告：系统完整性保护 SIP 未关闭，lldb 附加到受保护进程会被系统拒绝")
        print("      请先进入恢复模式执行 csrutil disable 后再使用")


def python_executable_for_daemon() -> str:
    if os.access("/usr/bin/python3", os.X_OK):
        return "/usr/bin/python3"
    return sys.executable


def build_plist_bytes(python_bin: str, script_path: Path, custom_app: str | None) -> bytes:
    payload: dict[str, object] = {
        "Label": LABEL,
        "ProgramArguments": [python_bin, str(script_path), "daemon"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": str(LOG_FILE),
        "StandardErrorPath": str(LOG_FILE),
    }
    if custom_app:
        payload["EnvironmentVariables"] = {"UU_APP": custom_app}
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=False)


def elevate_and_run(subcmd: str, src_script: Path, custom_app: str | None) -> None:
    """通过系统管理员授权弹窗重新以 root 身份执行当前脚本"""
    python_bin = python_executable_for_daemon()
    parts = [shlex.quote(python_bin), shlex.quote(str(src_script)), shlex.quote(subcmd)]
    if subcmd == "install":
        parts.extend(["--source", shlex.quote(str(src_script))])
    cmd_str = " ".join(parts)
    if custom_app:
        cmd_str = f"UU_APP={shlex.quote(custom_app)} {cmd_str}"

    osa = [
        "osascript",
        "-e",
        "on run argv",
        "-e",
        "do shell script (item 1 of argv) with administrator privileges",
        "-e",
        "end run",
        "--",
        cmd_str,
    ]
    proc = subprocess.run(osa, text=True)
    sys.exit(proc.returncode)


def unload_label(label: str) -> None:
    subprocess.run(
        ["launchctl", "bootout", f"system/{label}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def install(src_script: Path) -> None:
    app, helper = get_app_and_helper()
    custom_app = os.environ.get("UU_APP")
    if custom_app == DEFAULT_APP:
        custom_app = None

    if os.geteuid() != 0:
        print("== 检查环境 ==")
        check_env(app, helper)
        print("== 安装并启动守护进程（需要管理员权限）==")
        elevate_and_run("install", src_script, custom_app)
        return

    check_env(app, helper)

    INSTALL_DIR.mkdir(parents=True, exist_ok=True)
    os.chown(INSTALL_DIR, 0, 0)
    os.chmod(INSTALL_DIR, 0o755)

    shutil.copy2(src_script, INSTALLED_SCRIPT)
    os.chown(INSTALLED_SCRIPT, 0, 0)
    os.chmod(INSTALLED_SCRIPT, 0o755)

    plist_path = Path(f"/Library/LaunchDaemons/{LABEL}.plist")
    plist_path.write_bytes(build_plist_bytes(python_executable_for_daemon(), INSTALLED_SCRIPT, custom_app))
    os.chown(plist_path, 0, 0)
    os.chmod(plist_path, 0o644)

    unload_label(LABEL)
    subprocess.run(["launchctl", "bootstrap", "system", str(plist_path)], check=True)
    time.sleep(3)

    print("--- 守护状态 ---")
    st = subprocess.run(["launchctl", "print", f"system/{LABEL}"], capture_output=True, text=True)
    for line in st.stdout.splitlines():
        if "state =" in line or "pid =" in line:
            print(line.strip())

    print("--- 运行日志 ---")
    if LOG_FILE.is_file():
        lines = LOG_FILE.read_text(errors="replace").splitlines()
        for line in lines[-5:]:
            print(line)

    print("== 安装完成 ==")
    print(f"守护已常驻，实时日志：tail -f {LOG_FILE}")


def uninstall() -> None:
    if os.geteuid() != 0:
        print("== 卸载守护进程（需要管理员权限）==")
        elevate_and_run("uninstall", Path(__file__).resolve(), None)
        return

    unload_label(LABEL)
    plist_path = Path(f"/Library/LaunchDaemons/{LABEL}.plist")
    if plist_path.exists():
        plist_path.unlink()

    if INSTALL_DIR.exists():
        shutil.rmtree(INSTALL_DIR)

    print("== 卸载完成 ==")
    print("守护进程已移除，之后启动的 UURemoteServer 恢复原生黑屏防护画面")
    print("如需立即恢复当前运行中的进程，请重启 UURemote 或终止 UURemoteServer")


def main() -> None:
    parser = argparse.ArgumentParser(description="UU 远程桌面被控端黑屏防护纯黑运行期内存补丁工具")
    sub = parser.add_subparsers(dest="command", required=True)

    p_install = sub.add_parser("install", help="安装并启动系统级守护进程")
    p_install.add_argument("--source", type=Path, help=argparse.SUPPRESS)
    sub.add_parser("uninstall", help="卸载守护进程并清理配置")
    sub.add_parser("daemon", help="运行守护循环（由 launchd 调用）")

    args = parser.parse_args()
    if args.command == "install":
        src = args.source.resolve() if args.source else Path(__file__).resolve()
        install(src)
    elif args.command == "uninstall":
        uninstall()
    elif args.command == "daemon":
        _, helper = get_app_and_helper()
        run_daemon(helper)


if __name__ == "__main__":
    main()
