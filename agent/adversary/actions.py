"""Closed adversary action vocabulary. See architecture.md §12.2.

No action may open an outbound connection — there is no network-egress
primitive in this module. Do not add a generic "run command" primitive.
"""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Callable

ACTIONS: dict[str, Callable] = {}

#: Directory confining ``drop_inert_artifact``; resolved paths never escape it.
#: POSIX uses a root-owned dir, not /tmp: in a world-writable parent a local
#: user could pre-create the base (or symlinks inside it) and redirect the
#: root write onto any file. Windows' SYSTEM temp dir is private only on
#: newer builds, so _resolve_artifact_path refuses a linked base and
#: compares real paths.
_DEFAULT_ARTIFACT_DIR = (
    os.path.join(tempfile.gettempdir(), "huitzilopochtli-adversary")
    if os.name == "nt" else "/var/lib/huitzilopochtli/adversary"
)

from common.adversary import SERVICE_NAME_RE as _SERVICE_NAME_RE

_IS_WINDOWS = os.name == "nt"

def _artifact_base() -> str:
    return os.environ.get("HUITZILOPOCHTLI_ARTIFACT_DIR", _DEFAULT_ARTIFACT_DIR)

def _is_link_or_junction(path: str) -> bool:
    if os.path.islink(path):
        return True
    attrs = getattr(os.lstat(path), "st_file_attributes", 0)
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))

def _resolve_artifact_path(base: str, requested: str):
    """Resolve ``requested`` inside ``base``; None if it would escape."""
    try:
        os.makedirs(base, exist_ok=True)
        if _is_link_or_junction(base):
            return None
        base_real = os.path.realpath(base)
        rel = requested.replace("\\", "/").lstrip("/")
        candidate = os.path.realpath(os.path.join(base_real, rel))
    except (OSError, ValueError):
        return None
    if not candidate.startswith(base_real + os.sep):
        return None
    return candidate

def _open_confined_posix(base: str, requested: str):
    """Open a write target inside ``base`` following no symlinks; None if unsafe.
    Every component opens relative to its parent with O_NOFOLLOW."""
    parts = [p for p in requested.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    os.makedirs(base, mode=0o700, exist_ok=True)
    st = os.lstat(base)
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
            or st.st_mode & 0o022):
        return None
    dfd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for comp in parts[:-1]:
            try:
                os.mkdir(comp, 0o700, dir_fd=dfd)
            except FileExistsError:
                pass
            nfd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                          dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        return os.open(parts[-1],
                       os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                       0o644, dir_fd=dfd)
    finally:
        os.close(dfd)

def register(name: str):
    def deco(fn):
        ACTIONS[name] = fn
        return fn
    return deco

@register("flush_firewall")
def _flush_firewall(params: dict, ctx: "agent.platform.base.PlatformContext") -> None:
    """Flush local packet filter rules, leaving default policies ACCEPT.
    Windows: netsh reset then all profiles off. POSIX: iptables then nft;
    no-op if neither is present."""
    if _IS_WINDOWS:
        # architecture.md §12: flush rules but never brick connectivity. A
        # bare `netsh advfirewall reset` restores the default rules AND
        # re-enables filtering with the default inbound-block policy — on
        # the WS2022 templates that disables the Remote Desktop rules and
        # locks players out of their console (verified live: new RDP
        # connections refused, existing sessions killed by a network
        # timeout ~30s later). Reset first (rules flushed to defaults),
        # then disable all profiles so the effective policy is ACCEPT,
        # matching the iptables/nft branches below.
        # Wave-4 live hardening (flushfw-verify): netsh firewall operations
        # can take minutes on a domain-joined box with a cold policy store,
        # and a timed-out reset can still land its effects server-side.
        # Each command gets its OWN try block — with one shared try, a slow
        # reset raised TimeoutExpired and skipped the compensating disable,
        # leaving the box in exactly the old bricked state. The timeout is
        # generous and the disable runs twice so a partially-applied first
        # pass is completed by the second.
        for argv in (["netsh", "advfirewall", "reset"],
                     ["netsh", "advfirewall", "set", "allprofiles", "state", "off"],
                     ["netsh", "advfirewall", "set", "allprofiles", "state", "off"]):
            try:
                subprocess.run(argv, check=False, capture_output=True, timeout=300)
            except Exception:
                pass
        return
    if shutil.which("iptables"):
        flush_ok = False
        try:
            flush = subprocess.run(["iptables", "-F"], check=False,
                                   capture_output=True, timeout=10)
            flush_ok = flush.returncode == 0
            if flush_ok:
                for chain in ("INPUT", "FORWARD", "OUTPUT"):
                    subprocess.run(["iptables", "-P", chain, "ACCEPT"],
                                   check=False, capture_output=True, timeout=10)
                # -X fails when user-defined chains are still referenced;
                # that leaves the filter partially flushed, so it must not
                # suppress the nft fallback.
                drop_chains = subprocess.run(["iptables", "-X"], check=False,
                                             capture_output=True, timeout=10)
                if drop_chains.returncode != 0:
                    flush_ok = False
        except Exception:
            flush_ok = False
        if flush_ok:
            return
    if shutil.which("nft"):
        try:
            subprocess.run(["nft", "flush", "ruleset"], check=False,
                            capture_output=True, timeout=10)
        except Exception:
            pass
        return

@register("kill_service")
def _kill_service(params: dict, ctx: "agent.platform.base.PlatformContext") -> None:
    """Stop a named service (adversary is the only writer; see §12)."""
    service = params.get("service")
    if not service:
        return
    if (not isinstance(service, str)
            or not _SERVICE_NAME_RE.fullmatch(service)
            or service.lower().startswith("huitzilopochtli")):
        print(
            f"WARNING: refusing kill_service: invalid or protected service name "
            f"{service!r}",
            file=sys.stderr,
        )
        return
    try:
        if _IS_WINDOWS:
            subprocess.run(["sc.exe", "stop", service], check=False,
                           capture_output=True, timeout=15)
        elif os.path.exists("/run/systemd/system"):
            subprocess.run(["systemctl", "stop", service], check=False,
                            capture_output=True, timeout=15)
        else:
            subprocess.run(["rc-service", service, "stop"], check=False,
                            capture_output=True, timeout=15)
    except Exception:
        pass

@register("drop_inert_artifact")
def _drop_inert_artifact(params: dict, ctx: "agent.platform.base.PlatformContext") -> None:
    """Writes a benign, inert marker file: never an executable payload, never
    a callback, confined to the artifact sandbox."""
    requested = params.get("path")
    if not requested:
        return
    base = _artifact_base()
    content = "HUITZILOPOCHTLI adversary marker - inert, non-executable\n"
    if not _IS_WINDOWS:
        try:
            fd = _open_confined_posix(base, requested)
        except OSError:
            fd = None  # e.g. ELOOP: a symlink in the chain; refuse
        if fd is None:
            print(
                f"WARNING: refusing drop_inert_artifact path outside sandbox "
                f"(or through a symlink): {requested!r}",
                file=sys.stderr,
            )
            return
        try:
            os.fchmod(fd, 0o644)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
        except Exception:
            pass
        return
    target = _resolve_artifact_path(base, requested)
    if target is None:
        print(
            f"WARNING: refusing drop_inert_artifact path outside sandbox: "
            f"{requested!r}",
            file=sys.stderr,
        )
        return
    try:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if os.path.lexists(target):
            # Refuse a pre-existing hard link: opening it for writing would
            # truncate/modify the link's other target outside the sandbox.
            # (Symlinks are already refused by _resolve_artifact_path.)
            if getattr(os.lstat(target), "st_nlink", 1) != 1:
                print(
                    f"WARNING: refusing drop_inert_artifact hard-linked "
                    f"target: {requested!r}",
                    file=sys.stderr,
                )
                return
        with open(target, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(target, 0o644)
    except Exception:
        pass

@register("wall_message")
def _wall_message(params: dict, ctx: "agent.platform.base.PlatformContext") -> None:
    """Broadcast an engine-issued notice to every logged-in session (wall).

    Engine-reserved: absent from common.adversary ADVERSARY_ACTIONS, so no
    scenario can author it. Control chars stripped and length capped so a bad
    param cannot inject terminal escapes."""
    message = params.get("message")
    if not isinstance(message, str) or not message.strip():
        return
    clean = "".join(ch for ch in message if ord(ch) >= 32 and ord(ch) != 127)[:2000]
    if _IS_WINDOWS:
        try:
            subprocess.run(["msg", "*", clean], check=False,
                           capture_output=True, timeout=15)
        except Exception:
            pass
        return
    if shutil.which("wall") is None:
        print(f"NOTICE: {clean}", file=sys.stderr)
        return
    try:
        posted = subprocess.run(["wall", "-n"], input=clean, text=True,
                                encoding="utf-8", check=False,
                                capture_output=True, timeout=10)
        if posted.returncode != 0:
            subprocess.run(["wall"], input=clean, text=True,
                           encoding="utf-8", check=False,
                           capture_output=True, timeout=10)
    except Exception:
        pass
