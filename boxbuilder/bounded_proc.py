"""Size-bounded subprocess capture shared by the CLI wrappers (nakon, vulndb).

``subprocess.run(capture_output=True)`` buffers the child's entire stdout and
stderr in the parent's memory, so a runaway or malicious child can exhaust it.
Here the streams go to temp files (no pipe-buffer deadlock, whatever the
child writes) and are read back with a hard per-stream cap; exceeding the cap
raises OutputLimitExceeded, which the wrappers turn into their own error.
"""
import os
import subprocess
import tempfile

DEFAULT_LIMIT_BYTES = 16 * 1024 * 1024  # 16 MiB per stream


class OutputLimitExceeded(Exception):
    """A child process emitted more than the capture limit on one stream."""

    def __init__(self, stream: str, limit: int):
        super().__init__(
            f"child process emitted more than {limit} bytes on {stream}")
        self.stream = stream
        self.limit = limit


def _read_capped(fp, stream: str, limit: int) -> str:
    fp.seek(0, os.SEEK_END)
    size = fp.tell()
    if size > limit:
        raise OutputLimitExceeded(stream, limit)
    fp.seek(0)
    return fp.read().decode("utf-8", errors="replace")


def run_capped(cmd: list, *, cwd: str = None, input_text: str = None,
               timeout: int = None, limit: int = DEFAULT_LIMIT_BYTES
               ) -> subprocess.CompletedProcess:
    """``subprocess.run`` with size-bounded capture.

    Returns a CompletedProcess whose stdout/stderr are the decoded streams
    (utf-8, undecodable bytes replaced). Raises OutputLimitExceeded when
    either stream exceeds ``limit`` bytes; FileNotFoundError and
    subprocess.TimeoutExpired propagate as with subprocess.run.
    """
    with tempfile.TemporaryFile() as out_fp, tempfile.TemporaryFile() as err_fp:
        kwargs = {"cwd": cwd, "stdout": out_fp, "stderr": err_fp,
                  "timeout": timeout}
        if input_text is not None:
            kwargs["input"] = input_text.encode("utf-8")
        proc = subprocess.run(cmd, **kwargs)
        stdout = _read_capped(out_fp, "stdout", limit)
        stderr = _read_capped(err_fp, "stderr", limit)
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)
