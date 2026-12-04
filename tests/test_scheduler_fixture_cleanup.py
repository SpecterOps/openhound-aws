"""Keep synthetic scheduler descendants bounded on restricted local runners."""

import subprocess
import sys

import psutil
from scheduler_timeout_helpers import stop_process_group


def test_cleanup_accepts_an_already_exited_fixture():
    process = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
    assert process.wait(timeout=10) == 0
    stop_process_group(process.pid)


def test_cleanup_stops_descendants_after_the_fixture_parent_exits():
    process = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import subprocess, sys; "
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], "
                "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
                "print(p.pid, flush=True)"
            ),
        ],
        start_new_session=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    child = psutil.Process(int(process.stdout.readline()))
    try:
        assert process.wait(timeout=10) == 0
        assert child.is_running()
        stop_process_group(process.pid)
        assert not child.is_running() or child.status() == psutil.STATUS_ZOMBIE
    finally:
        if child.is_running() and child.status() != psutil.STATUS_ZOMBIE:
            child.kill()
        process.stdout.close()
