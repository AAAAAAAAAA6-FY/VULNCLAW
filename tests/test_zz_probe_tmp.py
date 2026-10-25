import asyncio, os, sys, time
import pytest


@pytest.mark.asyncio
async def test_a():
    """Does pytest capture break asyncio subprocess after loop close?"""
    import subprocess
    # spawn via asyncio (asyncio subprocess uses the loop executor)
    p = await asyncio.create_subprocess_exec(
        sys.executable, "-c", "import time;time.sleep(3600)",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    print("spawned", p.pid, flush=True)
    p.kill()
    await p.wait()


@pytest.mark.asyncio
async def test_b():
    """Second test: does subprocess.Popen still work?"""
    import subprocess
    try:
        p = subprocess.Popen([sys.executable, "-c", "print(1)"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        print("Popen OK rc=", p.wait(), flush=True)
    except BaseException as e:
        print("Popen FAIL:", repr(e), flush=True)
