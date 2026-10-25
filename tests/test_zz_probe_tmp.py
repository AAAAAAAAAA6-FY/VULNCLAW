import asyncio, os, sys
import pytest


@pytest.mark.asyncio
async def test_a_sandbox_local_cancel():
    from vulnclaw.core.tool_registry import _sandbox_local
    t = asyncio.ensure_future(_sandbox_local(
        [sys.executable, "-c", "import time;time.sleep(3600)"], 120, None))
    await asyncio.sleep(1.0)
    t.cancel()
    try:
        await t
    except BaseException as e:
        print("raised:", repr(e), flush=True)


@pytest.mark.asyncio
async def test_b_sandbox_local_again():
    from vulnclaw.core.tool_registry import _sandbox_local
    t = asyncio.ensure_future(_sandbox_local(
        [sys.executable, "-c", "import time;time.sleep(3600)"], 120, None))
    await asyncio.sleep(1.0)
    t.cancel()
    try:
        await t
    except BaseException as e:
        print("raised b:", repr(e), flush=True)
