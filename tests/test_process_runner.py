import asyncio
import sys
import unittest
from backend.app.process_runner import run_bounded, CommandTimeout, CommandOutputLimit

class ProcessRunnerTests(unittest.IsolatedAsyncioTestCase):
    async def test_runs_argument_array_without_shell(self):
        result = await run_bounded([sys.executable, '-c', 'print("sentinel-ok")'], timeout=3)
        self.assertIn('sentinel-ok', result.output)
        self.assertEqual(result.returncode, 0)

    async def test_output_limit_terminates_process(self):
        with self.assertRaises(CommandOutputLimit):
            await run_bounded([sys.executable, '-c', 'print("x" * 10000)'], timeout=3, max_output_bytes=1024)

    async def test_timeout_terminates_process(self):
        with self.assertRaises(CommandTimeout):
            await run_bounded([sys.executable, '-c', 'import time; time.sleep(5)'], timeout=0.1)

    async def test_rejects_null_argument(self):
        with self.assertRaises(ValueError):
            await run_bounded([sys.executable, '-c', 'print(1)\x00'], timeout=3)

    async def test_cancellation_terminates_process(self):
        task = asyncio.create_task(run_bounded([sys.executable, '-c', 'import time; time.sleep(5)'], timeout=10))
        await asyncio.sleep(0.1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task


    async def test_timeout_kills_descendant_process_group(self):
        import tempfile, os, time
        with tempfile.TemporaryDirectory() as d:
            pidfile=os.path.join(d,'child.pid')
            code=("import subprocess,sys,time; "
                  f"p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); open({pidfile!r},'w').write(str(p.pid)); "
                  "time.sleep(30)")
            with self.assertRaises(CommandTimeout):
                await run_bounded([sys.executable,'-c',code],timeout=2,max_output_bytes=4096)
            child_pid=int(__import__('pathlib').Path(pidfile).read_text())
            deadline=time.time()+2
            alive=True
            while time.time()<deadline:
                try:
                    state=__import__('pathlib').Path(f'/proc/{child_pid}/stat').read_text().split()[2]
                    alive=state!='Z'
                except FileNotFoundError:
                    alive=False
                if not alive: break
                await asyncio.sleep(0.05)
            self.assertFalse(alive,'descendant process survived timeout cancellation')

if __name__ == '__main__': unittest.main()
