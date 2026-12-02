"""The interop runner must be able to end every child in the wrapper's group."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
with patch.dict(os.environ, RBTC_NODE="test-node"):
    import interop_node


class InteropProcessTest(unittest.TestCase):
    def test_children_share_the_runner_group_and_node_stops_cleanly(self):
        with tempfile.TemporaryDirectory() as datadir, ExitStack() as cleanup:
            groups = []
            children = []
            popen = subprocess.Popen

            def start(args, **kwargs):
                # Each real child waits for EOF. Preserve the group options the
                # wrapper passes so a detached helper is visible to the test.
                kwargs["stdin"] = subprocess.PIPE
                child = popen(["cat"], **kwargs)
                cleanup.enter_context(child)
                children.append(child)
                groups.append(os.getpgid(child.pid))
                return child

            def rpc(method, *params):
                if method == "stop":
                    children[0].stdin.close()
                    return None
                return {"getblockcount": 1, "getbestblockhash": "tip",
                        "getblockheader": {"height": 1, "confirmations": 1}}[method]

            argv = ["interop_node.py", "--network", "regtest", "--peer", "test-peer",
                    "--datadir", datadir, "--stop-at", "tip"]
            with ExitStack() as wrapper_exit:
                wrapper_exit.enter_context(patch.object(sys, "argv", argv))
                wrapper_exit.enter_context(patch.object(subprocess, "Popen", start))
                wrapper_exit.enter_context(patch.object(interop_node, "free_port", return_value=1))
                wrapper_exit.enter_context(patch.object(interop_node.Rpc, "call", side_effect=rpc))
                wrapper_exit.enter_context(patch.object(interop_node.signal, "signal"))
                wrapper_exit.enter_context(patch.object(interop_node.atexit, "register", wrapper_exit.callback))
                with self.assertRaises(SystemExit) as exited:
                    interop_node.main()
            self.assertEqual(exited.exception.code, 0)
            self.assertEqual(children[0].returncode, 0)
            self.assertEqual(set(groups), {os.getpgrp()})


if __name__ == "__main__":
    unittest.main()
