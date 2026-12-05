# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Roberto Locatelli
"""fetch_sources.py writes each source through a temporary file (05/12/2026, class C25/C26).

Before: the temporary name was fixed (<source>.part), opened with "wb": a link planted at that name was followed and
its target overwritten, and a failed write left <source>.part behind. Now the name is new on every write, opened with
"x", and removed when the write or the rename fails. No network: urlopen is replaced."""
import contextlib
import hashlib
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

import fetch_sources as fs

DATA = b"source bytes"


class TmpNewName(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.fonti = os.path.join(self.d, "fonti")
        self.target = os.path.join(self.fonti, "a.txt")
        for p in (mock.patch.object(fs, "__file__", os.path.join(self.d, "fetch_sources.py")),
                  mock.patch.object(fs, "PINS", [("a.txt", "https://example.invalid/a", hashlib.sha256(DATA).hexdigest())]),
                  mock.patch.object(fs.urllib.request, "urlopen", side_effect=lambda *a, **k: io.BytesIO(DATA))):
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(self.fonti)

    def _main(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return fs.main()

    @unittest.skipIf(os.name == "nt", "a symbolic link needs a privilege on Windows")
    def test_link_at_the_old_fixed_name_is_not_followed(self):
        victim = os.path.join(self.d, "victim")
        with open(victim, "wb") as f:
            f.write(b"untouched")
        os.symlink(victim, self.target + ".part")
        self.assertEqual(self._main(), 0)
        with open(victim, "rb") as f:
            self.assertEqual(f.read(), b"untouched")

    def test_failed_rename_leaves_nothing(self):
        with mock.patch.object(fs.os, "replace", side_effect=OSError("disk")):
            with self.assertRaisesRegex(OSError, "disk"):
                self._main()
        self.assertEqual(os.listdir(self.fonti), [])

    @unittest.skipIf(os.name == "nt", "a symbolic link needs a privilege on Windows")
    def test_link_at_the_drawn_name_is_refused_and_left(self):
        victim2 = os.path.join(self.d, "victim2")
        with open(victim2, "wb") as f:
            f.write(b"untouched")
        drawn = f"{self.target}.{os.getpid()}.00000000.tmp"
        os.symlink(victim2, drawn)
        with mock.patch("os.urandom", return_value=b"\0" * 4), self.assertRaises(FileExistsError):
            self._main()
        self.assertTrue(os.path.islink(drawn))
        with open(victim2, "rb") as f:
            self.assertEqual(f.read(), b"untouched")

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "POSIX permissions, not root")
    def test_refused_open_keeps_its_own_error(self):
        ro = self.fonti
        os.makedirs(ro, exist_ok=True)
        os.chmod(ro, 0o500)
        self.addCleanup(os.chmod, ro, 0o700)
        with self.assertRaises(PermissionError):
            self._main()

    def test_three_writes_take_three_names(self):
        seen, real = [], os.replace

        def spy(src, dst):
            seen.append(src)
            return real(src, dst)
        with mock.patch("os.replace", side_effect=spy):
            for _ in range(3):
                self.assertEqual(self._main(), 0)
                os.remove(self.target)             # main() fetches a source only when its file is missing
        self.assertEqual(len(set(seen)), 3)        # a name that does not change can be taken before us
        for name in seen:                          # <file>.<pid>.<8 hex digits>.tmp
            self.assertRegex(name[len(self.target):], r"\A\.%d\.[0-9a-f]{8}\.tmp\Z" % os.getpid())
        self.assertEqual(os.listdir(self.fonti), [])

    def test_interrupted_rename_leaves_nothing(self):
        with mock.patch("os.replace", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self._main()
        self.assertEqual(os.listdir(self.fonti), [])

    def test_file_at_the_drawn_name_is_refused_and_left(self):      # every system: no link needed
        drawn = f"{self.target}.{os.getpid()}.00000000.tmp"
        with open(drawn, "wb") as f:
            f.write(b"untouched")
        with mock.patch("os.urandom", return_value=b"\0" * 4), self.assertRaises(FileExistsError):
            self._main()
        with open(drawn, "rb") as f:
            self.assertEqual(f.read(), b"untouched")

    def test_refused_exclusive_open_keeps_its_own_error(self):      # every system: no permission bits needed
        real = open

        def refuse(name, mode="r", *a, **k):
            if "x" in mode:
                raise PermissionError(13, "refused", name)
            return real(name, mode, *a, **k)
        with mock.patch("builtins.open", side_effect=refuse), self.assertRaises(PermissionError):
            self._main()


if __name__ == "__main__":
    unittest.main()
