import hashlib
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import unittest


class RestoreTest(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            source = base / 'data'
            (source / 'files').mkdir(parents=True)
            content = secrets.token_bytes(8192)
            (source / 'files' / 'object').write_bytes(content)
            db = sqlite3.connect(source / 'veyra.db')
            for name in ['files', 'submission_files']:
                db.execute(f'CREATE TABLE {name}(stored_name,storage_provider,size,sha256)')
            db.execute('INSERT INTO files VALUES (?,?,?,?)', ('object', 'local', len(content), hashlib.sha256(content).hexdigest()))
            db.commit()
            db.close()
            key = base / 'key'
            key.write_text(secrets.token_hex(32))
            key.chmod(0o600)
            archive = base / 'copy.gpg'

            def run(action, *args, ok=True):
                result = subprocess.run([sys.executable, Path(__file__).with_name('backup.py'), action, archive,
                                         '--key-file', key, *args], capture_output=True)
                self.assertEqual(result.returncode == 0, ok, result.stderr.decode() if ok else 'Unexpected success')

            run('create', '--offline-snapshot', source)
            self.assertNotIn(content, archive.read_bytes())
            run('create', '--offline-snapshot', source, ok=False)
            run('verify')
            run('restore', '--destination', source, ok=False)
            run('restore', '--destination', base / 'new')
            self.assertEqual((base / 'new/files/object').read_bytes(), content)
            original = key.read_bytes()
            key.write_text(secrets.token_hex(32))
            run('verify', ok=False)
            key.write_bytes(original)
            archive.write_bytes(archive.read_bytes()[:-24])
            run('restore', '--destination', base / 'bad', ok=False)
            self.assertFalse((base / 'bad').exists())
            archive = base / 'bad-data.gpg'
            (source / 'files/object').write_bytes(b'damaged')
            run('create', '--offline-snapshot', source, ok=False)
            self.assertFalse(archive.exists())


if __name__ == '__main__':
    unittest.main()
