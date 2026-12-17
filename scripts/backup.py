"""Offline local-data backup. Never writes to an existing restore destination."""
import argparse
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import tarfile
import tempfile


def inventory(root):
    result = {}
    for path in root.rglob('*'):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError('Refusing links or special files in snapshot')
        result[path.relative_to(root)] = (info.st_ino, info.st_size, info.st_mtime_ns)
    if Path('veyra.db') not in result:
        raise ValueError('Missing veyra.db in data snapshot')
    return result


def check(root):
    count = remote = 0
    db = sqlite3.connect((root / 'veyra.db').as_uri() + '?mode=ro', uri=True)
    try:
        db.execute('PRAGMA trusted_schema=OFF')
        if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)] or db.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('SQLite integrity check failed')
        for table in ('files', 'submission_files'):
            for name, provider, size, digest in db.execute(
                    f'SELECT stored_name, storage_provider, size, sha256 FROM {table}'):
                if provider == 's3':
                    remote += 1
                    continue
                if not name or Path(name).name != name or name in ('.', '..'):
                    raise ValueError('Invalid object name')
                folder = {'local': 'files', 'quarantine': 'quarantine'}[provider]
                path = root / folder / name
                with path.open('rb') as stream:
                    if path.stat().st_size != size or hashlib.file_digest(stream, 'sha256').hexdigest() != digest:
                        raise ValueError('Object size or SHA-256 mismatch')
                count += 1
    finally:
        db.close()
    print(f'SQLite OK; {count} local objects verified; {remote} S3 objects NOT included or verified.')


def gpg(home, key):
    return ['gpg', '--no-options', '--homedir', str(home), '--batch', '--quiet', '--no-autostart',
            '--no-symkey-cache', '--pinentry-mode', 'loopback', '--passphrase-fd',
            str(key.fileno()), '--output', '-']


def extract(archive, root, home, key):
    # Do not parse a single tar header before GnuPG confirms integrity.
    key.seek(0)
    with tempfile.TemporaryFile(dir=home) as plain, archive.open('rb') as encrypted:
        run = subprocess.run(gpg(home, key) + ['--status-fd', '2', '--decrypt'],
                             pass_fds=(key.fileno(),), stdin=encrypted, stdout=plain,
                             stderr=subprocess.PIPE, check=True)
        if b'[GNUPG:] GOODMDC' not in run.stderr.splitlines():
            raise ValueError('Missing encrypted archive integrity confirmation')
        plain.seek(0)
        with tarfile.open(fileobj=plain, mode='r:') as tar:
            for item in tar:
                name = Path(item.name)
                if not item.isfile() or name.is_absolute() or '..' in name.parts:
                    raise ValueError('Unsafe archive member')
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(item) as src, path.open('xb') as dest:
                    while block := src.read(1024 * 1024):
                        dest.write(block)
    check(root)


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('action', choices=['create', 'verify', 'restore'])
    cli.add_argument('archive', type=Path)
    cli.add_argument('--key-file', required=True, type=Path)
    cli.add_argument('--offline-snapshot', type=Path)
    cli.add_argument('--destination', type=Path)
    args = cli.parse_args()
    if (args.action == 'create') != bool(args.offline_snapshot) or (args.action == 'restore') != bool(args.destination):
        cli.error('create requires --offline-snapshot; restore requires --destination')
    if args.key_file.is_symlink() or not args.key_file.is_file() or args.key_file.stat().st_mode & 0o077:
        cli.error('Use a private regular key file (0600)')
    if args.archive.is_symlink():
        cli.error('Refusing archive symlink')
    archive = args.archive.resolve()
    target = args.destination.absolute() if args.destination else None
    if target and os.path.lexists(target):
        cli.error('Restore destination must not exist')
    if args.action == 'create':
        source = args.offline_snapshot.resolve(strict=True)
        if archive.exists() or archive.is_relative_to(source) or args.key_file.resolve().is_relative_to(source):
            cli.error('Choose a new archive and keep both archive and key outside the data tree')
        before = inventory(source)
    parent = target.parent if target else archive.parent
    with args.key_file.open('rb', buffering=0) as key, tempfile.TemporaryDirectory(dir=parent) as work:
        if len(key.readline(1024).strip()) not in range(32, 513) or key.read(1):
            cli.error('Use one random, printable key line of 32–512 characters')
        key.seek(0)
        home = Path(work)
        root = home / 'restore'
        root.mkdir()
        if args.action == 'create':
            tmp = home / 'archive.gpg'
            with tmp.open('xb') as out, subprocess.Popen(
                gpg(home, key) + ['--cipher-algo', 'AES256', '--compress-algo', 'none',
                                  '--s2k-mode', '3', '--s2k-count', '65011712',
                                  '--s2k-digest-algo', 'SHA256', '--force-mdc', '--symmetric'],
                pass_fds=(key.fileno(),), stdin=subprocess.PIPE, stdout=out,
            ) as proc:
                with proc.stdin, tarfile.open(fileobj=proc.stdin, mode='w|') as tar:
                    for name in before:
                        tar.add(source / name, arcname=str(name), recursive=False)
                if proc.wait() or before != inventory(source):
                    raise RuntimeError('Encryption failed or snapshot changed')
                out.flush()
                os.fsync(out.fileno())
            extract(tmp, root, home, key)
            os.link(tmp, archive)  # Atomic, no clobber, only after test restore.
        else:
            extract(archive, root, home, key)
            if target:
                target.mkdir(mode=0o700)
                root.rename(target)


if __name__ == '__main__':
    main()
