import io
import os
import zipfile

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_FILES = 500
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 50 * 1024 * 1024

SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build', '__macosx'}
SKIP_FILES = {'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'composer.lock', 'poetry.lock'}


def _clean(name):
    # Normalizes a path and refuses anything that tries to climb out of the upload
    parts = [part for part in name.replace(chr(92), '/').split('/') if part not in ('', '.')]
    if not parts or '..' in parts:
        return None
    return '/'.join(parts)


def _skip_reason(path):
    parts = path.lower().split('/')
    if any(part in SKIP_DIRS for part in parts[:-1]):
        return 'in an ignored folder'
    if parts[-1] in SKIP_FILES or parts[-1].endswith('.min.js'):
        return 'generated or lock file'
    return None


def read_upload(filename, data):
    # Returns (files, skipped). files is a list of (path, bytes). Nothing is written to disk.
    files = []
    skipped = []
    total = 0

    def skip(path, reason):
        if len(skipped) < 50:
            skipped.append({'path': path[:200], 'reason': reason})

    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                path = _clean(info.filename)
                if path is None:
                    skip(info.filename, 'unsafe path')
                    continue
                reason = _skip_reason(path)
                if reason:
                    skip(path, reason)
                    continue
                if len(files) >= MAX_FILES:
                    skip(path, 'file limit reached')
                    continue
                try:
                    with archive.open(info) as handle:
                        content = handle.read(MAX_FILE_BYTES + 1)
                except (RuntimeError, NotImplementedError, zipfile.BadZipFile):
                    skip(path, 'could not be read (encrypted or damaged)')
                    continue
                if len(content) > MAX_FILE_BYTES:
                    skip(path, 'file too large')
                    continue
                total += len(content)
                if total > MAX_TOTAL_BYTES:
                    skip(path, 'total size limit reached')
                    break
                files.append((path, content))
    else:
        path = _clean(os.path.basename(filename.replace(chr(92), '/'))) or 'upload'
        if len(data) > MAX_FILE_BYTES:
            skip(path, 'file too large')
        else:
            files.append((path, data))
    return files, skipped