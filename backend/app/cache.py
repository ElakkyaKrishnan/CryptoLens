import hashlib
import json
import time
from pathlib import Path

CACHE_DIR = Path(__file__).resolve().parent.parent / 'cache'
CACHE_DIR.mkdir(exist_ok=True)


def _path(key):
    name = hashlib.sha256(key.encode('utf-8')).hexdigest()[:40]
    return CACHE_DIR / (name + '.json')


def cache_get(key, max_age_seconds):
    try:
        payload = json.loads(_path(key).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    if time.time() - payload.get('saved_at', 0) > max_age_seconds:
        return None
    return payload.get('data')


def cache_set(key, data):
    try:
        text = json.dumps({'saved_at': time.time(), 'data': data})
        _path(key).write_text(text, encoding='utf-8')
    except (OSError, TypeError, ValueError):
        pass