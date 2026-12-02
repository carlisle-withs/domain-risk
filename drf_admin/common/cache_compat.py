from __future__ import unicode_literals

import json
import time

from django.conf import settings
from django.core.cache import caches

try:
    from django_redis import get_redis_connection as django_get_redis_connection
except Exception:  # pragma: no cover
    django_get_redis_connection = None


def _to_bytes(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    return str(value).encode("utf-8")


def _to_text(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


class LocalRedisAdapter(object):
    def __init__(self, alias):
        self.alias = alias
        self.cache = caches[alias]
        self.prefix = "cache-compat:%s:" % alias

    def _key(self, key):
        return "%s%s" % (self.prefix, key)

    def _get_bucket(self, kind):
        bucket = self.cache.get(self._key(kind))
        if isinstance(bucket, dict):
            return bucket
        return {}

    def _set_bucket(self, kind, value):
        self.cache.set(self._key(kind), value, None)

    def exists(self, key):
        return self.cache.get(self._key("value:%s" % key)) is not None or key in self._get_bucket("hashes") or key in self._get_bucket("sets")

    def get(self, key):
        return self.cache.get(self._key("value:%s" % key))

    def set(self, key, value):
        self.cache.set(self._key("value:%s" % key), _to_bytes(value), None)
        return True

    def delete(self, key):
        self.cache.delete(self._key("value:%s" % key))
        hashes = self._get_bucket("hashes")
        if key in hashes:
            del hashes[key]
            self._set_bucket("hashes", hashes)
        sets = self._get_bucket("sets")
        if key in sets:
            del sets[key]
            self._set_bucket("sets", sets)
        return True

    def incr(self, key, amount=1):
        value = self.get(key)
        current = int(_to_text(value) or "0")
        current += amount
        self.set(key, current)
        return current

    def expire(self, key, timeout):
        # LocMem fallback keeps data for the current process lifetime.
        return bool(timeout or key)

    def hmset(self, key, mapping):
        hashes = self._get_bucket("hashes")
        current = hashes.get(key, {})
        for field, value in (mapping or {}).items():
            current[str(field)] = _to_bytes(value)
        hashes[key] = current
        self._set_bucket("hashes", hashes)
        return True

    def hset(self, key, field, value):
        return self.hmset(key, {field: value})

    def hget(self, key, field):
        hashes = self._get_bucket("hashes")
        return hashes.get(key, {}).get(str(field))

    def hexists(self, key, field):
        return self.hget(key, field) is not None

    def hdel(self, key, field):
        hashes = self._get_bucket("hashes")
        current = hashes.get(key, {})
        if str(field) in current:
            del current[str(field)]
            hashes[key] = current
            self._set_bucket("hashes", hashes)
            return 1
        return 0

    def hkeys(self, key):
        hashes = self._get_bucket("hashes")
        return [_to_bytes(item) for item in hashes.get(key, {}).keys()]

    def sadd(self, key, *values):
        sets = self._get_bucket("sets")
        current = set(sets.get(key, []))
        for value in values:
            current.add(_to_text(value))
        sets[key] = sorted(current)
        self._set_bucket("sets", sets)
        return len(values)

    def srem(self, key, *values):
        sets = self._get_bucket("sets")
        current = set(sets.get(key, []))
        for value in values:
            current.discard(_to_text(value))
        sets[key] = sorted(current)
        self._set_bucket("sets", sets)
        return len(values)

    def sismember(self, key, value):
        sets = self._get_bucket("sets")
        return _to_text(value) in set(sets.get(key, []))


def get_cache_connection(alias="default"):
    allow_fallback = bool(getattr(settings, "ALLOW_LOCAL_CACHE_REDIS_FALLBACK", False))
    if django_get_redis_connection is not None:
        try:
            return django_get_redis_connection(alias)
        except Exception:
            if not allow_fallback:
                raise
    elif not allow_fallback:
        raise RuntimeError("django_redis is unavailable")
    return LocalRedisAdapter(alias)
