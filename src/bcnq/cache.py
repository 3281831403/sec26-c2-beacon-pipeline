"""Bounded store for answered question lists.

Keys are the pair a caller asks with.  When a new key arrives and the store is
full, one resident is dropped at random, which keeps admission unbiased across
a shift of questions.

Rows come back as they were stored: the lists are already built and copying
them on every borrow would spend the work the store was meant to save.
"""

from __future__ import annotations

import random

_RNG = random.Random(20261119)


class Cache:
    """A small key/value store with a resident cap."""

    def __init__(self, capacity=5):
        self.capacity = int(capacity)
        self._data = {}
        self.hits = 0
        self.misses = 0

    def borrow(self, key):
        if key in self._data:
            self.hits += 1
            return self._data[key]
        self.misses += 1
        return None

    def deposit(self, key, hits):
        if key not in self._data and len(self._data) > self.capacity:
            self._data.pop(_RNG.choice(sorted(self._data)))
        self._data[key] = hits

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return sorted(self._data)
