"""Bounded store for answered question lists.

Keys are the question a caller asked, narrowed to the rows it may read.  The
store is read-mostly: a resident answer is handed back together with a fresh
copy, so a caller that edits the rows it was given never changes what the next
caller reads.

Eviction is least-recently-used and never random: with the same questions in
the same order, the same rows stay resident and the same answers come back.
"""

from __future__ import annotations

from collections import OrderedDict


class Cache:
    """A small key/value store with a resident cap and a hit/miss tally."""

    def __init__(self, capacity=5):
        self.capacity = max(0, int(capacity))
        self._data = OrderedDict()
        self.hits = 0
        self.misses = 0

    def borrow(self, key):
        if key in self._data:
            self.hits += 1
            self._data.move_to_end(key)
            return [dict(row) for row in self._data[key]]
        self.misses += 1
        return None

    def deposit(self, key, rows):
        if self.capacity <= 0:
            return
        stored = [dict(row) for row in rows]
        if key in self._data:
            self._data[key] = stored
            self._data.move_to_end(key)
            return
        if len(self._data) >= self.capacity:
            self._data.popitem(last=False)
        self._data[key] = stored

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return list(self._data)
