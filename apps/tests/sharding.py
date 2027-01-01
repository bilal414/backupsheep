"""Split the test suite over several CI machines.

TEST_SHARD="2/4" runs the second of four parts. Every test is in exactly one part.
"""

import os
import zlib

from django.test import SimpleTestCase
from django.test.runner import DiscoverRunner
from django.test.utils import iter_test_cases


def select_shard(tests, index, total):
    """Pick one shard's tests by name, keeping each Django test class whole.

    Django classes share database fixtures, so splitting one would repeat its setup.
    Plain unittest classes are split. The largest ones drive install.sh and
    backupsheep-compose, and whole they would leave one machine with most of the work.

    A name always maps to the same shard, so adding a test does not move the others.
    """
    if not 1 <= index <= total:
        raise ValueError(f"shard {index}/{total} does not exist")
    selected = []
    for test in tests:
        name = test.id()
        if isinstance(test, SimpleTestCase):
            name = name.rpartition(".")[0]
        if zlib.crc32(name.encode()) % total == index - 1:
            selected.append(test)
    return selected


class ShardedTestRunner(DiscoverRunner):
    def build_suite(self, *args, **kwargs):
        suite = super().build_suite(*args, **kwargs)
        index, total = map(int, os.environ["TEST_SHARD"].split("/"))
        return self.test_suite(select_shard(iter_test_cases(suite), index, total))
