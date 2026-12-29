#!/usr/bin/python3 -OO
# Copyright 2007-2026 by The SABnzbd-Team (sabnzbd.org)
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

"""
tests.test_articlecache - Testing functions in articlecache.py
"""

from types import SimpleNamespace
from unittest import mock

import pytest

import sabnzbd
import sabnzbd.cfg as cfg
from sabnzbd.articlecache import ArticleCache
from sabnzbd.constants import ASSEMBLER_DELAY_FILL, MEBI

LIMIT = 100 * MEBI


class TestNonContiguousFlush:
    @pytest.fixture
    def cache(self):
        cache = ArticleCache()
        cache.change_direct_write(True)
        cache.new_limit(LIMIT)
        with mock.patch.object(sabnzbd, "Downloader", create=True) as downloader:
            downloader.no_active_jobs.return_value = False
            yield cache

    def test_not_before_the_downloader_is_held_back(self, cache):
        cache._ArticleCache__cache_size = int(LIMIT * ASSEMBLER_DELAY_FILL)
        assert not cache.should_flush()

    def test_once_the_downloader_is_held_back(self, cache):
        cache._ArticleCache__cache_size = int(LIMIT * ASSEMBLER_DELAY_FILL) + 1
        assert cache.should_flush()


class TestLending:
    @pytest.fixture
    def cache(self, monkeypatch):
        monkeypatch.setattr(cfg.direct_unpack_threads, "get", lambda: 2)
        with mock.patch("sabnzbd.articlecache.get_memory", return_value=0):
            cache = ArticleCache()
        cache.new_limit(LIMIT)
        return cache

    @pytest.fixture
    def lent(self) -> dict[str, int]:
        """What each borrower was last told it can use"""
        return {}

    def borrower(self, lent: dict[str, int], name: str):
        return SimpleNamespace(set_hold_budget=lambda size: lent.__setitem__(name, size))

    def test_what_is_lent_comes_out_of_the_limit(self, cache, lent):
        first, second = self.borrower(lent, "first"), self.borrower(lent, "second")

        cache.lend(first)
        cache.lend(second)

        assert lent["first"] == lent["second"] > 0
        assert cache.cache_info().cache_limit == LIMIT - lent["first"] - lent["second"]
        assert cache.cache_info().cache_limit > LIMIT / 2

    def test_what_is_taken_back_can_be_used_again(self, cache, lent):
        first = self.borrower(lent, "first")
        cache.lend(first)

        cache.take_back(first)
        cache.take_back(first)

        assert lent["first"] == 0
        assert cache.cache_info().cache_limit == LIMIT

    def test_no_more_is_lent_than_there_are_threads_until_one_is_taken_back(self, cache, lent):
        first, second, third = (self.borrower(lent, name) for name in ("first", "second", "third"))
        for borrower in (first, second, third):
            cache.lend(borrower)
        limit = cache.cache_info().cache_limit
        assert lent["third"] == 0

        cache.take_back(first)

        assert lent["third"] == lent["second"] > 0
        assert cache.cache_info().cache_limit == limit

    @pytest.mark.parametrize("limit", [0, 10 * MEBI])
    def test_a_new_limit_changes_what_is_lent(self, cache, lent, limit):
        cache.lend(self.borrower(lent, "first"))
        before = lent["first"]

        cache.new_limit(limit)

        assert lent["first"] == before * limit // LIMIT
        assert cache.cache_info().cache_limit == limit - lent["first"]

    def test_one_that_was_closed_is_no_problem(self, cache, lent):
        closed = mock.Mock()
        closed.set_hold_budget.side_effect = ValueError("closed")

        cache.lend(closed)
        cache.new_limit(LIMIT * 2)
        cache.take_back(closed)

        assert cache.cache_info().cache_limit == LIMIT * 2
