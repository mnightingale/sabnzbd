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
tests.test_mappedextraction - RAR sets extracted while they download
"""

import array
import errno
import glob
import hashlib
import io
import logging
import shutil
import os
import pickle
import random
import tempfile
import threading
import time
from collections import deque
from types import SimpleNamespace
from typing import Iterable, Optional
from unittest import mock
from zlib import crc32

import pytest
import rars
import sabctools

import sabnzbd
import sabnzbd.cfg as cfg
from sabnzbd import mappedextraction, par2repair, postproc
from sabnzbd.api import _api_history_delete
from sabnzbd.assembler import Assembler
from sabnzbd.constants import JOB_ADMIN, Status
from sabnzbd.decoder import decode_yenc
from sabnzbd.filesystem import RestrictedUnpickler
from sabnzbd.newsunpack import par2_repair, unpacker
from sabnzbd.nzb import Article, NzbFile, NzbObject
from sabnzbd.nzb.file import KEPT_WRITERS, WRITERS, close_all_writers
from sabnzbd.par2file import parse_par2_file
from tests.testhelper import SAB_BASE_DIR, FakeHistoryDB, wait_for

FIXTURES = os.path.join(SAB_BASE_DIR, "data", "mapped_extraction")
# The block size of the fixtures' par2 sets
PAR2_BLOCK_SIZE = 1024
VOLUMES = tuple(f"set.part0{number}.rar" for number in range(1, 6))
PACKED_VOLUMES = tuple(f"packed.part0{number}.rar" for number in range(1, 6))
PACKED = {f"text{index}.txt": random.Random(index).randbytes(20000).hex().encode() for index in range(3)}


def fixture_files(*names: str) -> dict[str, bytes]:
    files = {}
    for name in names:
        with open(os.path.join(FIXTURES, name), "rb") as file:
            files[name] = file.read()
    return files


MEMBERS = {
    "one.bin": random.Random(1).randbytes(30_000),
    "dir/two.bin": random.Random(2).randbytes(200),
    "three.bin": random.Random(3).randbytes(45_000),
}


def build_set(
    members: dict[str, bytes],
    level: int = 0,
    volume_size: Optional[int] = 16384,
    password: Optional[str] = None,
    encrypt_headers: bool = False,
    version: str = "rar50",
    solid: bool = False,
    recovery_percent: Optional[int] = None,
) -> dict[str, bytes]:
    """The volumes of a RAR set by file name"""
    builder = rars.RarBuilder(
        version=version,
        level=level,
        volume_size=volume_size,
        password=password,
        encrypt_headers=encrypt_headers,
        solid=solid,
        recovery_percent=recovery_percent,
    )
    for name, data in members.items():
        builder.add_bytes(data, name)
    # RAR 4 volumes are named set.rar, set.r00
    first = "set.rar"
    if version == "rar50":
        first = "set.part01.rar"
    volumes = {}
    with tempfile.TemporaryDirectory() as directory:
        for path in builder.write(os.path.join(directory, first)):
            with open(path, "rb") as file:
                volumes[os.path.basename(path)] = file.read()
    return volumes


COMPRESSIBLE = {f"dir/text{index}.txt": random.Random(index).randbytes(40_000).hex().encode() for index in range(3)}


def split_crcs(data: bytes, offset: int, block_size: int) -> array.array:
    """The CRC of each piece between multiples of the par2 block size, as the decoder gives"""
    crcs = array.array("I")
    position = offset
    while position < offset + len(data):
        end = min((position // block_size + 1) * block_size, offset + len(data))
        crcs.append(crc32(data[position - offset : end - offset]))
        position = end
    return crcs


def fail(article: Article):
    """Mark an article as one no server has intact"""
    article.failed = True
    article.crc32 = article.block_size = article.block_crcs = None


def decoders() -> list[mappedextraction.Decoder]:
    return [thread for thread in threading.enumerate() if isinstance(thread, mappedextraction.Decoder)]


def tree(root: str) -> dict[str, bytes]:
    """Every file under root by its relative path"""
    found = {}
    for directory, _, files in os.walk(root):
        for name in files:
            path = os.path.join(directory, name)
            with open(path, "rb") as file:
                found[os.path.relpath(path, root).replace(os.sep, "/")] = file.read()
    return found


def open_journals(admin_path: str) -> list[str]:
    """The volumes whose journals this process has open"""
    if not os.path.isdir("/dev/fd"):
        pytest.skip("Needs /dev/fd")
    opened = set()
    for fd in os.listdir("/dev/fd"):
        try:
            stat = os.fstat(int(fd))
        except OSError:
            continue
        opened.add((stat.st_dev, stat.st_ino))
    volumes = []
    for path in glob.glob(os.path.join(admin_path, "*.rars-journal")):
        stat = os.stat(path)
        if (stat.st_dev, stat.st_ino) in opened:
            volumes.append(os.path.basename(path).removesuffix(".rars-journal"))
    return sorted(volumes)


class Download:
    """A job of RAR volumes whose articles the assembler writes as the downloader hands them over"""

    def __init__(
        self,
        tmp_path,
        volumes: dict[str, bytes],
        article_size: int = 3000,
        posted_names: Optional[dict[str, str]] = None,
        named_late: frozenset[str] = frozenset(),
        block_size: Optional[int] = None,
    ):
        self.volumes = volumes
        self.extraction_path = os.path.join(tmp_path, "complete", "_UNPACK_job")
        os.makedirs(self.extraction_path)
        self.nzo = NzbObject("job.nzb")
        self.nzo.download_path = os.path.join(tmp_path, "download")
        os.mkdir(self.nzo.download_path)
        self.nzo.unpack = True
        sorter = SimpleNamespace(sorter_active=False)
        final_path = os.path.join(tmp_path, "complete", "job")
        self.nzo.unpack_dir_info = (self.extraction_path, final_path, sorter, False, None)

        self.articles: list[tuple[Article, bytes]] = []
        with mock.patch.object(NzbObject, "admin_path", new_callable=mock.PropertyMock) as admin_path:
            admin_path.return_value = os.path.join(tmp_path, "admin")
            os.mkdir(admin_path.return_value)
            for name, data in volumes.items():
                posted_name = (posted_names or {}).get(name, name)
                nzf = NzbFile(self.nzo.avg_date, f'"{posted_name}" yEnc (1/1)', [[None, None]], len(data), self.nzo)
                self.nzo.files.append(nzf)
                self.nzo.files_table[nzf.nzf_id] = nzf
                nzf.type = "yenc"
                # The par2 names each file by the md5 of its first 16 KiB, those named late once written
                nzf.md5of16k = hashlib.md5(data[:16384]).digest()
                if name not in named_late:
                    self.nzo.md5of16k[nzf.md5of16k] = name
                nzf.articles.clear()
                nzf.decodetable.clear()
                nzf.file_size = len(data)
                for offset in range(0, len(data), article_size):
                    piece = data[offset : offset + article_size]
                    article = Article(f"{name}-{offset}", len(piece), nzf)
                    article.decoded = True
                    article.data_begin = offset
                    article.data_size = len(piece)
                    article.decoded_size = len(piece)
                    article.crc32 = crc32(piece)
                    article.tries = 1
                    if block_size:
                        article.block_size = block_size
                        article.block_crcs = split_crcs(piece, offset, block_size)
                    nzf.decodetable.append(article)
                    self.articles.append((article, piece))

            # Found when the job is added
            mappedextraction.find_sets(self.nzo)
            for nzf in self.nzo.files:
                assert nzf.prepare_filepath()

    def path(self, name: str) -> str:
        return os.path.join(self.nzo.download_path, name)

    def decode_first_articles(self):
        """The first article of each file, decoded before anything is written"""
        for article, data in self.articles:
            if article.data_begin == 0:
                article.lowest_partnum = True
                body, crc = sabctools.yenc_encode(data)
                size = len(self.volumes[article.nzf.filename])
                decoder = sabctools.Decoder(1024 * 1024)
                response = (
                    f"222 0 <{article.article}>\r\n\r\n"
                    f"=ybegin part=1 line=128 size={size} name={article.nzf.filename}\r\n"
                    f"=ypart begin=1 end={len(data)}\r\n"
                ).encode()
                response += body + f"\r\n=yend size={len(data)} part=1 pcrc32={crc:08x}\r\n.\r\n".encode()
                memoryview(decoder)[: len(response)] = response
                decoder.process(len(response))
                assert decode_yenc(article, next(decoder)) == data

    def extracted(self, names: Iterable[str]) -> list[str]:
        """Where members of these names are extracted to, sorted"""
        return sorted(os.path.normpath(os.path.join(self.extraction_path, name)) for name in names)

    def write(self, articles: list[tuple[Article, bytes]]):
        """Each article written on its own, as a decoder stream or the article cache does"""
        for article, data in articles:
            assert Assembler.assemble_article(article, bytearray(data))

    def finish_files(self):
        """The assembler's final pass over each file once all its articles are in"""
        for nzf in self.nzo.files:
            Assembler.assemble(self.nzo, nzf, file_done=True, allow_non_contiguous=False, direct_write=True)
            nzf.close_writer()
            if nzf.mapped_volume is not None:
                mappedextraction.file_done(self.nzo, nzf)
            self.nzo.finished_files.append(nzf)

    def receive_files(self, *nzfs: NzbFile):
        """Each of these files written in full and finished"""
        for nzf in nzfs:
            self.write(
                [(article, data) for article, data in self.articles if article.nzf is nzf and not article.failed]
            )
            Assembler.assemble(self.nzo, nzf, file_done=True, allow_non_contiguous=False, direct_write=True)
            nzf.close_writer()
            mappedextraction.file_done(self.nzo, nzf)

    def end(self):
        """Tell its mapped sets nothing more is coming, as post-processing does"""
        self.nzo.pp_active = self.nzo.delete = True
        mappedextraction.finish(self.nzo)

    def unpacked(self) -> list[str]:
        """The files unpacking takes from the mapped sets, with nothing extracted again"""
        with mock.patch("sabnzbd.newsunpack.rar_extract") as rar_extract:
            error, newfiles = unpacker(self.nzo, self.extraction_path, False)
        assert not error
        rar_extract.assert_not_called()
        return sorted(newfiles)

    def shuffled(self, seed: int = 7) -> list[tuple[Article, bytes]]:
        articles = list(self.articles)
        random.Random(seed).shuffle(articles)
        return articles

    def restart(self):
        """Save the job, close its mapped sets as a shutdown does, and load it as a restart does"""
        pieces = {(article.nzf.filename, article.data_begin): data for article, data in self.articles}
        saved = pickle.dumps(self.nzo)
        close_all_writers()
        mappedextraction.close(self.nzo)
        self.nzo = RestrictedUnpickler(io.BytesIO(saved)).load()
        mappedextraction.reopen(self.nzo)
        self.nzo.reset_lost_articles()
        self.articles = [
            (article, pieces[(nzf.filename, article.data_begin)])
            for nzf in self.nzo.files
            for article in nzf.decodetable
        ]

    def to_fetch(self) -> list[tuple[Article, bytes]]:
        return [(article, data) for article, data in self.articles if not article.on_disk and not article.failed]

    def fetch(self, articles: list[tuple[Article, bytes]]):
        """Articles downloaded and decoded again, then written"""
        for article, data in articles:
            article.decoded = True
            article.crc32 = crc32(data)
        self.write(articles)


@pytest.fixture
def mapped_on(monkeypatch):
    monkeypatch.setattr(cfg.mapped_extraction, "get", lambda: True)
    monkeypatch.setattr(cfg.direct_write, "get", lambda: True)
    monkeypatch.setattr(cfg.direct_unpack, "get", lambda: True)
    monkeypatch.setattr(cfg.direct_unpack_tested, "get", lambda: True)


@pytest.fixture
def assembler(tmp_path, monkeypatch):
    monkeypatch.setattr(NzbObject, "admin_path", property(lambda nzo: os.path.join(tmp_path, "admin")))
    sabnzbd.Downloader = SimpleNamespace(paused=False)
    sabnzbd.ArticleCache = SimpleNamespace(load_article=lambda article: None, purge_articles=lambda articles: None)
    sabnzbd.Assembler = Assembler()
    monkeypatch.setattr(sabnzbd, "PostProcessor", SimpleNamespace(rar_cancellation=None), raising=False)
    sorter = SimpleNamespace(sorter_active=False)
    monkeypatch.setattr(mappedextraction, "get_complete_directory", lambda nzo: (None, sorter, True))
    try:
        yield sabnzbd.Assembler
    finally:
        for decoder in decoders():
            decoder.extraction.close()
            decoder.join()
        del sabnzbd.Downloader
        del sabnzbd.ArticleCache
        del sabnzbd.Assembler
        WRITERS.clear()
        KEPT_WRITERS.clear()


@pytest.fixture
def password_file(tmp_path, monkeypatch):
    def write(*passwords: str):
        path = os.path.join(tmp_path, "passwords.txt")
        with open(path, "w") as file:
            file.write("\n".join(passwords))
        monkeypatch.setattr(cfg.password_file, "get_path", lambda: path)

    return write


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestDuringDownload:
    def test_a_stored_set_assembled_in_order_from_the_cache_is_extracted(self, tmp_path):
        download = Download(tmp_path, build_set(MEMBERS))
        cached = {article: bytearray(data) for article, data in download.articles}
        sabnzbd.ArticleCache.load_article = cached.get

        download.finish_files()

        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []

    @pytest.mark.parametrize("ignore_dates", [False, True])
    def test_members_get_the_recorded_dates_unless_they_are_ignored(self, tmp_path, monkeypatch, ignore_dates):
        monkeypatch.setattr(cfg.ignore_unrar_dates, "get", lambda: ignore_dates)
        builder = rars.RarBuilder(version="rar50", level=0)
        builder.add_bytes(MEMBERS["one.bin"], "one.bin", mtime=1_000_000_000)
        (volume,) = builder.write(os.path.join(tmp_path, "set.part01.rar"))
        with open(volume, "rb") as file:
            download = Download(tmp_path, {"set.part01.rar": file.read()})
        download.write(download.articles)

        extracted = os.stat(os.path.join(download.extraction_path, "one.bin")).st_mtime
        assert (extracted == 1_000_000_000) is not ignore_dates

    @pytest.mark.parametrize("encrypt_headers", [False, True])
    def test_an_encrypted_stored_set_is_extracted_with_the_job_password(self, tmp_path, encrypt_headers):
        volumes = build_set(MEMBERS, password="secret", encrypt_headers=encrypt_headers)
        download = Download(tmp_path, volumes)
        download.nzo.password = "secret"

        download.write(download.shuffled())
        download.finish_files()

        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []

    @pytest.mark.parametrize("first_volume", [0, 2])
    @pytest.mark.parametrize("encrypt_headers", [False, True])
    def test_an_encrypted_stored_set_is_extracted_with_a_password_from_the_password_file(
        self, tmp_path, password_file, encrypt_headers, first_volume
    ):
        volumes = build_set(MEMBERS, password="secret", encrypt_headers=encrypt_headers)
        names = list(volumes)
        download = Download(
            tmp_path, {name: volumes[name] for name in names[first_volume:] + names[:first_volume]}, article_size=1000
        )
        password_file("wrong", "secret", "other")

        download.decode_first_articles()
        download.write(download.shuffled())
        download.finish_files()

        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []
        assert download.nzo.correct_password == "secret"

    def test_a_set_streamed_before_its_type_is_known_is_extracted(self, tmp_path):
        download = Download(tmp_path, build_set(MEMBERS))
        # The first article of each file opens its handle for the decoder to stream into
        for nzf in download.nzo.files:
            nzf.type = None
            nzf.get_writer(stream=True)
            nzf.type = "yenc"

        download.write(download.shuffled())
        download.finish_files()

        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []

    def test_the_first_article_of_a_volume_is_written_as_soon_as_it_is_decoded(self, tmp_path):
        download = Download(tmp_path, build_set(MEMBERS))
        article, _ = download.articles[0]
        article.lowest_partnum = True
        article.nzf.import_finished = True
        sabnzbd.Assembler.direct_write = True
        sabnzbd.Assembler.assembler_trigger = 1_000_000

        sabnzbd.Assembler.process(download.nzo, article.nzf, article=article)

        assert sabnzbd.Assembler.queue.qsize() == 1

    @pytest.mark.parametrize("level", [0, 3])
    def test_a_finished_volume_does_not_keep_its_journal_open(self, tmp_path, monkeypatch, level):
        monkeypatch.setattr(cfg.direct_unpack, "get", lambda: False)
        members = {"text.txt": random.Random(5).randbytes(60_000).hex().encode()}
        download = Download(tmp_path, build_set(members, level=level))
        first, second = download.nzo.files[:2]
        download.write([(article, data) for article, data in download.articles if article.nzf in (first, second)])
        assert open_journals(download.nzo.admin_path) == [first.filename, second.filename]

        first.close_writer()
        mappedextraction.file_done(download.nzo, first)

        assert open_journals(download.nzo.admin_path) == [second.filename]

    def test_files_named_as_volumes_that_are_not_rar_are_written_as_plain_files(self, tmp_path):
        files = {name: random.Random(index).randbytes(5000) for index, name in enumerate(VOLUMES)}
        download = Download(tmp_path, files)

        download.write(download.shuffled())
        download.finish_files()

        assert tree(download.nzo.download_path) == files
        assert tree(download.extraction_path) == {}


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestCompressed:
    @pytest.fixture(autouse=True)
    def no_decoder_left(self):
        yield
        assert decoders() == []

    def downloading(self, tmp_path, **options) -> Download:
        volumes = build_set(COMPRESSIBLE, level=3, volume_size=20_000, **options)
        assert len(volumes) > 4
        download = Download(tmp_path, volumes)
        if options.get("password"):
            download.nzo.password = options["password"]
        download.nzo.pp_active = True
        download.nzo.delete = True
        return download

    def assert_extracted(self, download: Download):
        assert download.unpacked() == download.extracted(COMPRESSIBLE)
        assert tree(download.extraction_path) == COMPRESSIBLE
        assert os.listdir(download.nzo.download_path) == []

    @pytest.mark.parametrize(
        "options",
        [{}, {"solid": True}, {"password": "secret"}, {"version": "rar29"}],
        ids=["plain", "solid", "aes", "rar4"],
    )
    def test_a_set_is_extracted_while_its_volumes_arrive(self, tmp_path, caplog, options):
        download = self.downloading(tmp_path, **options)
        if options.get("password"):
            download.decode_first_articles()
        nzfs = list(download.nzo.files)

        download.receive_files(*nzfs[:-1])
        assert len(decoders()) == 1
        assert "has to decode the rest" in caplog.text
        wait_for(lambda: mappedextraction.progress(download.nzo) == f"{len(nzfs) - 1:02d}/{len(nzfs):02d}")
        download.receive_files(nzfs[-1])
        wait_for(lambda: not decoders())

        assert tree(download.extraction_path) == COMPRESSIBLE
        assert os.listdir(download.nzo.download_path) == []
        mappedextraction.finish(download.nzo)
        self.assert_extracted(download)

    def test_volumes_that_have_only_begun_to_arrive_are_not_all_kept_open(self, tmp_path, monkeypatch):
        monkeypatch.setattr("sabnzbd.nzb.file.KEPT_WRITERS", deque(maxlen=2))
        download = self.downloading(tmp_path)
        firsts = [(article, data) for article, data in download.articles if article.data_begin == 0]

        download.write(firsts)

        assert open_journals(download.nzo.admin_path) == [nzf.filename for nzf in download.nzo.files[-2:]]

    @pytest.mark.parametrize("direct_unpack, threads", [(False, 3), (True, 0)])
    def test_a_set_not_extracted_while_downloading_is_once_it_has_arrived(
        self, tmp_path, monkeypatch, direct_unpack, threads
    ):
        monkeypatch.setattr(cfg.direct_unpack, "get", lambda: direct_unpack)
        monkeypatch.setattr(cfg.direct_unpack_threads, "get", lambda: threads)
        download = self.downloading(tmp_path)

        download.receive_files(*download.nzo.files)
        assert decoders() == []
        assert tree(download.extraction_path) == {}
        mappedextraction.finish(download.nzo)

        self.assert_extracted(download)

    def test_a_set_with_a_damaged_article_is_decoded_once_and_left_as_its_volumes(self, tmp_path):
        download = self.downloading(tmp_path)
        middle = len(download.articles) // 2
        damaged, data = download.articles[middle]
        data = bytes(byte ^ 0xFF for byte in data)
        download.articles[middle] = (damaged, data)
        volumes = {**download.volumes}
        volume = bytearray(volumes[damaged.nzf.filename])
        volume[damaged.data_begin : damaged.data_begin + len(data)] = data
        volumes[damaged.nzf.filename] = bytes(volume)

        start = mappedextraction.Decoder.start
        with mock.patch.object(mappedextraction.Decoder, "start", autospec=True, side_effect=start) as started:
            download.receive_files(*download.nzo.files)
            mappedextraction.finish(download.nzo)

        assert started.call_count == 1
        assert tree(download.nzo.download_path) == volumes
        assert tree(download.extraction_path) == {}

    def test_cancelling_post_processing_ends_a_decode(self, tmp_path):
        download = self.downloading(tmp_path)
        download.receive_files(*download.nzo.files[:2])
        decoder = decoders()[0]

        def cancel(timeout):
            mappedextraction.close(download.nzo)
            download.nzo.pp_active = False
            threading.Thread.join(decoder)

        with (
            mock.patch.object(rars.MappedExtraction, "finish"),
            mock.patch.object(decoder, "join", side_effect=cancel),
        ):
            mappedextraction.finish(download.nzo)

        assert not mappedextraction.complete_sets(download.nzo)
        assert decoders() == []

    def test_a_job_deleted_while_its_set_waits_for_a_volume_leaves_nothing(self, tmp_path):
        download = self.downloading(tmp_path)
        download.receive_files(*download.nzo.files[:2])
        assert len(decoders()) == 1

        mappedextraction.close(download.nzo, remove=True, discard=True)

        wait_for(lambda: not decoders())
        assert not os.path.exists(download.extraction_path)

    @pytest.mark.parametrize("crash", [False, True])
    def test_a_restarted_job_fetches_only_what_had_not_arrived(self, tmp_path, crash):
        download = self.downloading(tmp_path)
        download.receive_files(*download.nzo.files[:3])
        arrived = {nzf.filename for nzf in download.nzo.files[:3]}
        assert len(decoders()) == 1

        if crash:
            # As the files are if nothing was closed
            admin = download.nzo.admin_path
            shutil.copytree(admin, f"{admin}.crashed")
        download.restart()
        wait_for(lambda: not decoders())
        if crash:
            mappedextraction.close(download.nzo)
            shutil.rmtree(admin)
            os.rename(f"{admin}.crashed", admin)
            download.restart()

        to_fetch = download.to_fetch()
        assert to_fetch and not arrived & {article.nzf.filename for article, _ in to_fetch}
        download.fetch(to_fetch)
        download.finish_files()
        download.end()

        self.assert_extracted(download)

    def test_a_set_decoded_before_its_volumes_are_listed_is_no_disk_error(self, tmp_path):
        sabnzbd.Downloader.pause = mock.Mock()
        download = self.downloading(tmp_path)
        download.write(download.articles)
        first, second = download.nzo.files[:2]
        start = mappedextraction.Decoder.start

        def decode_all(decoder):
            start(decoder)
            decoder.join()

        with mock.patch.object(mappedextraction.Decoder, "start", autospec=True, side_effect=decode_all):
            assert mappedextraction.file_done(download.nzo, first) == [next(iter(COMPRESSIBLE))]
        # As if the decoder ended once the status of the set was read
        assert mappedextraction.volume_names(download.nzo, second) == [next(iter(COMPRESSIBLE))]

        sabnzbd.Downloader.pause.assert_not_called()
        mappedextraction.finish(download.nzo)
        self.assert_extracted(download)

    def test_a_set_completed_as_its_last_volume_finishes_is_not_written_out(self, tmp_path):
        sabnzbd.Downloader.pause = mock.Mock()
        extract_rest = rars.MappedExtraction.extract_rest

        def slow_to_return(extraction):
            files = extract_rest(extraction)
            time.sleep(0.3)
            return files

        with mock.patch.object(rars.MappedExtraction, "extract_rest", slow_to_return):
            download = self.downloading(tmp_path)
            download.receive_files(*download.nzo.files[:-1])
            last = download.nzo.files[-1]
            download.write([(article, data) for article, data in download.articles if article.nzf is last])
            mapped_set = download.nzo.mapped_sets.sets["set"]
            wait_for(lambda: mapped_set.extraction.status().state is rars.MappedSetState.COMPLETE)
            names = mappedextraction.file_done(download.nzo, last)

        assert sorted(names) == sorted(os.path.basename(name) for name in COMPRESSIBLE)
        assert tree(download.nzo.download_path) == {}
        sabnzbd.Downloader.pause.assert_not_called()

    def test_the_last_volume_is_not_written_out_as_the_decode_of_its_set_ends(self, tmp_path):
        status = rars.MappedExtraction.status

        def all_but_complete(extraction):
            """As it is while the last journals are replaced"""
            now = status(extraction)
            assert now.state is rars.MappedSetState.COMPLETE and now.stop
            return SimpleNamespace(state=rars.MappedSetState.WAITING, stop=now.stop, members=now.members)

        download = self.downloading(tmp_path)
        download.receive_files(*download.nzo.files[:-1])
        last = download.nzo.files[-1]
        download.write([(article, data) for article, data in download.articles if article.nzf is last])
        wait_for(lambda: not decoders())
        with mock.patch.object(rars.MappedExtraction, "status", all_but_complete):
            assert mappedextraction.file_done(download.nzo, last) is not None

        assert tree(download.nzo.download_path) == {}
        mappedextraction.finish(download.nzo)
        self.assert_extracted(download)


@pytest.mark.usefixtures("assembler")
class TestNotMapped:
    def written_as_plain_files(self, download: Download):
        download.write(download.shuffled())
        download.finish_files()
        for name, data in download.volumes.items():
            with open(download.path(name), "rb") as file:
                assert file.read() == data
        assert all(nzf.mapped_volume is None for nzf in download.nzo.files)

    def test_with_the_special_off(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cfg.mapped_extraction, "get", lambda: False)
        self.written_as_plain_files(Download(tmp_path, build_set(MEMBERS)))

    @pytest.mark.usefixtures("mapped_on")
    def test_an_obfuscated_job(self, tmp_path):
        volumes = build_set(MEMBERS)
        obfuscated = {
            f"{random.Random(index).randbytes(12).hex()}": data for index, data in enumerate(volumes.values())
        }
        self.written_as_plain_files(Download(tmp_path, obfuscated))

    @pytest.mark.usefixtures("mapped_on")
    def test_a_job_that_is_not_unpacked(self, tmp_path):
        download = Download(tmp_path, build_set(MEMBERS))
        download.nzo.unpack = False
        self.written_as_plain_files(download)

    @pytest.mark.usefixtures("mapped_on")
    @pytest.mark.parametrize("version, encrypt_headers", [("rar50", False), ("rar50", True), ("rar29", False)])
    def test_a_set_no_password_is_known_to_fit(self, tmp_path, password_file, version, encrypt_headers):
        volumes = build_set(MEMBERS, password="secret", encrypt_headers=encrypt_headers, version=version)
        download = Download(tmp_path, volumes)
        password_file("wrong", "other")
        download.decode_first_articles()
        self.written_as_plain_files(download)
        assert download.nzo.correct_password is None


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestVolumeDone:
    @pytest.fixture(autouse=True)
    def queue(self, assembler, monkeypatch):
        sabnzbd.Downloader = SimpleNamespace(paused=True, pause=mock.Mock())
        queue = SimpleNamespace(end_job=mock.Mock())
        monkeypatch.setattr(sabnzbd, "NzbQueue", queue, raising=False)
        return queue

    def finish(self, download: Download, *nzfs: NzbFile):
        """What the assembler thread does once all articles of these files are in"""
        for nzf in nzfs:
            sabnzbd.Assembler.process(download.nzo, nzf, file_done=True)
        sabnzbd.Assembler.stop()
        sabnzbd.Assembler.run()
        assert sabnzbd.Assembler.queue.empty()

    def first_volume_done(self, download: Download):
        first = download.nzo.files[0]
        download.write([(article, data) for article, data in download.articles if article.nzf is first])
        self.finish(download, first)

    @pytest.mark.config({"unwanted_extensions": ["exe"], "action_on_unwanted_extensions": 1})
    def test_an_unwanted_member_pauses_the_job_at_its_first_volume(self, tmp_path, queue):
        members = {"setup.exe": MEMBERS["dir/two.bin"], **MEMBERS}
        download = Download(tmp_path, build_set(members))

        self.first_volume_done(download)

        assert download.nzo.unwanted_ext == 1
        assert download.nzo.status == Status.PAUSED
        queue.end_job.assert_not_called()

        # Resumed by the user, who wants it after all
        download.nzo.resume()
        download.write([(article, data) for article, data in download.articles if not article.on_disk])
        self.finish(download, *download.nzo.files[1:])

        assert download.nzo.status != Status.PAUSED
        assert tree(download.extraction_path) == members

    @pytest.mark.config({"unwanted_extensions": ["exe"], "action_on_unwanted_extensions": 2})
    @pytest.mark.parametrize("level", [0, 3])
    def test_an_unwanted_member_aborts_the_job_and_leaves_nothing_extracted(self, tmp_path, queue, level):
        members = {"setup.exe": b"compressible program " * 100, **MEMBERS}
        download = Download(tmp_path, build_set(members, level=level))

        self.first_volume_done(download)

        queue.end_job.assert_called_once_with(download.nzo)
        assert download.nzo.fail_msg
        assert not os.path.exists(download.extraction_path)
        assert glob.glob(os.path.join(download.nzo.admin_path, "*.rars-*")) == []

        # Volumes that finished before the job ended
        self.finish(download, *download.nzo.files[1:])
        queue.end_job.assert_called_once_with(download.nzo)
        assert not os.path.exists(download.extraction_path)

    @pytest.mark.config({"pause_on_pwrar": 1})
    def test_a_rar_of_the_same_name_inside_pauses_the_job_as_encrypted(self, tmp_path):
        download = Download(tmp_path, build_set({"set.rar": MEMBERS["one.bin"]}))

        self.first_volume_done(download)

        assert download.nzo.encrypted == 1
        assert download.nzo.status == Status.PAUSED

    @pytest.mark.config({"pause_on_pwrar": 1})
    def test_a_set_whose_password_is_known_is_not_paused_as_encrypted(self, tmp_path, password_file):
        members = {"password.txt": MEMBERS["dir/two.bin"], **MEMBERS}
        volumes = build_set(members, password="secret", encrypt_headers=True)
        download = Download(tmp_path, volumes)
        password_file("secret")
        download.decode_first_articles()

        self.first_volume_done(download)

        assert download.nzo.mapped_sets.sets
        assert download.nzo.status != Status.PAUSED

    def test_a_volume_that_finishes_as_its_job_is_deleted_is_ignored(self, tmp_path, caplog):
        download = Download(tmp_path, build_set(MEMBERS))
        download.write(download.articles)
        mappedextraction.close(download.nzo, remove=True, discard=True)
        download.nzo.removed_from_queue = True

        self.finish(download, *download.nzo.files)

        assert "Fatal error in Assembler" not in caplog.text

    def test_a_volume_that_can_not_be_written_out_is_left_to_post_processing(self, tmp_path):
        volumes = {name: random.Random(index).randbytes(5000) for index, name in enumerate(VOLUMES)}
        download = Download(tmp_path, volumes)
        download.write(download.articles)

        with mock.patch.object(rars.MappedVolume, "read", side_effect=OSError(errno.ENOSPC, "No space left")):
            self.finish(download, *download.nzo.files)

        sabnzbd.Downloader.pause.assert_called()
        assert tree(download.nzo.download_path) == {}
        download.end()
        assert tree(download.nzo.download_path) == volumes


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestPostProcessing:
    def downloaded(self, tmp_path, volumes: dict[str, bytes]) -> Download:
        download = Download(tmp_path, volumes)
        download.write(download.shuffled())
        download.finish_files()
        download.end()
        return download

    def test_a_finished_stored_set_is_handed_over_without_extracting_it_again(self, tmp_path):
        download = self.downloaded(tmp_path, build_set(MEMBERS))

        assert download.unpacked() == download.extracted(MEMBERS)
        assert tree(download.extraction_path) == MEMBERS

    @pytest.mark.parametrize("encrypt_headers", [False, True])
    def test_a_set_mapped_without_its_password_is_unpacked_with_one_from_the_password_file(
        self, tmp_path, password_file, encrypt_headers
    ):
        volumes = build_set(MEMBERS, password="secret", encrypt_headers=encrypt_headers)
        password_file("wrong", "secret")
        download = self.downloaded(tmp_path, volumes)

        error, newfiles = unpacker(download.nzo, download.extraction_path, False)

        assert not error
        assert sorted(newfiles) == download.extracted(MEMBERS)
        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []

    def test_a_set_found_to_need_a_password_after_a_member_is_left_as_volumes_with_no_members(self, tmp_path):
        plain, encrypted = (
            build_set({name: MEMBERS["one.bin"]}, volume_size=None, password=password)["set.part01.rar"]
            for name, password in (("plain.bin", None), ("encrypted.bin", "secret"))
        )
        # The signature, the main header's CRC32 and its one-byte size, then the member up to the 8-byte end block
        start = 8 + 4 + 1 + plain[12]
        volumes = {"set.part01.rar": plain[:-8] + encrypted[start:]}

        download = self.downloaded(tmp_path, volumes)

        assert tree(download.nzo.download_path) == volumes
        assert tree(download.extraction_path) == {}
        assert not download.nzo.mapped_sets.sets

    def test_a_file_named_as_a_volume_that_is_no_part_of_the_set_is_kept(self, tmp_path):
        volumes = build_set(MEMBERS)
        stray = b"not a RAR volume " * 500
        download = Download(tmp_path, {"set.part99.rar": stray, **volumes})
        download.write(download.articles)
        download.finish_files()
        download.end()

        assert tree(download.extraction_path) == MEMBERS
        assert tree(download.nzo.download_path) == {"set.part99.rar": stray}


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestRepair:
    def downloaded(
        self,
        tmp_path,
        missing: tuple[tuple[str, int], ...] = (),
        damaged: tuple[tuple[str, int], ...] = (),
        names: tuple[str, ...] = VOLUMES,
    ) -> Download:
        """The fixtures downloaded but for the (file, offset) articles missing or damaged"""
        download = Download(tmp_path, fixture_files(*names), block_size=PAR2_BLOCK_SIZE)
        written = []
        for article, data in download.shuffled():
            key = (article.nzf.filename, article.data_begin)
            if key in missing or key in damaged:
                fail(article)
            if key in damaged:
                data = bytes(byte ^ 0xFF for byte in data[:100]) + data[100:]
            if key not in missing:
                written.append((article, data))
        download.write(written)
        download.finish_files()
        download.end()
        return download

    def add_parfiles(self, download: Download, setname: str, *names: str):
        """par2 files downloaded for the set"""
        for name in names:
            shutil.copy(os.path.join(FIXTURES, name), download.path(name))
            download.nzo.extrapars.setdefault(setname, []).append(
                SimpleNamespace(filename=name, completed=True, blocks=0)
            )

    def test_missing_articles_are_repaired_through_the_mapped_volumes(self, tmp_path, caplog):
        download = self.downloaded(tmp_path, missing=(("set.part02.rar", 3000), ("set.part04.rar", 9000)))
        self.add_parfiles(download, "set", "set.par2", "set.vol00+04.par2", "set.vol04+30.par2")

        assert par2_repair(download.nzo, "set") == (False, True)

        # The blocks of the two missing articles, and nothing else
        assert "8 of 75 blocks missing" in caplog.text
        assert os.listdir(download.nzo.download_path) == []
        assert download.unpacked() == download.extracted(MEMBERS)
        assert tree(download.extraction_path) == MEMBERS

    def test_a_member_failed_by_a_damaged_article_is_repaired_and_verified(self, tmp_path, caplog):
        download = self.downloaded(tmp_path, damaged=(("set.part02.rar", 6000),))
        assert "failed one.bin: checksum" in caplog.text
        self.add_parfiles(download, "set", "set.par2", "set.vol00+04.par2")

        caplog.set_level(logging.DEBUG)
        assert par2_repair(download.nzo, "set") == (False, True)

        assert os.listdir(download.nzo.download_path) == []
        download.unpacked()
        assert "verified one.bin" in caplog.text
        assert tree(download.extraction_path) == MEMBERS

    def test_a_set_whose_first_header_article_is_missing_resumes_once_repaired(self, tmp_path):
        download = self.downloaded(tmp_path, missing=(("set.part01.rar", 0),))
        assert "one.bin" not in tree(download.extraction_path)
        self.add_parfiles(download, "set", "set.par2", "set.vol00+04.par2")

        assert par2_repair(download.nzo, "set") == (False, True)

        assert os.listdir(download.nzo.download_path) == []
        assert download.unpacked() == download.extracted(MEMBERS)
        assert tree(download.extraction_path) == MEMBERS

    @pytest.mark.parametrize("report", ["file_done", "finish", "complete_sets"])
    def test_a_job_can_be_saved_while_a_failed_member_is_reported(self, tmp_path, report):
        download = Download(tmp_path, fixture_files(*VOLUMES))
        nzo = download.nzo
        nzo.pp_active = True
        download.write([(article, bytes(byte ^ 0xFF for byte in data)) for article, data in download.articles[1:]])
        download.write(download.articles[:1])
        args = [nzo]
        if report == "file_done":
            args.append(download.nzo.files[0])

        reporting = threading.Thread(target=getattr(mappedextraction, report), args=args, daemon=True)
        with nzo.lock:
            reporting.start()
            reporting.join(timeout=0.5)
            # As saving the job does
            assert nzo.mapped_sets.lock.acquire(timeout=5)
            nzo.mapped_sets.lock.release()
        reporting.join(timeout=5)

        assert not reporting.is_alive()
        assert "Unpack" in nzo.unpack_info

    def test_a_set_that_needs_repair_is_not_handed_over_without_it(self, tmp_path):
        download = self.downloaded(tmp_path, missing=(("set.part01.rar", 0),))

        error, newfiles = unpacker(download.nzo, download.extraction_path, False)

        assert error
        assert newfiles == []
        assert download.nzo.fail_msg

    @pytest.mark.parametrize("written", ["begun", "finished"])
    def test_volumes_written_before_the_par2_arrives_get_the_names_it_has(self, tmp_path, written):
        posted_names = {name: name.replace("set.", "posted.") for name in VOLUMES}
        download = Download(
            tmp_path,
            fixture_files(*VOLUMES),
            posted_names=posted_names,
            named_late=frozenset(VOLUMES),
            block_size=PAR2_BLOCK_SIZE,
        )
        nzo = download.nzo
        articles = download.shuffled()
        early = articles
        if written == "begun":
            early = articles[: len(articles) // 2]
        download.write(early)
        for nzf in download.nzo.files:
            nzf.file_size = None
        if written == "finished":
            download.finish_files()
            nzo.files = []

        nzo.par2packs["set"] = parse_par2_file(os.path.join(FIXTURES, "set.par2"), nzo.md5of16k)[1]
        nzo.verify_all_filenames_and_resort()

        nzfs = nzo.files + nzo.finished_files
        assert sorted(nzf.filename for nzf in nzfs) == list(VOLUMES)
        assert sorted(nzf.filepath for nzf in nzfs) == [download.path(name) for name in VOLUMES]
        if written == "begun":
            assert all(nzf.file_size == len(download.volumes[nzf.filename]) for nzf in nzfs)
            download.write(articles[len(early) :])
            download.finish_files()
        nzo.pp_active = True
        nzo.delete = True
        mappedextraction.finish(nzo)
        self.add_parfiles(download, "set", "set.par2")
        assert par2_repair(nzo, "set") == (False, True)
        assert download.unpacked() == download.extracted(MEMBERS)
        assert tree(download.extraction_path) == MEMBERS

    def test_a_healthy_set_is_verified_without_reading_its_mapped_volumes(self, tmp_path, caplog):
        download = self.downloaded(tmp_path)
        self.add_parfiles(download, "set", "set.par2")
        # Its journals are gone and its outputs moved away
        os.rename(download.extraction_path, os.path.join(tmp_path, "moved"))

        session = par2repair.create_session(download.nzo, "set", download.path("set.par2"))
        assert session.open() == sabctools.Par2Result.SUCCESS
        session.apply_known_blocks()

        assert session.verify() == sabctools.Par2Result.SUCCESS
        assert session.repairer.quick_verified_files == len(VOLUMES)
        assert "par2 error" not in caplog.text
        par2repair.discard(download.nzo)

    def test_a_set_stopped_at_a_compressed_member_has_the_rest_extracted(self, tmp_path):
        members = {
            "one.bin": random.Random(1).randbytes(30_000),
            "text.txt": b"compressible text " * 5000,
            "three.bin": random.Random(3).randbytes(20_000),
        }
        volumes = build_set(members, level=3)
        download = Download(tmp_path, volumes)
        download.write(download.shuffled())
        download.finish_files()
        download.end()

        assert download.unpacked() == download.extracted(members)
        assert tree(download.extraction_path) == members
        assert os.listdir(download.nzo.download_path) == []

    @pytest.mark.parametrize("restart", [False, True])
    @pytest.mark.parametrize("set_missing", [(), (("set.part03.rar", 6000),)], ids=["complete", "damaged"])
    def test_a_mapped_set_and_a_plain_file_in_one_par2_set_are_both_repaired(self, tmp_path, set_missing, restart):
        download = self.downloaded(
            tmp_path, missing=(*set_missing, ("readme.nfo", 3000)), names=(*VOLUMES, "readme.nfo")
        )
        if restart:
            download.restart()
            download.nzo.finished_files = list(download.nzo.files)
            download.nzo.pp_active = True
            download.nzo.delete = True
            mappedextraction.finish(download.nzo)
        assert download.nzo.files_table and all(
            (nzf.mapped_volume is None) == (nzf.filename == "readme.nfo") for nzf in download.nzo.files
        )
        self.add_parfiles(download, "mixed", "mixed.par2", "mixed.vol00+30.par2")

        assert par2_repair(download.nzo, "mixed") == (False, True)

        with (
            open(download.path("readme.nfo"), "rb") as file,
            open(os.path.join(FIXTURES, "readme.nfo"), "rb") as fixture,
        ):
            assert file.read() == fixture.read()
        download.unpacked()
        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == ["readme.nfo"]

    def test_a_repair_after_a_restart_does_not_trust_a_member_changed_since(self, tmp_path):
        download = self.downloaded(tmp_path, missing=(("readme.nfo", 3000),), names=(*VOLUMES, "readme.nfo"))
        download.restart()
        download.nzo.finished_files = list(download.nzo.files)
        download.end()
        with open(os.path.join(download.extraction_path, "dir", "two.bin"), "r+b") as file:
            file.write(bytes(100))
        self.add_parfiles(download, "mixed", "mixed.par2", "mixed.vol00+30.par2")

        assert par2_repair(download.nzo, "mixed") == (False, True)

        assert tree(download.nzo.download_path)["readme.nfo"] == fixture_files("readme.nfo")["readme.nfo"]

    def retried(self, download: Download) -> NzbObject:
        """The job a retry from history makes again from its NZB, over the same folder"""
        nzo = NzbObject("job.nzb")
        nzo.download_path = download.nzo.download_path
        nzo.unpack = True
        nzo.renames = download.nzo.renames
        for nzf in download.nzo.files:
            fresh = NzbFile(nzo.avg_date, f'"{nzf.filename}" yEnc (1/1)', [[None, None]], nzf.bytes, nzo)
            fresh.type = "yenc"
            fresh.articles.clear()
            fresh.decodetable.clear()
            for article in nzf.decodetable:
                again = Article(article.article, article.bytes, fresh)
                fresh.articles[again] = again
                fresh.decodetable.append(again)
            fresh.import_finished = True
            nzo.files.append(fresh)
            nzo.files_table[fresh.nzf_id] = fresh
        mappedextraction.restore(nzo)
        return nzo

    @pytest.mark.parametrize("kind", ["missing", "damaged"])
    def test_a_failed_job_retried_from_history_repairs_through_the_same_mapped_set(self, tmp_path, kind):
        missing = (("set.part02.rar", 3000), ("set.part04.rar", 9000))
        download = self.downloaded(tmp_path, **{kind: missing})
        self.add_parfiles(download, "set", "set.par2", "set.vol00+04.par2")
        assert par2_repair(download.nzo, "set") == (False, False)
        download.nzo.purge_data(delete_all_data=False)

        sabnzbd.Assembler = Assembler()
        download.nzo = self.retried(download)

        left = [article for nzf in download.nzo.files for article in nzf.decodetable if not article.on_disk]
        assert sorted((article.nzf.filename, article.data_begin) for article in left) == sorted(missing)
        # Still not on the servers
        for article in left:
            download.nzo.remove_article(article, False)
        self.add_parfiles(download, "set", "set.par2", "set.vol00+04.par2", "set.vol04+30.par2")
        download.end()
        assert par2_repair(download.nzo, "set") == (False, True)

        download.unpacked()
        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []

    def process_job(
        self, nzo: NzbObject, failed: Optional[str] = None, repair: bool = False, unpack: bool = True
    ) -> str:
        """Post-process a job, that failed to verify or to unpack if given, returns the folder history gets"""
        nzo.final_name = "job"
        nzo.fail_msg = ""
        nzo.pp_active = True
        nzo.repair = repair or unpack
        nzo.unpack = nzo.delete = unpack
        nzo.finished_files = list(nzo.files_table.values())

        def run_unpacker(*args):
            error, newfiles = unpacker(*args)
            return error or failed == "unpack", newfiles

        parring = postproc.parring
        if not repair:
            parring = mock.Mock(return_value=(failed == "verify", False))
        with (
            mock.patch.multiple(
                postproc,
                parring=parring,
                unpacker=run_unpacker,
                try_alt_nzb=mock.DEFAULT,
                notifier=mock.DEFAULT,
                history_updated=mock.DEFAULT,
            ),
            mock.patch.object(sabnzbd, "NzbQueue", create=True),
            mock.patch.object(sabnzbd, "db_pool", create=True) as db_pool,
        ):
            postproc.process_job(nzo)
        history_db = db_pool.connection.return_value.__enter__.return_value
        return history_db.add_history_db.call_args.args[1]

    @pytest.fixture
    def complete_dir(self, tmp_path, monkeypatch) -> str:
        path = os.path.join(tmp_path, "complete")
        sorter = SimpleNamespace(sorter_active=False)
        monkeypatch.setattr(mappedextraction, "get_complete_directory", lambda nzo: (path, sorter, True))
        monkeypatch.setattr(postproc, "get_complete_directory", lambda nzo: (path, sorter, True))
        monkeypatch.setattr(postproc, "points_into_program_dir", lambda *args, **kwargs: False)
        monkeypatch.setattr(cfg.deobfuscate_final_filenames, "get", lambda: False)
        return path

    def packed_job(self, tmp_path, complete_dir, kind: str) -> Download:
        """A compressed set downloaded with one article missing, damaged, or wrong as only the par2 knows"""
        download = Download(tmp_path, fixture_files(*PACKED_VOLUMES), block_size=PAR2_BLOCK_SIZE)
        for article, data in download.articles:
            if (article.nzf.filename, article.data_begin) == ("packed.part02.rar", 6000):
                data = bytes(byte ^ 0xFF for byte in data)
                if kind == "unseen":
                    article.crc32 = crc32(data)
                    article.block_crcs = split_crcs(data, 6000, PAR2_BLOCK_SIZE)
                else:
                    fail(article)
                if kind == "missing":
                    continue
            download.write([(article, data)])
        download.finish_files()
        self.add_parfiles(download, "packed", "packed.par2", "packed.vol00+30.par2")
        download.nzo.par2packs["packed"] = parse_par2_file(download.path("packed.par2"), {})[1]
        download.nzo.repair = download.nzo.delete = download.nzo.pp_active = True
        return download

    @pytest.mark.parametrize("kind, decodes", [("missing", 1), ("damaged", 2), ("unseen", 2)])
    def test_a_compressed_set_is_repaired_and_decoded_from_its_mapped_volumes(
        self, tmp_path, complete_dir, kind, decodes
    ):
        start = mappedextraction.Decoder.start
        with (
            mock.patch.object(mappedextraction.Decoder, "start", autospec=True, side_effect=start) as started,
            mock.patch.object(mappedextraction, "write_volume_file") as write_volume_file,
        ):
            download = self.packed_job(tmp_path, complete_dir, kind)
            storage = self.process_job(download.nzo, repair=True)

        assert download.nzo.status == Status.COMPLETED
        assert tree(storage) == PACKED
        assert started.call_count == decodes
        write_volume_file.assert_not_called()

    def damaged_job(
        self, tmp_path, complete_dir, setname: str, failed, wrong=(), article_size=200, kind="missing", left_out=None
    ) -> Download:
        """A set downloaded with the (volume, offset) articles missing or damaged, or wrong as only the par2 knows"""
        names, parfiles = {
            "set": (VOLUMES, ("set.par2", "set.vol00+04.par2", "set.vol04+30.par2")),
            "packed": (PACKED_VOLUMES, ("packed.par2", "packed.vol00+30.par2")),
        }[setname]
        download = Download(tmp_path, fixture_files(*names), article_size=article_size, block_size=PAR2_BLOCK_SIZE)
        # Nothing of it arrived
        download.nzo.files = [nzf for nzf in download.nzo.files if nzf.filename != left_out]
        for article, data in download.articles:
            if article.nzf.filename == left_out:
                article.failed = True
                continue
            key = (names.index(article.nzf.filename), article.data_begin)
            if key in failed:
                fail(article)
                if kind == "missing":
                    continue
            if key in failed or key in wrong:
                data = bytes(byte ^ 0xFF for byte in data)
            if key in wrong:
                article.crc32 = crc32(data)
                article.block_crcs = split_crcs(data, article.data_begin, PAR2_BLOCK_SIZE)
            download.write([(article, data)])
        download.finish_files()
        self.add_parfiles(download, setname, *parfiles)
        download.nzo.par2packs[setname] = parse_par2_file(download.path(parfiles[0]), {})[1]
        return download

    def test_a_set_with_a_volume_that_never_arrived_is_repaired_as_files(self, tmp_path, complete_dir):
        download = self.damaged_job(tmp_path, complete_dir, "set", failed=(), left_out="set.part03.rar")
        storage = self.process_job(download.nzo, repair=True)

        assert not download.nzo.mapped_sets.sets
        assert download.nzo.status == Status.COMPLETED
        assert tree(storage) == MEMBERS

    # One article of 200 bytes in each of 42 blocks, spread over the offsets within a block
    SPREAD = {(volume, block * 1000 + block % 5 * 200) for volume in (1, 2, 3) for block in range(1, 15)}

    @pytest.mark.parametrize("setname", ["set", "packed"])
    def test_a_set_with_more_damaged_blocks_than_recovery_blocks_is_repaired(self, tmp_path, complete_dir, setname):
        download = self.damaged_job(tmp_path, complete_dir, setname, self.SPREAD)

        with mock.patch.object(mappedextraction, "write_volume_file") as write_volume_file:
            storage = self.process_job(download.nzo, repair=True)

        assert download.nzo.status == Status.COMPLETED
        assert tree(storage) == {"set": MEMBERS, "packed": PACKED}[setname]
        write_volume_file.assert_not_called()

    @pytest.mark.parametrize("setname", ["set", "packed"])
    def test_a_repair_from_damaged_ranges_that_does_not_verify_is_done_from_whole_blocks(
        self, tmp_path, complete_dir, caplog, setname
    ):
        # They share a block
        download = self.damaged_job(tmp_path, complete_dir, setname, {(1, 6000)}, {(1, 3000)}, article_size=3000)

        storage = self.process_job(download.nzo, repair=True)

        assert "from damaged ranges did not verify" in caplog.text
        assert download.nzo.status == Status.COMPLETED
        assert tree(storage) == {"set": MEMBERS, "packed": PACKED}[setname]

    @pytest.mark.parametrize("kind", ["missing", "damaged"])
    def test_a_decode_is_not_started_again_when_whole_blocks_can_not_be_repaired(
        self, tmp_path, complete_dir, caplog, kind
    ):
        # Not over the headers of the later members
        failed = self.SPREAD - {(1, 5000), (1, 6200), (2, 11200)}
        wrong = {(volume, offset + 200) for volume, offset in failed}
        download = self.damaged_job(tmp_path, complete_dir, "packed", failed, wrong, kind=kind)
        decoder = download.nzo.mapped_sets.sets["packed"].decoder
        if kind == "damaged":
            decoder.join(10)
            assert decoder.error
        discard = par2repair.discard

        def wait_and_discard(*args):
            # It has read what was rebuilt wrong
            decoder.join(10)
            assert decoder.error
            discard(*args)

        with (
            mock.patch.object(par2repair, "discard", wait_and_discard),
            mock.patch.object(mappedextraction.Decoder, "start", autospec=True) as started,
        ):
            self.process_job(download.nzo, repair=True)

        assert "from damaged ranges did not verify" in caplog.text
        assert "not enough repair blocks" in download.nzo.fail_msg
        assert download.nzo.status == Status.FAILED
        started.assert_not_called()

    def test_a_decode_waits_while_its_job_fetches_more_recovery_blocks(self, tmp_path, complete_dir):
        download = self.packed_job(tmp_path, complete_dir, "missing")
        (decoder,) = decoders()
        with (
            mock.patch.multiple(postproc, parring=lambda nzo: (False, True), notifier=mock.DEFAULT),
            mock.patch.object(sabnzbd, "NzbQueue", create=True),
        ):
            assert not postproc.process_job(download.nzo)
        assert decoders() == [decoder]

        storage = self.process_job(download.nzo, repair=True)

        assert decoder.files
        assert download.nzo.status == Status.COMPLETED
        assert tree(storage) == PACKED

    def test_a_compressed_set_that_can_not_be_repaired_is_left_as_its_volumes(self, tmp_path, complete_dir):
        download = self.packed_job(tmp_path, complete_dir, "missing")
        os.remove(download.path("packed.vol00+30.par2"))
        self.process_job(download.nzo, repair=True)

        assert download.nzo.status == Status.FAILED
        assert "not enough repair blocks" in download.nzo.fail_msg
        assert set(PACKED_VOLUMES) <= tree(download.nzo.download_path).keys()
        assert decoders() == []

    def test_a_compressed_set_with_a_volume_the_par2_names_otherwise_is_repaired_as_files(
        self, tmp_path, complete_dir, monkeypatch
    ):
        download = self.packed_job(tmp_path, complete_dir, "missing")
        par2pack = download.nzo.par2packs["packed"]
        par2pack["other.rar"] = par2pack.pop("packed.part03.rar")
        monkeypatch.setattr(mappedextraction, "write_volume_file", mock.Mock(wraps=mappedextraction.write_volume_file))
        storage = self.process_job(download.nzo, repair=True)

        assert mappedextraction.write_volume_file.call_count == len(PACKED_VOLUMES)
        assert download.nzo.status == Status.COMPLETED
        assert tree(storage) == PACKED

    def test_a_job_cancelled_during_its_repair_ends_its_decode(self, tmp_path, complete_dir, caplog):
        download = self.packed_job(tmp_path, complete_dir, "missing")

        def cancelled(nzo):
            mappedextraction.close(nzo)
            nzo.pp_active = False
            return True, False

        with mock.patch.object(postproc, "parring", cancelled):
            self.process_job(download.nzo, repair=True)

        assert "Post Processing Failed" not in caplog.text
        assert download.nzo.fail_msg == "Post-processing was aborted"
        wait_for(lambda: not decoders())

    def test_a_job_cancelled_while_it_waits_its_turn_is_still_post_processed(self, tmp_path, complete_dir):
        download = self.packed_job(tmp_path, complete_dir, "missing")
        download.nzo.nzo_id = "waiting"
        download.nzo.pp_active = False
        with mock.patch.object(postproc.PostProcessor, "load"):
            post_processor = postproc.PostProcessor()
        post_processor.history_queue = [download.nzo]

        assert post_processor.cancel_pp(["waiting"])

        folder = self.process_job(download.nzo, repair=True)
        assert not download.nzo.fail_msg
        assert tree(folder) == PACKED

    @pytest.mark.parametrize("cut_short", [(postproc, "parring"), (mappedextraction, "decode_stopped")])
    def test_post_processing_that_a_shutdown_cuts_short_starts_over(
        self, tmp_path, monkeypatch, complete_dir, cut_short
    ):
        download = self.packed_job(tmp_path, complete_dir, "missing")
        sabnzbd.Downloader.resume_from_postproc = mock.Mock()
        # The stand-ins for its par2 files do not load again
        parfiles = download.nzo.extrapars.copy()
        with mock.patch.dict(download.nzo.extrapars, clear=True):
            saved = pickle.dumps(download.nzo)
        run = getattr(*cut_short)

        def shut_down(nzo, *args):
            if args != ([],):
                monkeypatch.setattr(sabnzbd, "__SHUTTING_DOWN__", True)
                post_processor.stop()
                mappedextraction.close(nzo)
            return run(nzo, *args)

        with (
            mock.patch.multiple(postproc.PostProcessor, load=mock.DEFAULT, save=mock.DEFAULT),
            mock.patch.object(*cut_short, shut_down),
            mock.patch.object(sabnzbd, "NzbQueue", create=True),
            mock.patch.object(sabnzbd, "db_pool", create=True) as db_pool,
        ):
            post_processor = postproc.PostProcessor()
            post_processor.process(download.nzo)
            post_processor.run()

        db_pool.connection.assert_not_called()
        assert post_processor.history_queue == [download.nzo]
        assert os.listdir(complete_dir) == ["_UNPACK_job"]

        monkeypatch.setattr(sabnzbd, "__SHUTTING_DOWN__", False)
        nzo = RestrictedUnpickler(io.BytesIO(saved)).load()
        nzo.extrapars = parfiles
        mappedextraction.reopen(nzo)
        assert tree(self.process_job(nzo, repair=True)) == PACKED
        assert nzo.status == Status.COMPLETED

    @pytest.mark.parametrize("setname, failed, repair", [("set", (), False), ("packed", ((1, 6000),), True)])
    def test_a_job_that_is_no_longer_unpacked_is_left_as_its_volumes(
        self, tmp_path, complete_dir, setname, failed, repair
    ):
        download = self.damaged_job(tmp_path, complete_dir, setname, failed, article_size=3000)

        storage = self.process_job(download.nzo, repair=repair, unpack=False)

        assert download.nzo.status == Status.COMPLETED
        left = {name: data for name, data in tree(storage).items() if not name.endswith(".par2")}
        assert left == download.volumes

    def failed_job(self, tmp_path, complete_dir, failed: Optional[str], missing: int = 0) -> tuple[Download, str]:
        """A job that failed with all but the last articles, returns the folder history gets"""
        download = Download(tmp_path, build_set(MEMBERS))
        sorter = SimpleNamespace(sorter_active=False)
        final_path = os.path.join(complete_dir, "job")
        if not cfg.folder_rename():
            os.rename(download.extraction_path, final_path)
            download.extraction_path = final_path
        download.nzo.unpack_dir_info = (download.extraction_path, final_path, sorter, False, None)
        articles = download.articles
        for article, _ in articles[len(articles) - missing :]:
            article.failed = True
        download.write(articles[: len(articles) - missing])
        download.finish_files()
        return download, self.process_job(download.nzo, failed)

    def retry(self, download: Download) -> tuple[NzbObject, int]:
        """Retry the job and download what it still needs, returns the number of articles that was"""
        sabnzbd.Assembler = Assembler()
        pieces = {(article.nzf.filename, article.data_begin): data for article, data in download.articles}
        nzo = self.retried(download)
        fetched = []
        for nzf in nzo.files_table.values():
            nzf.file_size = len(download.volumes[nzf.filename])
            offset = 0
            for article in nzf.decodetable:
                data = pieces[nzf.filename, offset]
                article.data_begin = offset
                article.data_size = article.decoded_size = len(data)
                offset += len(data)
                if not article.on_disk:
                    fetched.append((article, data))
        download.fetch(fetched)
        return nzo, len(fetched)

    @pytest.mark.parametrize("value, folder_rename", [("failed", True), ("job", True), ("job", False)])
    def test_a_failed_job_deleted_from_history_with_its_files_leaves_no_failed_folder(
        self, tmp_path, monkeypatch, complete_dir, value, folder_rename
    ):
        monkeypatch.setattr(cfg.folder_rename, "get", lambda: folder_rename)
        monkeypatch.setattr(cfg.download_dir, "get_clipped_path", lambda: str(tmp_path))
        download, storage = self.failed_job(tmp_path, complete_dir, "verify", missing=3)
        os.rename(download.nzo.admin_path, os.path.join(download.nzo.download_path, JOB_ADMIN))
        download.nzo.nzo_id = "job"
        history_db = FakeHistoryDB(os.path.join(tmp_path, "history.db"))
        history_db.add_history_db(download.nzo, storage, 1, "", "")
        db_pool = mock.MagicMock()
        db_pool.connection.return_value.__enter__.return_value = history_db
        monkeypatch.setattr(sabnzbd, "db_pool", db_pool, raising=False)
        monkeypatch.setattr(sabnzbd.PostProcessor, "get_path", lambda nzo_id: None, raising=False)

        _api_history_delete(value, {"del_files": "1"})
        history_db.close()

        assert not os.path.exists(download.nzo.download_path)
        # Only one with the failed name
        assert os.path.exists(storage) is not folder_rename

    @pytest.mark.parametrize("ignore_samples", [False, True])
    @pytest.mark.parametrize("failed, missing", [("verify", 0), ("verify", 9), ("unpack", 0), ("unpack", 9)])
    def test_a_failed_job_is_kept_for_a_retry_to_carry_on_from(
        self, tmp_path, monkeypatch, complete_dir, failed, missing, ignore_samples
    ):
        monkeypatch.setattr(cfg.ignore_samples, "get", lambda: ignore_samples)
        download, storage = self.failed_job(tmp_path, complete_dir, failed, missing)

        assert download.nzo.status == Status.FAILED
        assert os.listdir(complete_dir) == ["_FAILED_job"]
        assert storage == os.path.join(complete_dir, "_FAILED_job")
        assert os.path.exists(os.path.join(storage, "one.bin"))

        nzo, fetched = self.retry(download)
        assert fetched == missing
        storage = self.process_job(nzo)

        assert nzo.status == Status.COMPLETED
        assert os.listdir(complete_dir) == ["job"]
        assert storage == os.path.join(complete_dir, "job")
        assert tree(storage) == MEMBERS
        # What the quick check compares with the par2
        for nzf in nzo.files_table.values():
            nzf.finalize_crc32()
            assert nzf.crc32 == crc32(download.volumes[nzf.filename])

    @pytest.mark.parametrize("level, members", [(0, MEMBERS), (3, COMPRESSIBLE)])
    def test_a_retry_downloads_what_a_complete_set_never_received(self, tmp_path, complete_dir, level, members):
        volumes = build_set(members, level=level, recovery_percent=20)
        download = Download(tmp_path, volumes, article_size=1000)
        # Only part of the recovery record of a volume
        lost = next(
            article
            for article, _ in download.articles
            if (article.nzf.filename, article.data_begin) == ("set.part02.rar", 15000)
        )
        lost.failed = True
        lost.crc32 = None
        download.write([(article, data) for article, data in download.articles if article is not lost])
        download.finish_files()
        wait_for(lambda: not decoders())
        download.end()
        assert download.nzo.mapped_sets.sets["set"].files
        self.process_job(download.nzo, "verify")

        nzo, fetched = self.retry(download)

        assert fetched == 1
        for nzf in nzo.files:
            assert nzf.mapped_volume.read(0, nzf.mapped_volume.size) == volumes[nzf.filename]
        storage = self.process_job(nzo)
        assert tree(storage) == members

    @pytest.mark.parametrize("missing", [0, 9])
    def test_a_retry_without_the_failed_folder_downloads_everything_again(self, tmp_path, complete_dir, missing):
        download, storage = self.failed_job(tmp_path, complete_dir, "verify", missing)
        shutil.rmtree(storage)

        nzo, fetched = self.retry(download)
        # The journals of an unfinished set still have the articles that are all headers
        assert fetched >= len(download.articles) - len(VOLUMES)
        self.process_job(nzo)

        assert nzo.status == Status.COMPLETED
        assert os.listdir(complete_dir) == ["job"]
        assert tree(os.path.join(complete_dir, "job")) == MEMBERS

    @pytest.mark.parametrize("folder_rename", [False, True])
    def test_a_completed_job_cancelled_at_the_last_moment_keeps_its_files(
        self, tmp_path, monkeypatch, complete_dir, folder_rename
    ):
        monkeypatch.setattr(cfg.folder_rename, "get", lambda: folder_rename)
        set_action_line = NzbObject.set_action_line

        def cancelled(nzo, action=None, msg=None):
            set_action_line(nzo, action, msg)
            nzo.pp_active = nzo.status != Status.RUNNING

        monkeypatch.setattr(NzbObject, "set_action_line", cancelled)
        monkeypatch.setattr(postproc, "make_script_path", lambda script: "script")
        monkeypatch.setattr(postproc, "external_processing", lambda *args: ("", 0))
        _, storage = self.failed_job(tmp_path, complete_dir, None)

        assert tree(storage) == MEMBERS

    def test_a_retry_that_fails_again_keeps_the_folder(self, tmp_path, complete_dir):
        download, storage = self.failed_job(tmp_path, complete_dir, "verify")
        nzo, _ = self.retry(download)

        assert self.process_job(nzo, "verify") == storage
        assert os.listdir(complete_dir) == ["_FAILED_job"]
        assert tree(storage) == MEMBERS

    def test_a_healthy_set_restarted_before_post_processing_is_verified_and_handed_over(self, tmp_path):
        download = Download(tmp_path, fixture_files(*VOLUMES), block_size=PAR2_BLOCK_SIZE)
        download.write(download.shuffled())
        download.finish_files()
        download.restart()
        download.nzo.finished_files = list(download.nzo.files)
        self.add_parfiles(download, "set", "set.par2")
        download.end()

        assert par2_repair(download.nzo, "set") == (False, True)

        download.unpacked()
        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestRestart:
    def test_a_job_restarted_mid_download_fetches_only_what_was_not_on_disk(self, tmp_path):
        download = Download(tmp_path, build_set(MEMBERS))
        articles = download.articles
        download.write(articles[: len(articles) // 2])
        unwritten = {(article.nzf.filename, article.data_begin) for article, _ in articles[len(articles) // 2 :]}

        download.restart()

        refetched = download.to_fetch()
        assert {(article.nzf.filename, article.data_begin) for article, _ in refetched} == unwritten
        download.fetch(refetched)
        download.finish_files()
        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []

    def test_a_restarted_job_opens_no_journal_until_it_is_written(self, tmp_path):
        download = Download(tmp_path, build_set(MEMBERS))
        download.write(download.articles[:-3])

        # A shutdown lets go of every handle
        for nzf in download.nzo.files:
            nzf.mapped_volume.close()

        download.restart()
        assert open_journals(download.nzo.admin_path) == []

        download.fetch(download.to_fetch())
        download.finish_files()
        assert tree(download.extraction_path) == MEMBERS

    @pytest.mark.parametrize("streamed", [False, True])
    def test_bytes_held_before_their_headers_are_fetched_again_after_a_restart(self, tmp_path, streamed):
        download = Download(tmp_path, build_set(MEMBERS))
        # The second volume in full, finished, before anything of the first
        second = [item for item in download.articles if item[0].nzf.filename == "set.part02.rar"]
        download.write(second)
        nzf = second[0][0].nzf
        Assembler.assemble(download.nzo, nzf, file_done=True, allow_non_contiguous=False, direct_write=True)
        assert nzf.assembled
        download.nzo.remove_nzf(nzf)
        assert download.nzo.mapped_sets.sets["set"].extraction.status().held
        for article, _ in second:
            article.decoded = not streamed

        download.restart()

        nzf = next(nzf for nzf in download.nzo.files if nzf.filename == "set.part02.rar")
        lost = [article for article in nzf.decodetable if not article.on_disk]
        assert lost and nzf not in download.nzo.finished_files and not nzf.assembled
        assert all(article in nzf.articles for article in lost)
        download.fetch(download.to_fetch())
        download.finish_files()
        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []

    def test_a_set_renamed_mid_download_is_mapped_again_under_its_new_names(self, tmp_path):
        volumes = build_set(MEMBERS)
        posted_names = {name: name.replace("set.", "posted.") for name in volumes}
        download = Download(tmp_path, volumes, posted_names=posted_names, named_late=frozenset(["set.part01.rar"]))
        articles = download.articles
        download.write(articles[: len(articles) // 2])

        download.restart()

        assert len(download.to_fetch()) == len(articles) - len(articles) // 2
        download.fetch(download.to_fetch())
        download.finish_files()
        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []

    def test_a_job_deleted_mid_download_leaves_nothing_of_its_mapped_sets_behind(self, tmp_path):
        download = Download(tmp_path, build_set(MEMBERS))
        articles = download.articles
        download.write(articles[: len(articles) * 2 // 3])
        assert os.path.exists(os.path.join(download.extraction_path, "one.bin"))
        assert glob.glob("*.rars-journal", root_dir=os.path.join(tmp_path, "admin"))

        download.nzo.purge_data()

        assert not os.path.exists(download.extraction_path)
        assert not glob.glob("*.rars-*", root_dir=os.path.join(tmp_path, "admin"))
        assert not os.path.exists(download.nzo.download_path)

    def test_a_deleted_job_leaves_a_folder_it_shares_with_other_jobs(self, tmp_path):
        download = Download(tmp_path, build_set(MEMBERS))
        download.nzo.unpack_dir_info = (download.extraction_path, download.extraction_path, None, True, None)
        other_job = os.path.join(download.extraction_path, "other.mkv")
        with open(other_job, "wb") as file:
            file.write(b"other")
        download.write(download.articles[:1])

        download.nzo.purge_data()

        assert not download.nzo.mapped_sets.sets
        assert os.path.exists(other_job)
