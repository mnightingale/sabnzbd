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
import struct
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
from sabnzbd import mappedextraction, newsunpack, par2repair, postproc
from sabnzbd.api import _api_history_delete
from sabnzbd.articlecache import ArticleCache
from sabnzbd.assembler import Assembler
from sabnzbd.constants import JOB_ADMIN, MEBI, Status
from sabnzbd.decoder import decode, decode_yenc
from sabnzbd.directunpacker import ACTIVE_UNPACKERS, DirectUnpacker
from sabnzbd.filesystem import RestrictedUnpickler
from sabnzbd.newsunpack import par2_repair, unpacker
from sabnzbd.nzb import Article, NzbFile, NzbObject
from sabnzbd.newswrapper import NewsWrapper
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


CLIP_ARTICLE_SIZE = 256 * 1024


@pytest.fixture(scope="module")
def clip() -> tuple[dict[str, bytes], dict[str, bytes]]:
    """A member that barely compresses, as video, large enough for its packed data to be made again from
    it, and the volumes of its set"""
    data = bytearray(random.Random(6).randbytes(18 << 20))
    for offset in range(0, len(data), 5000):
        data[offset : offset + 40] = b"a phrase that comes again now and again."
    members = {"clip.mkv": bytes(data)}
    return members, build_set(members, level=1, volume_size=3 << 20)


def split_crcs(data: bytes, offset: int, block_size: int) -> array.array:
    """The CRC of each piece between multiples of the par2 block size, as the decoder gives"""
    crcs = array.array("I")
    position = offset
    while position < offset + len(data):
        end = min((position // block_size + 1) * block_size, offset + len(data))
        crcs.append(crc32(data[position - offset : end - offset]))
        position = end
    return crcs


def par2_index(files: dict[str, bytes], block_size: int = PAR2_BLOCK_SIZE, recovery: bool = False) -> bytes:
    """A par2 set of these files without recovery blocks, or with one"""
    described = []
    for name, data in files.items():
        hash16k = hashlib.md5(data[:16384]).digest()
        length = struct.pack("<Q", len(data))
        raw_name = name.encode()
        file_id = hashlib.md5(hash16k + length + raw_name).digest()
        padded_name = raw_name.ljust(-(-len(raw_name) // 4) * 4, b"\0")
        checksums = b""
        for offset in range(0, len(data), block_size):
            block = data[offset : offset + block_size].ljust(block_size, b"\0")
            checksums += hashlib.md5(block).digest() + struct.pack("<I", crc32(block))
        described.append((file_id, hashlib.md5(data).digest() + hash16k + length + padded_name, checksums))
    described.sort()

    main = struct.pack("<QI", block_size, len(files)) + b"".join(file_id for file_id, _, _ in described)
    packets = [(b"PAR 2.0\0Main\0\0\0\0", main)]
    for file_id, description, checksums in described:
        packets.append((b"PAR 2.0\0FileDesc", file_id + description))
        packets.append((b"PAR 2.0\0IFSC\0\0\0\0", file_id + checksums))
    if recovery:
        # The one of exponent 0 is all blocks XORed
        block = 0
        for data in files.values():
            for offset in range(0, len(data), block_size):
                block ^= int.from_bytes(data[offset : offset + block_size].ljust(block_size, b"\0"), "little")
        packets.append((b"PAR 2.0\0RecvSlic", struct.pack("<I", 0) + block.to_bytes(block_size, "little")))
    index = b""
    for kind, body in packets:
        hashed = hashlib.md5(main).digest() + kind + body
        index += b"PAR2\0PKT" + struct.pack("<Q", 32 + len(hashed)) + hashlib.md5(hashed).digest() + hashed
    return index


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


def receive(decoder: sabctools.Decoder, article: Article, data: bytes, size: int):
    """The response with this article of a file of this size"""
    body, crc = sabctools.yenc_encode(data)
    begin = article.data_begin
    response = (
        f"222 0 <{article.article}>\r\n\r\n"
        f"=ybegin part=1 line=128 size={size} name={article.nzf.filename}\r\n"
        f"=ypart begin={begin + 1} end={begin + len(data)}\r\n"
    ).encode()
    response += body + f"\r\n=yend size={len(data)} part=1 pcrc32={crc:08x}\r\n.\r\n".encode()
    memoryview(decoder)[: len(response)] = response
    decoder.process(len(response))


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
        with_paths: bool = True,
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
                assert not with_paths or nzf.prepare_filepath()

    def path(self, name: str) -> str:
        return os.path.join(self.nzo.download_path, name)

    def decode_first_articles(self):
        """The first article of each file, decoded before anything is written"""
        for article, data in self.articles:
            if article.data_begin == 0:
                article.lowest_partnum = True
                decoder = sabctools.Decoder(1024 * 1024)
                receive(decoder, article, data, len(self.volumes[article.nzf.filename]))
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


class ObfuscatedDownload(Download):
    """A job posted under random names, with a par2 index that names its files once it has arrived"""

    def __init__(self, tmp_path, volumes: dict[str, bytes], index: Optional[bytes] = None, **options):
        files = {**volumes, "index.par2": index or par2_index(volumes)}
        posted_names = {name: random.Random(name).randbytes(16).hex() for name in volumes}
        posted_names["index.par2"] = "index.par2"
        options.setdefault("block_size", PAR2_BLOCK_SIZE)
        super().__init__(
            tmp_path, files, posted_names=posted_names, named_late=frozenset(files), with_paths=False, **options
        )
        # The recovery files post-processing gets
        self.parfiles = ()
        # By the name the par2 has for them
        self.by_name = dict(zip(files, self.nzo.files))
        self.names = {nzf.nzf_id: name for name, nzf in self.by_name.items()}
        self.nzo.repair = self.nzo.delete = True
        for article, _ in self.articles:
            article.decoded = False
        sabnzbd.Downloader.paused = True

    def save(self) -> bytes:
        for nzf in self.by_name.values():
            nzf.flush_writer()
        return pickle.dumps(self.nzo)

    def restart(self, saved: Optional[bytes] = None):
        """Load the job as it is, or as it was saved before a crash"""
        pieces = {(article.nzf.nzf_id, article.article): data for article, data in self.articles}
        unpack_dir_info = self.nzo.unpack_dir_info
        saved = saved or self.save()
        close_all_writers()
        WRITERS.clear()
        mappedextraction.close(self.nzo)
        self.nzo = RestrictedUnpickler(io.BytesIO(saved)).load()
        # A crash leaves the folder it extracted into to the job that had it
        self.nzo.unpack_dir_info = unpack_dir_info
        mappedextraction.reopen(self.nzo)
        self.nzo.reset_lost_articles()
        self.by_name = {self.names[nzf_id]: nzf for nzf_id, nzf in self.nzo.files_table.items()}
        self.articles = [
            (article, pieces[nzf.nzf_id, article.article])
            for nzf in self.by_name.values()
            for article in nzf.decodetable
        ]

    def of(self, *names: str) -> list[tuple[Article, bytes]]:
        """The articles of these files"""
        nzfs = [self.by_name[name] for name in names]
        return [(article, data) for article, data in self.articles if article.nzf in nzfs]

    def arrive(self, articles: list[tuple[Article, bytes]]):
        """Articles written as the article cache does, each made known to the assembler"""
        for article, data in articles:
            article.decoded = True
            self.write([(article, data)])
            sabnzbd.Assembler.process(self.nzo, article.nzf, article=article)
        self.run_assembler()

    @staticmethod
    def run_assembler():
        """What the assembler thread does with all it was given"""
        sabnzbd.Assembler.stop()
        sabnzbd.Assembler.run()
        assert sabnzbd.Assembler.queue.empty()

    def finish(self, *names: str):
        """The last pass over each of these files, all of their articles are in"""
        for name in names:
            nzf = self.by_name[name]
            self.nzo.remove_nzf(nzf)
            sabnzbd.Assembler.process(self.nzo, nzf, file_done=True)
        self.run_assembler()

    def load_index(self):
        self.arrive(self.of("index.par2"))
        self.finish("index.par2")

    def finish_volumes(self):
        """Every article that has not arrived yet does, out of order, and each volume is finished"""
        names = [name for name in self.volumes if name != "index.par2"]
        articles = [item for item in self.of(*names) if not item[0].decoded and not item[0].failed]
        random.Random(7).shuffle(articles)
        self.arrive(articles)
        self.finish(*(name for name in names if self.by_name[name] in self.nzo.files))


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
    sabnzbd.ArticleCache = SimpleNamespace(
        load_article=lambda article: None,
        purge_articles=lambda articles: None,
        lend=lambda extraction: None,
        take_back=lambda extraction: None,
    )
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


class PostProcessing:
    def add_parfiles(self, download: Download, setname: str, *names: str):
        """par2 files downloaded for the set"""
        for name in names:
            shutil.copy(os.path.join(FIXTURES, name), download.path(name))
            download.nzo.extrapars.setdefault(setname, []).append(
                SimpleNamespace(filename=name, completed=True, blocks=0)
            )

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

    def retried(self, download: Download, posted_names: Optional[dict[str, str]] = None) -> NzbObject:
        """The job a retry from history makes again from its NZB, over the same folder"""
        nzo = NzbObject("job.nzb")
        nzo.download_path = download.nzo.download_path
        nzo.unpack = True
        nzo.renames = download.nzo.renames
        for nzf in download.nzo.files_table.values():
            posted_name = (posted_names or {}).get(nzf.filename, nzf.filename)
            fresh = NzbFile(nzo.avg_date, f'"{posted_name}" yEnc (1/1)', [[None, None]], nzf.bytes, nzo)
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

    @pytest.fixture
    def complete_dir(self, tmp_path, monkeypatch) -> str:
        path = os.path.join(tmp_path, "complete")
        sorter = SimpleNamespace(sorter_active=False)
        monkeypatch.setattr(mappedextraction, "get_complete_directory", lambda nzo: (path, sorter, True))
        monkeypatch.setattr(postproc, "get_complete_directory", lambda nzo: (path, sorter, True))
        monkeypatch.setattr(postproc, "points_into_program_dir", lambda *args, **kwargs: False)
        monkeypatch.setattr(cfg.deobfuscate_final_filenames, "get", lambda: False)
        return path


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestRepair(PostProcessing):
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

    @pytest.mark.parametrize("restart", [False, True])
    def test_a_set_with_a_volume_only_named_by_its_yenc_header_is_unpacked_as_files(
        self, tmp_path, complete_dir, restart
    ):
        volumes = build_set(MEMBERS)
        volumes = {name.replace("set.", "Great.Movie."): data for name, data in volumes.items()}
        name = "Great.Movie.part03.rar"
        posted_names = {**dict(zip(volumes, volumes)), name: random.Random(name).randbytes(16).hex()}
        download = Download(
            tmp_path, volumes, posted_names=posted_names, named_late=frozenset(volumes), with_paths=False
        )
        (nzf,) = [nzf for nzf in download.nzo.files if nzf.filename == posted_names[name]]
        download.nzo.verify_nzf_filename(nzf, name)
        assert nzf.filename == name
        for nzf in download.nzo.files:
            assert nzf.prepare_filepath()
        articles = download.articles
        download.write(articles[::2])
        if restart:
            download.restart()

        download.fetch(download.to_fetch())
        download.finish_files()

        assert tree(self.process_job(download.nzo)) == MEMBERS
        assert download.nzo.status == Status.COMPLETED

    def waiting_over_a_restart(self, download: Download):
        """Load the job as the post-processor does that it waited for when SABnzbd was restarted"""
        pieces = {article.article: data for article, data in download.articles}
        nzo = download.nzo
        nzo.nzo_id = "waiting"
        for nzf in nzo.files:
            nzf.deleted = True
        nzo.files = []
        # The stand-ins for its par2 files do not load again
        parfiles, nzo.extrapars = nzo.extrapars, {}
        # Saved before the assembler wrote its last article
        nzo.finished_files[0].decodetable[-1].on_disk = False
        saved = pickle.dumps(nzo)
        mappedextraction.close(nzo)
        loaded = RestrictedUnpickler(io.BytesIO(saved)).load()
        loaded.extrapars = parfiles
        with (
            mock.patch.object(sabnzbd.filesystem, "load_admin", return_value=(3, [("waiting", "job/data")])),
            mock.patch.object(sabnzbd.filesystem, "load_data", return_value=loaded),
            mock.patch.object(postproc.PostProcessor, "save"),
        ):
            (download.nzo,) = postproc.PostProcessor().history_queue
        download.articles = [
            (article, pieces[article.article]) for nzf in download.nzo.finished_files for article in nzf.decodetable
        ]

    def test_a_job_waiting_to_be_post_processed_downloads_again_what_a_restart_lost(self, tmp_path, complete_dir):
        # Without its first header the rest of the volume and the ones after it are held
        download = self.damaged_job(tmp_path, complete_dir, "set", {(1, 0)}, article_size=3000)
        self.waiting_over_a_restart(download)

        with (
            mock.patch.object(sabnzbd, "NzbQueue", create=True) as nzb_queue,
            mock.patch.object(sabnzbd, "db_pool", create=True),
        ):
            assert postproc.process_job(download.nzo) is False
        nzb_queue.add.assert_called_once_with(download.nzo, quiet=True)
        assert {nzf.filename for nzf in download.nzo.files} >= set(VOLUMES[1:])
        download.fetch([(article, data) for article, data in download.articles if article in article.nzf.articles])
        download.finish_files()

        assert tree(self.process_job(download.nzo, repair=True)) == MEMBERS
        assert download.nzo.status == Status.COMPLETED

    def test_a_job_waiting_to_be_post_processed_that_lost_nothing_is_not_downloaded_again(self, tmp_path, complete_dir):
        download = self.damaged_job(tmp_path, complete_dir, "set", failed=(), article_size=3000)
        self.waiting_over_a_restart(download)

        assert tree(self.process_job(download.nzo, repair=True)) == MEMBERS
        assert download.nzo.files == []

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
class TestBarelyCompressible(PostProcessing):
    """A compressed set whose packed data is not kept once it is decoded, but made again from that"""

    @pytest.fixture(autouse=True)
    def no_decoder_left(self):
        yield
        assert decoders() == []

    def downloading(self, tmp_path, volumes: dict[str, bytes], missing: Optional[str] = None) -> Download:
        """A job of these volumes, the third article of one of them failed if given"""
        download = Download(tmp_path, volumes, article_size=CLIP_ARTICLE_SIZE, block_size=CLIP_ARTICLE_SIZE)
        download.nzo.repair = download.nzo.delete = download.nzo.pp_active = True
        for article, _ in download.articles:
            if (article.nzf.filename, article.data_begin) == (missing, 2 * CLIP_ARTICLE_SIZE):
                fail(article)
        return download

    def add_par2(self, download: Download):
        path = download.path("set.vol0+1.par2")
        with open(path, "wb") as file:
            file.write(par2_index(download.volumes, CLIP_ARTICLE_SIZE, recovery=True))
        parfile = SimpleNamespace(filename="set.vol0+1.par2", completed=True, blocks=0)
        download.nzo.extrapars["set"] = [parfile]
        download.nzo.par2packs["set"] = parse_par2_file(path, {})[1]

    def let_go_of(self, download: Download, *names: str) -> bool:
        """Whether the journals of these volumes only have a small part of them"""
        journals = [os.path.join(download.nzo.admin_path, f"{name}.rars-journal") for name in names]
        return all(os.path.getsize(path) * 4 < len(download.volumes[os.path.basename(path)[:-13]]) for path in journals)

    def read_back(self, download: Download) -> dict[str, bytes]:
        volumes = {nzf.filename: nzf.mapped_volume.read(0, nzf.mapped_volume.size) for nzf in download.nzo.files}
        for nzf in download.nzo.files:
            nzf.mapped_volume.close()
        return volumes

    @pytest.mark.parametrize("unseen", [False, True])
    def test_a_missing_or_wrong_article_is_repaired_from_volumes_that_were_let_go_of(
        self, tmp_path, complete_dir, clip, unseen
    ):
        members, volumes = clip
        names = list(volumes)
        missing = names[4]
        if unseen:
            missing = None
        download = self.downloading(tmp_path, volumes, missing=missing)
        self.add_par2(download)
        if unseen:
            # Wrong as only the par2 knows
            index = [i for i, (article, _) in enumerate(download.articles) if article.nzf.filename == names[4]][2]
            wrong, data = download.articles[index]
            data = bytes(byte ^ 0xFF for byte in data)
            download.articles[index] = (wrong, data)
            wrong.crc32 = crc32(data)
            wrong.block_crcs = split_crcs(data, wrong.data_begin, CLIP_ARTICLE_SIZE)

        download.receive_files(*download.nzo.files)
        wait_for(lambda: self.let_go_of(download, *names[:3]), timeout=10)
        with mock.patch.object(mappedextraction, "write_volume_file") as write_volume_file:
            self.process_job(download.nzo, repair=True)

        assert download.nzo.status == Status.COMPLETED
        assert tree(complete_dir) == {"job/clip.mkv": members["clip.mkv"]}
        write_volume_file.assert_not_called()

    @pytest.fixture
    def cache(self) -> ArticleCache:
        sabnzbd.ArticleCache = ArticleCache()
        sabnzbd.ArticleCache.new_limit(240 * MEBI)
        return sabnzbd.ArticleCache

    def test_what_waits_to_be_decoded_is_held_in_memory_lent_by_the_cache(self, tmp_path, clip, cache):
        members, volumes = clip
        names = list(volumes)
        download = self.downloading(tmp_path, volumes, missing=names[1])
        limit = cache.cache_info().cache_limit

        download.receive_files(download.nzo.files[0])
        lent = limit - cache.cache_info().cache_limit
        assert lent > sum(map(len, volumes.values()))
        download.receive_files(*download.nzo.files[1:])
        extraction = download.nzo.mapped_sets.sets["set"].extraction
        assert extraction.status().memory > sum(len(volumes[name]) for name in names[2:])
        journals = [os.path.join(download.nzo.admin_path, f"{name}.rars-journal") for name in names[2:]]
        assert sum(map(os.path.getsize, journals)) < 1024
        # The one that was missing comes from another server
        article, data = next((article, data) for article, data in download.articles if article.failed)
        article.failed = False
        download.write([(article, data)])
        wait_for(lambda: not decoders(), timeout=10)

        assert tree(download.extraction_path) == members
        assert extraction.status().memory == 0
        assert cache.cache_info().cache_limit == limit
        assert sum(map(os.path.getsize, journals)) < len(volumes[names[2]])
        assert self.read_back(download) == volumes

    @pytest.mark.parametrize("ends", ["deleted", "written out", "shut down"])
    def test_a_set_that_still_holds_data_keeps_its_memory_until_it_is_closed(self, tmp_path, clip, cache, ends):
        _, volumes = clip
        names = list(volumes)
        download = self.downloading(tmp_path, volumes, missing=names[1])
        limit = cache.cache_info().cache_limit
        download.receive_files(*download.nzo.files)
        extraction = download.nzo.mapped_sets.sets["set"].extraction

        extraction.finish()
        wait_for(lambda: not decoders(), timeout=10)
        assert extraction.status().memory > 0
        assert cache.cache_info().cache_limit < limit
        if ends == "written out":
            mappedextraction.finish(download.nzo)
            written = tree(download.nzo.download_path)
            assert [name for name in names if written[name] != volumes[name]] == [names[1]]
        else:
            mappedextraction.close(download.nzo, remove=ends == "deleted")

        assert cache.cache_info().cache_limit == limit

    def test_a_set_decoded_after_the_download_is_lent_nothing(self, tmp_path, monkeypatch, clip, cache):
        members, volumes = clip
        monkeypatch.setattr(cfg.direct_unpack, "get", lambda: False)
        download = self.downloading(tmp_path, volumes)
        download.receive_files(*download.nzo.files)
        with mock.patch.object(cache, "lend") as lend:
            mappedextraction.finish(download.nzo)

        lend.assert_not_called()
        assert tree(download.extraction_path) == members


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


KINDS = pytest.mark.parametrize("level, members", [(0, MEMBERS), (3, PACKED)], ids=["stored", "compressed"])


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestObfuscated(PostProcessing):
    @pytest.fixture(autouse=True)
    def folders(self, complete_dir, monkeypatch):
        monkeypatch.setattr(sabnzbd, "NzbQueue", SimpleNamespace(end_job=mock.Mock()), raising=False)
        yield
        for thread in threading.enumerate():
            if isinstance(thread, DirectUnpacker):
                thread.abort()

    @pytest.fixture
    def written_out(self, monkeypatch):
        """The volumes of mapped sets written as plain volume files"""
        write_volume_file = mock.Mock(wraps=mappedextraction.write_volume_file)
        monkeypatch.setattr(mappedextraction, "write_volume_file", write_volume_file)
        return write_volume_file

    @pytest.fixture
    def rar_extract(self, monkeypatch):
        """What is unpacked from volume files"""
        rar_extract = mock.Mock(wraps=newsunpack.rar_extract)
        monkeypatch.setattr(newsunpack, "rar_extract", rar_extract)
        return rar_extract

    PAR2_SETS = {
        "set": (VOLUMES, "set.par2", ("set.vol00+04.par2", "set.vol04+30.par2"), MEMBERS),
        "packed": (PACKED_VOLUMES, "packed.par2", ("packed.vol00+30.par2",), PACKED),
    }

    def repairable(self, tmp_path, setname: str, **options) -> ObfuscatedDownload:
        volumes, index, parfiles, _ = self.PAR2_SETS[setname]
        download = ObfuscatedDownload(tmp_path, fixture_files(*volumes), index=fixture_files(index)[index], **options)
        download.parfiles = parfiles
        return download

    def processed(self, download: ObfuscatedDownload) -> dict[str, bytes]:
        """What post-processing the job leaves in the complete folder"""
        download.nzo.removed_from_queue = True
        self.add_parfiles(download, "index", *download.parfiles)
        storage = self.process_job(download.nzo, repair=True)
        assert download.nzo.status == Status.COMPLETED, download.nzo.fail_msg
        return tree(storage)

    @KINDS
    def test_a_set_is_extracted_by_the_names_in_the_par2_index(
        self, tmp_path, written_out, rar_extract, level, members
    ):
        download = ObfuscatedDownload(tmp_path, build_set(members, level=level))

        download.load_index()
        download.finish_volumes()

        assert os.listdir(download.nzo.download_path) == ["index.par2"]
        assert self.processed(download) == members
        written_out.assert_not_called()
        rar_extract.assert_not_called()

    def test_two_sets_in_one_par2_index_are_mapped_as_two(self, tmp_path, written_out, rar_extract):
        other = {"other.bin": random.Random(9).randbytes(40_000)}
        volumes = build_set(MEMBERS)
        for name, data in build_set(other).items():
            volumes[name.replace("set.", "second.")] = data
        download = ObfuscatedDownload(tmp_path, volumes)

        download.load_index()
        download.finish_volumes()

        assert sorted(download.nzo.mapped_sets.sets) == ["second", "set"]
        assert self.processed(download) == {**MEMBERS, **other}
        written_out.assert_not_called()
        rar_extract.assert_not_called()

    def test_a_volume_that_has_its_name_from_a_yenc_header_is_placed(self, tmp_path, written_out):
        volumes = build_set(MEMBERS)
        volumes = {name.replace("set.", "Great.Movie."): data for name, data in volumes.items()}
        download = ObfuscatedDownload(tmp_path, volumes)
        name = "Great.Movie.part03.rar"
        nzf = download.by_name[name]
        # As a later article of the file is decoded before its first
        download.nzo.verify_nzf_filename(nzf, name)
        assert nzf.filename == name

        download.load_index()
        download.finish_volumes()

        assert nzf.filename == name
        assert self.processed(download) == MEMBERS
        written_out.assert_not_called()

    @staticmethod
    def stream_all(download: ObfuscatedDownload, articles: list[tuple[Article, bytes]]):
        """Articles that decoder streams wrote, which are never in memory as a whole"""
        download.arrive(articles)
        for article, _ in articles:
            article.decoded = False

    def assert_not_mapped(self, download: ObfuscatedDownload, reason: str, caplog):
        """The job is unpacked from plain volume files, and the log says why"""
        assert reason in caplog.text
        assert all(nzf.mapped_volume is None for nzf in download.by_name.values())
        assert self.processed(download) == MEMBERS

    def test_a_set_with_a_finished_volume_is_not_mapped(self, tmp_path, caplog):
        download = ObfuscatedDownload(tmp_path, build_set(MEMBERS))
        download.arrive(download.of("set.part05.rar"))
        download.finish("set.part05.rar")

        download.load_index()
        download.finish_volumes()

        self.assert_not_mapped(download, "Not mapping RAR set set of job, a volume has already finished", caplog)

    @pytest.mark.parametrize(
        "setting, reason",
        [("direct_write", "direct_write is off"), ("flat_unpack", "flat_unpack is on")],
    )
    def test_a_set_is_not_mapped_with_settings_it_does_not_work_with(
        self, tmp_path, monkeypatch, caplog, setting, reason
    ):
        monkeypatch.setattr(getattr(cfg, setting), "get", lambda: setting == "flat_unpack")
        volumes = build_set(MEMBERS)
        download = ObfuscatedDownload(tmp_path, volumes)

        download.load_index()
        download.finish_volumes()

        assert reason in caplog.text
        assert all(nzf.mapped_volume is None for nzf in download.by_name.values())
        plain = tree(download.nzo.download_path)
        assert {name: plain[name] for name in volumes} == volumes

    @pytest.mark.parametrize(
        "unpack, one_folder, reason",
        [(False, False, "the job is not unpacked"), (True, True, "the job has no folder of its own")],
    )
    def test_a_set_that_is_not_unpacked_in_a_folder_of_its_own_is_not_mapped(
        self, tmp_path, caplog, unpack, one_folder, reason
    ):
        volumes = build_set(MEMBERS)
        download = ObfuscatedDownload(tmp_path, volumes)
        download.nzo.unpack = unpack
        download.nzo.unpack_dir_info = (download.extraction_path, download.extraction_path, None, one_folder, None)

        download.load_index()
        download.finish_volumes()

        assert f"Not mapping RAR set set of job, {reason}" in caplog.text
        assert all(nzf.mapped_volume is None for nzf in download.by_name.values())
        plain = tree(download.nzo.download_path)
        assert {name: plain[name] for name in volumes} == volumes

    def test_a_job_that_is_not_yenc_is_not_mapped(self, tmp_path, caplog):
        download = ObfuscatedDownload(tmp_path, build_set(MEMBERS))
        download.by_name["set.part01.rar"].type = "uu"

        download.load_index()

        assert "Not mapping RAR set set of job, its files are not yEnc" in caplog.text
        assert not download.nzo.mapped_sets

    def test_a_retried_job_that_had_no_mapped_sets_is_not_mapped(self, tmp_path, caplog):
        download = ObfuscatedDownload(tmp_path, build_set(MEMBERS))
        download.nzo.reuse = download.nzo.download_path

        mappedextraction.restore(download.nzo)
        download.load_index()

        assert "Not mapping the RAR sets of job, a retry only carries on with those it had" in caplog.text
        assert not download.nzo.mapped_sets

    def test_a_set_only_a_second_par2_index_lists_is_not_mapped(self, tmp_path, caplog):
        volumes = build_set(MEMBERS)
        other = {
            name.replace("set.", "second."): random.Random(index).randbytes(5000) for index, name in enumerate(volumes)
        }
        download = ObfuscatedDownload(tmp_path, {**volumes, **other}, index=par2_index(volumes))
        download.load_index()

        path = download.path("other.par2")
        with open(path, "wb") as file:
            file.write(par2_index(other))
        nzf = NzbFile(download.nzo.avg_date, '"other.par2" yEnc (1/1)', [], 1, download.nzo)
        download.nzo.handle_par2(nzf, path)

        assert "Not mapping RAR set second of job, the job already has mapped sets" in caplog.text
        assert download.nzo.mapped_sets.from_par2 == {"set"}

    def test_a_set_listed_in_two_folders_is_not_mapped(self, tmp_path, caplog):
        volumes = build_set(MEMBERS)
        names = list(volumes)
        volumes = {
            f"{name}/{names[0]}": random.Random(index).randbytes(20_000) for index, name in enumerate(("one", "two"))
        }
        download = ObfuscatedDownload(tmp_path, volumes)

        download.load_index()

        assert "Not mapping RAR set set of job, it is listed in more than one folder" in caplog.text
        assert not download.nzo.mapped_sets

    def test_an_obfuscated_job_without_a_par2_index_is_not_mapped(self, tmp_path, caplog):
        download = ObfuscatedDownload(tmp_path, build_set(MEMBERS))
        assert "No RAR sets to map by the NZB names of job" in caplog.text

        download.finish_volumes()

        assert not download.nzo.mapped_sets
        assert all(nzf.mapped_volume is None for nzf in download.by_name.values())

    def test_with_the_special_off_nothing_is_mapped_or_logged(self, tmp_path, monkeypatch, caplog):
        monkeypatch.setattr(cfg.mapped_extraction, "get", lambda: False)
        download = ObfuscatedDownload(tmp_path, build_set(MEMBERS))

        download.load_index()
        download.finish_volumes()

        assert "RAR sets to map" not in caplog.text
        self.assert_not_mapped(download, "", caplog)

    @pytest.fixture
    def taken_in(self, monkeypatch) -> dict[str, Optional[list[tuple[int, int]]]]:
        """The ranges read back from the plain file of each volume that was mapped, None without a file"""
        taken_in = {}
        volume = rars.MappedExtraction.volume

        def record(extraction, path, *args, present=None, **kwargs):
            taken_in[os.path.basename(path)] = present
            return volume(extraction, path, *args, present=present, **kwargs)

        monkeypatch.setattr(rars.MappedExtraction, "volume", record)
        return taken_in

    @pytest.mark.parametrize("yenc_name", [False, True], ids=["posted name", "name from yEnc"])
    @KINDS
    def test_volumes_already_begun_are_taken_into_their_set(
        self, tmp_path, written_out, rar_extract, taken_in, level, members, yenc_name
    ):
        volumes = build_set(members, level=level)
        volumes = {name.replace("set.", "Great.Movie."): data for name, data in volumes.items()}
        first, second, *_ = names = list(volumes)
        download = ObfuscatedDownload(tmp_path, volumes)
        if yenc_name:
            for name in names:
                download.nzo.verify_nzf_filename(download.by_name[name], name)
        # Two runs of articles of one volume are on disk, and a file is there for another with nothing written
        begun = download.of(first)
        download.arrive([begun[0], begun[3], begun[4]])
        assert download.by_name[second].prepare_filepath()
        Assembler.open(download.by_name[second], True)
        plain = [download.by_name[name].filepath for name in (first, second)]
        assert all(map(os.path.exists, plain))

        download.load_index()
        download.finish_volumes()

        assert taken_in == {**dict.fromkeys(names), first: [(0, 3000), (9000, 6000)], second: []}
        assert [nzf.filename for nzf in download.by_name.values()] == [*names, "index.par2"]
        assert not any(map(os.path.exists, plain))
        assert self.processed(download) == members
        written_out.assert_not_called()
        rar_extract.assert_not_called()

    def test_a_volume_with_a_path_but_no_file_yet_is_mapped(self, tmp_path, written_out, taken_in):
        volumes = build_set(MEMBERS)
        download = ObfuscatedDownload(tmp_path, volumes)
        for name in volumes:
            assert download.by_name[name].prepare_filepath()

        download.load_index()
        download.finish_volumes()

        assert taken_in == dict.fromkeys(volumes)
        assert self.processed(download) == MEMBERS
        written_out.assert_not_called()

    @pytest.fixture
    def streaming(self, monkeypatch) -> mock.Mock:
        """Articles are streamed to their file where that is allowed. Returns what registers each one"""
        monkeypatch.setattr(cfg.direct_decode, "get", lambda: True)
        monkeypatch.setattr(sabnzbd, "WriteMonitor", SimpleNamespace(allow_direct_decode=True), raising=False)
        cached = {}
        sabnzbd.ArticleCache.save_article = cached.__setitem__
        sabnzbd.ArticleCache.load_article = lambda article: cached.pop(article, None)
        register_article = mock.Mock(
            side_effect=lambda article, success: sabnzbd.Assembler.process(
                article.nzf.nzo, article.nzf, article=article
            )
        )
        sabnzbd.NzbQueue.register_article = register_article
        return register_article

    def respond(self, download: ObfuscatedDownload, decoder: sabctools.Decoder, article: Article, data: bytes):
        """The article arrives, for the assembler to act on"""
        receive(decoder, article, data, article.nzf.file_size)
        decode(article, next(decoder))
        download.run_assembler()

    def test_a_volume_being_streamed_is_taken_in_once_its_streams_end(self, tmp_path, streaming, written_out, taken_in):
        download = ObfuscatedDownload(tmp_path, build_set(MEMBERS))
        name = "set.part02.rar"
        nzf = download.by_name[name]
        first, waiting, *streamed, last, _ = download.of(name)
        download.arrive([first])
        decoder = sabctools.Decoder(1024 * 1024)
        for article, _ in streamed:
            writer = NewsWrapper.article_sink(None, article)
            assert writer is not None
            decoder.expect(article, writer)
        del writer

        download.load_index()
        assert nzf.mapped_volume is None
        # One requested now arrives before they do, on another connection
        other = sabctools.Decoder(1024 * 1024)
        assert NewsWrapper.article_sink(None, waiting[0]) is None
        other.expect(waiting[0], None)
        self.respond(download, other, *waiting)
        for article, data in streamed:
            assert NewsWrapper.article_sink(None, last[0]) is None
            self.respond(download, decoder, article, data)

        assert nzf.mapped_volume is not None
        # Not with the one that waited in the article cache
        assert taken_in[name] == [(0, 3000), (6000, 6000)]
        assert waiting[0].on_disk
        # Streamed into the mapped volume from here on
        decoder.expect(last[0], NewsWrapper.article_sink(None, last[0]))
        assert WRITERS[nzf.nzf_id].in_use
        self.respond(download, decoder, *last)
        registered = [article for article, _ in (waiting, *streamed, last)]
        assert [call.args for call in streaming.call_args_list] == [(article, True) for article in registered]
        download.finish_volumes()
        assert self.processed(download) == MEMBERS
        written_out.assert_not_called()

    def test_a_volume_waits_for_a_stream_that_has_yet_to_begin(self, tmp_path, streaming, written_out, taken_in):
        download = ObfuscatedDownload(tmp_path, build_set(MEMBERS))
        name = "set.part02.rar"
        nzf = download.by_name[name]
        articles = download.of(name)
        download.arrive(articles[:1])
        article, data = articles[1]
        writer = NewsWrapper.article_sink(None, article)

        # Between the writer being chosen and the request being recorded
        download.load_index()
        assert nzf.mapped_volume is None
        decoder = sabctools.Decoder(1024 * 1024)
        decoder.expect(article, writer)
        del writer
        self.respond(download, decoder, article, data)

        assert taken_in[name] == [(0, 6000)]
        streaming.assert_called_once_with(article, True)
        download.finish_volumes()
        assert self.processed(download) == MEMBERS
        written_out.assert_not_called()

    def test_a_volume_whose_last_article_arrives_while_it_waits_is_taken_in_first(
        self, tmp_path, streaming, written_out, taken_in
    ):
        download = ObfuscatedDownload(tmp_path, build_set(MEMBERS))
        name = "set.part02.rar"
        articles = download.of(name)
        download.arrive(articles[:-1])
        article, data = articles[-1]
        decoder = sabctools.Decoder(1024 * 1024)
        decoder.expect(article, NewsWrapper.article_sink(None, article))
        download.load_index()

        receive(decoder, article, data, article.nzf.file_size)
        # Still held by what registers it as the assembler gets to the file
        response = next(decoder)
        decode(article, response)
        download.finish(name)

        assert taken_in[name] == [(0, len(download.volumes[name]))]
        assert article.nzf.assembled
        del response
        download.finish_volumes()
        assert self.processed(download) == MEMBERS
        written_out.assert_not_called()

    def test_an_article_whose_plain_write_failed_is_not_taken_in(self, tmp_path, streaming, taken_in, caplog):
        download = self.repairable(tmp_path, "set")
        name = "set.part02.rar"
        nzf = download.by_name[name]
        articles = download.of(name)
        download.arrive(articles[:3])

        # Queued writes of the second article that the disk had no room for
        class FailingWriter:
            in_use = closed = False

            def close(self):
                pass

            def flush(self):
                raise OSError(errno.ENOSPC, "No space left on device")

            def failed_ranges(self):
                return [(4000, 100)]

        WRITERS[nzf.nzf_id] = failing = FailingWriter()
        KEPT_WRITERS.append(failing)
        del failing

        download.load_index()

        assert "Disk error on creating file" in caplog.text
        assert taken_in[name] == [(0, 3000), (6000, 3000)]
        assert nzf.write_failed
        download.finish_volumes()
        assert self.processed(download) == MEMBERS

    @pytest.mark.parametrize("direct_unpack", [False, True])
    @pytest.mark.parametrize("volume", [0, 2, 4])
    @pytest.mark.parametrize("setname", ["set", "packed"])
    def test_a_set_with_a_volume_whose_first_article_failed_is_written_out_and_repaired(
        self, tmp_path, monkeypatch, written_out, rar_extract, setname, volume, direct_unpack
    ):
        monkeypatch.setattr(cfg.direct_unpack, "get", lambda: direct_unpack)
        download = self.repairable(tmp_path, setname, article_size=500)
        name = f"{setname}.part0{volume + 1}.rar"
        nzf = download.by_name[name]
        posted_name = nzf.filename
        nzf.md5of16k = None
        first, _ = download.of(name)[0]
        fail(first)

        download.load_index()
        download.finish_volumes()

        assert nzf.filename == posted_name and nzf.mapped_volume is None
        assert self.processed(download) == self.PAR2_SETS[setname][-1]
        assert written_out.call_count == 4
        rar_extract.assert_called_once()
        assert decoders() == []

    @pytest.mark.parametrize("refused_by, renamed", [("rars", True), ("rename", False), ("placing", False)])
    @pytest.mark.parametrize("volume", [0, 2])
    @pytest.mark.parametrize("setname", ["set", "packed"])
    def test_a_set_with_a_volume_that_can_not_be_taken_in_is_written_out(
        self, tmp_path, monkeypatch, written_out, rar_extract, setname, volume, refused_by, renamed
    ):
        download = self.repairable(tmp_path, setname)
        name = f"{setname}.part0{volume + 1}.rar"
        nzf = download.by_name[name]
        posted_name = nzf.filename
        download.arrive(download.of(name)[:2])
        if refused_by == "rars":
            add = rars.MappedExtraction.volume

            def refuse(extraction, path, *args, present=None, **kwargs):
                if present is not None:
                    raise rars.Error("refused")
                return add(extraction, path, *args, **kwargs)

            monkeypatch.setattr(rars.MappedExtraction, "volume", refuse)
        elif refused_by == "placing":
            # An article had no position of its own
            nzf.direct_written = False
        else:
            monkeypatch.setattr(mappedextraction, "renamer", mock.Mock(side_effect=OSError(errno.EACCES, "Denied")))

        download.load_index()
        assert nzf.mapped_volume is None
        assert (nzf.filename == name) is renamed and (nzf.filename == posted_name) is not renamed
        download.finish_volumes()

        assert nzf.mapped_volume is None
        # Its other volumes are never on disk for it
        assert not ACTIVE_UNPACKERS
        assert self.processed(download) == self.PAR2_SETS[setname][-1]
        assert written_out.call_count == 4
        rar_extract.assert_called_once()

    def test_a_set_short_of_a_volume_is_kept_when_its_job_already_failed(self, tmp_path, written_out):
        download = self.repairable(tmp_path, "set")
        download.load_index()
        download.arrive(download.of(*VOLUMES[:3]))
        download.nzo.fail_msg = "Aborted, cannot be completed"
        download.nzo.pp_active = True

        mappedextraction.finish(download.nzo)

        assert list(download.nzo.mapped_sets.sets) == ["set"]
        written_out.assert_not_called()

    @pytest.mark.parametrize("level, members, restart", [(0, MEMBERS, False), (0, MEMBERS, True), (3, PACKED, False)])
    def test_a_complete_set_that_par2_lists_another_volume_of_is_written_out(
        self, tmp_path, monkeypatch, level, members, restart
    ):
        # Decoded once the last volume was looked at
        finished = threading.Event()
        extract_rest = rars.MappedExtraction.extract_rest
        monkeypatch.setattr(
            rars.MappedExtraction, "extract_rest", lambda extraction: finished.wait(10) and extract_rest(extraction)
        )
        download = ObfuscatedDownload(tmp_path, build_set(members, level=level))
        download.load_index()
        download.finish_volumes()
        finished.set()
        wait_for(lambda: not decoders())
        assert tree(download.extraction_path) == members
        volumes = {name: data for name, data in download.volumes.items() if name != "index.par2"}
        if restart:
            download.restart()
        (pack,) = download.nzo.par2packs.values()
        pack["set.part99.rar"] = pack["set.part01.rar"]
        download.nzo.pp_active = True

        mappedextraction.finish(download.nzo, before_repair=True)

        plain = tree(download.nzo.download_path)
        assert {name: plain.get(name) for name in volumes} == volumes
        assert tree(download.extraction_path) == {}
        assert not download.nzo.mapped_sets.sets

    @pytest.mark.parametrize("job_password", [None, "other"])
    @pytest.mark.parametrize(
        "version, encrypt_headers", [("rar50", False), ("rar50", True), ("rar29", False), ("rar29", True)]
    )
    @KINDS
    def test_a_set_whose_password_is_only_in_the_password_file_is_unpacked_with_it(
        self, tmp_path, password_file, level, members, version, encrypt_headers, job_password
    ):
        volumes = build_set(
            members,
            level=level,
            password="secret",
            encrypt_headers=encrypt_headers,
            version=version,
        )
        password_file("wrong", "secret")
        download = ObfuscatedDownload(tmp_path, volumes)
        download.nzo.password = job_password

        download.load_index()
        download.finish_volumes()

        assert self.processed(download) == members

    @pytest.mark.parametrize("special", [False, True])
    @pytest.mark.parametrize("job_password", [None, "other"])
    @pytest.mark.parametrize("action", [1, 2])
    @pytest.mark.parametrize("version, encrypt_headers", [("rar50", False), ("rar50", True), ("rar29", True)])
    @KINDS
    def test_a_set_that_no_password_fits_pauses_or_aborts_the_job(
        self,
        tmp_path,
        monkeypatch,
        password_file,
        level,
        members,
        version,
        encrypt_headers,
        action,
        job_password,
        special,
    ):
        monkeypatch.setattr(cfg.mapped_extraction, "get", lambda: special)
        monkeypatch.setattr(cfg.pause_on_pwrar, "get", lambda: action)
        volumes = build_set(
            members,
            level=level,
            password="secret",
            encrypt_headers=encrypt_headers,
            version=version,
        )
        first = next(iter(volumes))
        password_file("wrong")
        download = ObfuscatedDownload(tmp_path, volumes)
        download.nzo.password = job_password

        download.load_index()
        download.arrive(download.of(first))
        assert bool(download.nzo.mapped_sets) is special
        download.finish(first)

        assert download.nzo.encrypted == 1
        assert (download.nzo.status == Status.PAUSED) is (action == 1)
        assert sabnzbd.NzbQueue.end_job.called is (action == 2)

    @pytest.mark.config({"pause_on_pwrar": 1})
    @pytest.mark.parametrize("version", ["rar50", "rar29"])
    @KINDS
    def test_a_set_that_the_job_password_fits_is_not_paused(
        self, tmp_path, written_out, rar_extract, level, members, version
    ):
        volumes = build_set(members, level=level, password="secret", version=version)
        download = ObfuscatedDownload(tmp_path, volumes)
        download.nzo.password = "secret"

        download.load_index()
        download.finish_volumes()

        assert download.nzo.status != Status.PAUSED
        assert self.processed(download) == members
        written_out.assert_not_called()
        rar_extract.assert_not_called()

    @pytest.mark.parametrize("fits", [False, True])
    def test_the_passwords_are_checked_on_a_first_article_decoded_once_its_set_is_known(
        self, tmp_path, password_file, written_out, fits
    ):
        volumes = build_set(MEMBERS, password="secret")
        password_file("wrong", *["secret"] * fits)
        download = ObfuscatedDownload(tmp_path, volumes)
        download.load_index()
        article, data = download.of("set.part01.rar")[0]
        article.lowest_partnum = True
        article.nzf.filename_checked = False
        decoder = sabctools.Decoder(1024 * 1024)
        receive(decoder, article, data, len(volumes["set.part01.rar"]))
        assert decode_yenc(article, next(decoder)) == data

        download.finish_volumes()

        assert (download.nzo.correct_password == "secret") is fits
        assert bool(download.nzo.mapped_sets.sets) is fits
        if fits:
            assert self.processed(download) == MEMBERS
        written_out.assert_not_called()

    @KINDS
    def test_a_job_restarted_before_its_index_is_loaded_takes_in_what_was_written(
        self, tmp_path, written_out, taken_in, level, members
    ):
        download = ObfuscatedDownload(tmp_path, build_set(members, level=level))
        download.arrive(download.of("set.part01.rar")[:2] + download.of("set.part02.rar")[1:2])

        download.restart()
        download.load_index()
        download.finish_volumes()

        assert taken_in["set.part01.rar"] == [(0, 6000)] and taken_in["set.part02.rar"] == [(3000, 3000)]
        assert self.processed(download) == members
        written_out.assert_not_called()

    @pytest.mark.parametrize(
        "arrived, size, last", [(2, 6000, False), (6, 16384, True)], ids=["downloading", "finished"]
    )
    def test_a_job_restarted_while_a_volume_waits_takes_it_in_afterwards(
        self, tmp_path, streaming, written_out, taken_in, arrived, size, last
    ):
        download = ObfuscatedDownload(tmp_path, build_set(MEMBERS))
        name = "set.part02.rar"
        articles = download.of(name)
        download.arrive(articles[:arrived])
        decoder = sabctools.Decoder(1024 * 1024)
        # Of an article that is asked for again after the restart
        decoder.expect(None, download.by_name[name].get_writer(stream=True))
        if not last:
            articles[2][0].decoded = False
        download.load_index()
        assert name not in taken_in
        if last:
            # Its last pass was still to come
            download.nzo.remove_nzf(download.by_name[name])

        download.restart()
        assert taken_in[name] == [(0, size)]
        download.finish_volumes()

        assert self.processed(download) == MEMBERS
        written_out.assert_not_called()

    @pytest.mark.parametrize("saved_before", ["the index", "it was taken in"])
    @pytest.mark.parametrize("name", ["set.part01.rar", "set.part02.rar"])
    def test_a_job_that_crashed_after_a_volume_was_taken_in_fetches_it_again(
        self, tmp_path, written_out, name, saved_before
    ):
        download = ObfuscatedDownload(tmp_path, build_set(MEMBERS))
        nzf = download.by_name[name]
        self.stream_all(download, download.of(name)[:3])
        saved = download.save()
        decoder = sabctools.Decoder(1024 * 1024)
        decoder.expect(None, nzf.get_writer(stream=True))
        download.load_index()
        if saved_before == "it was taken in":
            saved = download.save()
        # The stream ends, and the job is not saved again before the crash
        del decoder
        sabnzbd.Assembler.process(download.nzo, nzf)
        download.run_assembler()
        assert nzf.mapped_volume is not None

        download.restart(saved)

        nzf = download.by_name[name]
        assert not any(article.on_disk for article in nzf.decodetable)
        assert all(article in nzf.articles for article in nzf.decodetable[:3])
        if saved_before == "the index":
            download.load_index()
        download.finish_volumes()
        assert nzf.filename == name
        assert self.processed(download) == MEMBERS
        written_out.assert_not_called()

    @pytest.mark.parametrize("ending", ["deleted", "discarded"])
    def test_a_job_that_goes_while_a_volume_waits_leaves_nothing(self, tmp_path, streaming, caplog, ending):
        download = ObfuscatedDownload(tmp_path, build_set(MEMBERS))
        nzf = download.by_name["set.part02.rar"]
        download.arrive(download.of("set.part02.rar")[:2])
        decoder = sabctools.Decoder(1024 * 1024)
        decoder.expect(None, nzf.get_writer(stream=True))
        download.load_index()
        assert nzf.adopt_as

        if ending == "deleted":
            download.nzo.status = Status.DELETED
            download.nzo.purge_data()
        else:
            mappedextraction.discard(download.nzo)
        del decoder
        sabnzbd.Assembler.process(download.nzo, nzf, file_done=True)
        download.nzo.removed_from_queue = True
        download.run_assembler()

        assert "Fatal error in Assembler" not in caplog.text
        assert nzf.mapped_volume is None
        assert glob.glob(os.path.join(download.nzo.admin_path, "*.rars-*")) == []
        assert not os.path.exists(os.path.join(download.extraction_path, ".rars-mapped"))

    def test_a_failed_job_retried_from_history_carries_on_with_its_set(self, tmp_path, written_out, caplog):
        download = self.repairable(tmp_path, "set")
        posted_names = {name: nzf.filename for name, nzf in download.by_name.items()}
        lost, _ = download.of("set.part02.rar")[2]
        fail(lost)
        download.load_index()
        download.finish_volumes()
        self.process_job(download.nzo, "verify")
        assert download.nzo.status == Status.FAILED

        sabnzbd.Assembler = Assembler()
        pieces = {article.article: data for article, data in download.articles}
        caplog.clear()
        nzo = self.retried(download, posted_names)
        assert "Not mapping" not in caplog.text

        left = [article for nzf in nzo.files for article in nzf.decodetable if not article.on_disk]
        volumes = [article for article in left if not article.article.startswith("index")]
        assert [article.article for article in volumes] == [lost.article]
        (nzf,) = {article.nzf for article in volumes}
        assert nzf.filename == "set.part02.rar" and nzf.mapped_volume is not None
        nzf.mapped_volume.write(pieces[lost.article], 6000)
        nzo.pp_active = True
        mappedextraction.finish(nzo)
        assert tree(nzo.unpack_dir_info[0]) == MEMBERS
        written_out.assert_not_called()
