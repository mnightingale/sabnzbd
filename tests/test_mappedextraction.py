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
from types import SimpleNamespace
from typing import Iterable, Optional
from unittest import mock
from zlib import crc32

import pytest
import rars
import sabctools

import sabnzbd
import sabnzbd.cfg as cfg
from sabnzbd import mappedextraction, par2repair
from sabnzbd.assembler import Assembler
from sabnzbd.constants import Status
from sabnzbd.decoder import decode_yenc
from sabnzbd.filesystem import RestrictedUnpickler
from sabnzbd.newsunpack import par2_repair, unpacker
from sabnzbd.nzb import Article, NzbFile, NzbObject
from tests.testhelper import SAB_BASE_DIR

FIXTURES = os.path.join(SAB_BASE_DIR, "data", "mapped_extraction")
# The block size of the fixtures' par2 sets
PAR2_BLOCK_SIZE = 1024
VOLUMES = tuple(f"set.part0{number}.rar" for number in range(1, 6))


def fixture_files(*names: str) -> dict[str, bytes]:
    files = {}
    for name in names:
        with open(os.path.join(FIXTURES, name), "rb") as file:
            files[name] = file.read()
    return files


def contents(length: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(length)


MEMBERS = {
    "one.bin": contents(30_000, 1),
    "dir/two.bin": contents(200, 2),
    "three.bin": contents(45_000, 3),
}


def build_set(
    directory: str,
    members: dict[str, bytes],
    level: int = 0,
    volume_size: Optional[int] = 16384,
    password: Optional[str] = None,
    encrypt_headers: bool = False,
    version: str = "rar50",
) -> dict[str, bytes]:
    """The volumes of a RAR set by file name"""
    builder = rars.RarBuilder(
        version=version, level=level, volume_size=volume_size, password=password, encrypt_headers=encrypt_headers
    )
    for name, data in members.items():
        builder.add_bytes(data, name)
    os.makedirs(directory, exist_ok=True)
    paths = builder.write(os.path.join(directory, "set.part01.rar"))
    volumes = {}
    for path in paths:
        with open(path, "rb") as file:
            volumes[os.path.basename(path)] = file.read()
    return volumes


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
        self.nzo.unpack_dir_info = (self.extraction_path, None, None, False, None)

        self.articles: list[tuple[Article, bytes]] = []
        with mock.patch.object(NzbObject, "admin_path", new_callable=mock.PropertyMock) as admin_path:
            admin_path.return_value = os.path.join(tmp_path, "admin")
            os.mkdir(admin_path.return_value)
            for name, data in volumes.items():
                posted_name = posted_names[name] if posted_names else name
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
                        # The CRC of each piece between multiples of the par2 block size, as the decoder gives
                        article.block_size = block_size
                        article.block_crcs = array.array("I")
                        position = offset
                        while position < offset + len(piece):
                            end = min((position // block_size + 1) * block_size, offset + len(piece))
                            article.block_crcs.append(crc32(piece[position - offset : end - offset]))
                            position = end
                    nzf.decodetable.append(article)
                    self.articles.append((article, piece))

            # Found when the job is added
            mappedextraction.find_sets(self.nzo)
            for nzf in self.nzo.files:
                assert nzf.prepare_filepath()

    @property
    def nzfs(self) -> list[NzbFile]:
        return self.nzo.files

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
        for nzf in self.nzfs:
            Assembler.assemble(self.nzo, nzf, file_done=True, allow_non_contiguous=False, direct_write=True)
            sabnzbd.Assembler.clear_ready_bytes(nzf)
            if nzf.mapped_volume is not None:
                mappedextraction.file_done(self.nzo, nzf)
            self.nzo.finished_files.append(nzf)

    def shuffled(self, seed: int = 7) -> list[tuple[Article, bytes]]:
        articles = list(self.articles)
        random.Random(seed).shuffle(articles)
        return articles

    def restart(self):
        """Save the job, close its mapped sets as a shutdown does, and load it as a restart does"""
        pieces = {(article.nzf.filename, article.data_begin): data for article, data in self.articles}
        saved = pickle.dumps(self.nzo)
        mappedextraction.close(self.nzo)
        sabnzbd.Assembler = Assembler()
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


@pytest.fixture
def assembler(tmp_path, monkeypatch):
    monkeypatch.setattr(NzbObject, "admin_path", property(lambda nzo: os.path.join(tmp_path, "admin")))
    sabnzbd.Downloader = SimpleNamespace(paused=False)
    sabnzbd.ArticleCache = SimpleNamespace(load_article=lambda article: None, purge_articles=lambda articles: None)
    sabnzbd.Assembler = Assembler()
    monkeypatch.setattr(mappedextraction, "get_complete_directory", lambda nzo: (None, None, True))
    try:
        yield sabnzbd.Assembler
    finally:
        del sabnzbd.Downloader
        del sabnzbd.ArticleCache
        del sabnzbd.Assembler


@pytest.fixture
def password_file(tmp_path, monkeypatch):
    def write(*passwords: str):
        path = os.path.join(tmp_path, "passwords.txt")
        with open(path, "w") as file:
            file.write("\n".join(passwords))
        monkeypatch.setattr(cfg.password_file, "get_path", lambda: path)

    return write


@pytest.fixture
def expected(tmp_path):
    def extract(volumes: dict[str, bytes]) -> dict[str, bytes]:
        made = os.path.join(tmp_path, "made")
        out = os.path.join(tmp_path, "expected")
        with rars.RarFile(os.path.join(made, next(iter(volumes)))) as archive:
            archive.extractall(out)
        return tree(out)

    return extract


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestDuringDownload:
    def test_a_stored_set_written_out_of_order_is_extracted_with_no_volumes_left(self, tmp_path, expected):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))

        download.write(download.shuffled())
        download.finish_files()

        assert tree(download.extraction_path) == expected(download.volumes)
        assert os.listdir(download.nzo.download_path) == []

    def test_a_set_keeps_its_journals_in_the_job_admin_folder_until_it_is_extracted(self, tmp_path, expected):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        articles = download.shuffled()

        download.write(articles[:-1])
        assert sorted(glob.glob("*.rars-journal", root_dir=os.path.join(tmp_path, "admin"))) == sorted(
            f"{name}.rars-journal" for name in download.volumes
        )
        assert os.listdir(download.nzo.download_path) == []

        download.write(articles[-1:])
        download.finish_files()
        assert tree(download.extraction_path) == expected(download.volumes)
        assert glob.glob("*.rars-journal", root_dir=os.path.join(tmp_path, "admin")) == []

    def test_a_stored_set_assembled_in_order_from_the_cache_is_extracted(self, tmp_path, expected):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        cached = {article: bytearray(data) for article, data in download.articles}
        sabnzbd.ArticleCache.load_article = cached.get

        download.finish_files()

        assert tree(download.extraction_path) == expected(download.volumes)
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
        volumes = build_set(os.path.join(tmp_path, "made"), MEMBERS, password="secret", encrypt_headers=encrypt_headers)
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
        volumes = build_set(os.path.join(tmp_path, "made"), MEMBERS, password="secret", encrypt_headers=encrypt_headers)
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

    def test_a_set_the_par2_renames_once_its_first_volume_is_written_is_extracted_as_one(self, tmp_path, expected):
        volumes = build_set(os.path.join(tmp_path, "made"), MEMBERS)
        posted_names = {name: name.replace("set.", "posted.") for name in volumes}
        download = Download(tmp_path, volumes, posted_names=posted_names, named_late=frozenset(["set.part01.rar"]))

        download.write(download.shuffled())
        download.finish_files()

        assert tree(download.extraction_path) == expected(download.volumes)
        assert os.listdir(download.nzo.download_path) == []

    def test_a_set_streamed_before_its_type_is_known_is_extracted(self, tmp_path, expected):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        # The first article of each file opens its handle for the decoder to stream into
        for nzf in download.nzfs:
            nzf.type = None
            sabnzbd.Assembler.get_writer(nzf, stream=True)
            nzf.type = "yenc"

        download.write(download.shuffled())
        download.finish_files()

        assert tree(download.extraction_path) == expected(download.volumes)
        assert os.listdir(download.nzo.download_path) == []

    def test_the_first_article_of_a_volume_is_written_as_soon_as_it_is_decoded(self, tmp_path):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        article, _ = download.articles[0]
        article.lowest_partnum = True
        article.nzf.import_finished = True
        sabnzbd.Assembler.direct_write = True
        sabnzbd.Assembler.assembler_trigger = 1_000_000

        sabnzbd.Assembler.process(download.nzo, article.nzf, article=article)

        assert sabnzbd.Assembler.queue.qsize() == 1

    def test_no_volume_file_is_allocated_near_its_size_while_it_downloads(self, tmp_path):
        members = {"big.bin": contents(1_000_000, 4)}
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), members, volume_size=300_000), 50_000)
        # The first article of every file is fetched first, the rest in any order
        firsts = [(article, data) for article, data in download.articles if article.data_begin == 0]
        rest = [item for item in download.shuffled() if item not in firsts]

        # The set cannot end until its last article lands
        download.write(firsts + rest[:-1])

        for name, data in download.volumes.items():
            if os.path.exists(path := download.path(name)):
                assert os.stat(path).st_blocks * 512 < len(data) // 2

    @pytest.mark.parametrize("level", [0, 3])
    def test_a_finished_volume_does_not_keep_its_journal_open(self, tmp_path, level):
        members = {"text.txt": contents(60_000, 5).hex().encode()}
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), members, level=level))
        first, second = download.nzfs[:2]
        download.write([(article, data) for article, data in download.articles if article.nzf in (first, second)])
        assert open_journals(download.nzo.admin_path) == [first.filename, second.filename]

        sabnzbd.Assembler.clear_ready_bytes(first)
        mappedextraction.file_done(download.nzo, first)

        assert open_journals(download.nzo.admin_path) == [second.filename]

    def test_a_compressed_set_is_written_as_plain_volumes(self, tmp_path):
        compressible = {"text.txt": b"compressible text " * 5000, "other.txt": b"more words here " * 4000}
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), compressible, level=3))

        download.write(download.shuffled())
        download.finish_files()

        for name, data in download.volumes.items():
            with open(download.path(name), "rb") as file:
                assert file.read() == data
        assert tree(download.extraction_path) == {}


@pytest.mark.usefixtures("assembler")
class TestNotMapped:
    def written_as_plain_files(self, download: Download):
        download.write(download.shuffled())
        download.finish_files()
        for name, data in download.volumes.items():
            with open(download.path(name), "rb") as file:
                assert file.read() == data
        assert all(nzf.mapped_volume is None for nzf in download.nzfs)

    def test_with_the_special_off(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cfg.mapped_extraction, "get", lambda: False)
        self.written_as_plain_files(Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS)))

    @pytest.mark.usefixtures("mapped_on")
    def test_an_obfuscated_job(self, tmp_path):
        volumes = build_set(os.path.join(tmp_path, "made"), MEMBERS)
        obfuscated = {
            f"{random.Random(index).randbytes(12).hex()}": data for index, data in enumerate(volumes.values())
        }
        self.written_as_plain_files(Download(tmp_path, obfuscated))

    @pytest.mark.usefixtures("mapped_on")
    def test_a_job_that_is_not_unpacked(self, tmp_path):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        download.nzo.unpack = False
        self.written_as_plain_files(download)

    @pytest.mark.usefixtures("mapped_on")
    @pytest.mark.parametrize("version, encrypt_headers", [("rar50", False), ("rar50", True), ("rar29", False)])
    def test_a_set_no_password_is_known_to_fit(self, tmp_path, password_file, version, encrypt_headers):
        volumes = build_set(
            os.path.join(tmp_path, "made"), MEMBERS, password="secret", encrypt_headers=encrypt_headers, version=version
        )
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
        first = download.nzfs[0]
        download.write([(article, data) for article, data in download.articles if article.nzf is first])
        self.finish(download, first)

    @pytest.mark.config({"unwanted_extensions": ["exe"], "action_on_unwanted_extensions": 1})
    def test_an_unwanted_member_pauses_the_job_at_its_first_volume(self, tmp_path, queue):
        members = {"setup.exe": MEMBERS["dir/two.bin"], **MEMBERS}
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), members))

        self.first_volume_done(download)

        assert download.nzo.unwanted_ext == 1
        assert download.nzo.status == Status.PAUSED
        queue.end_job.assert_not_called()

        # Resumed by the user, who wants it after all
        download.nzo.resume()
        download.write([(article, data) for article, data in download.articles if not article.on_disk])
        self.finish(download, *download.nzfs[1:])

        assert download.nzo.status != Status.PAUSED
        assert tree(download.extraction_path) == members

    @pytest.mark.config({"unwanted_extensions": ["exe"], "action_on_unwanted_extensions": 2})
    def test_an_unwanted_member_aborts_the_job_and_leaves_nothing_extracted(self, tmp_path, queue):
        members = {"setup.exe": MEMBERS["dir/two.bin"], **MEMBERS}
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), members))

        self.first_volume_done(download)

        queue.end_job.assert_called_once_with(download.nzo)
        assert download.nzo.fail_msg
        assert not os.path.exists(download.extraction_path)
        assert glob.glob(os.path.join(download.nzo.admin_path, "*.rars-*")) == []

        # Volumes that finished before the job ended
        self.finish(download, *download.nzfs[1:])
        queue.end_job.assert_called_once_with(download.nzo)
        assert not os.path.exists(download.extraction_path)

    @pytest.mark.config({"pause_on_pwrar": 1})
    def test_a_rar_of_the_same_name_inside_pauses_the_job_as_encrypted(self, tmp_path):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), {"set.rar": MEMBERS["one.bin"]}))

        self.first_volume_done(download)

        assert download.nzo.encrypted == 1
        assert download.nzo.status == Status.PAUSED

    @pytest.mark.config({"pause_on_pwrar": 1})
    def test_a_set_whose_password_is_known_is_not_paused_as_encrypted(self, tmp_path, password_file):
        members = {"password.txt": MEMBERS["dir/two.bin"], **MEMBERS}
        volumes = build_set(os.path.join(tmp_path, "made"), members, password="secret", encrypt_headers=True)
        download = Download(tmp_path, volumes)
        password_file("secret")
        download.decode_first_articles()

        self.first_volume_done(download)

        assert download.nzo.mapped_sets.sets
        assert download.nzo.status != Status.PAUSED

    def test_a_volume_that_finishes_as_its_job_is_deleted_is_ignored(self, tmp_path, caplog):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        download.write(download.articles)
        mappedextraction.close(download.nzo, remove=True, discard=True)
        download.nzo.removed_from_queue = True

        self.finish(download, *download.nzfs)

        assert "Fatal error in Assembler" not in caplog.text

    def test_a_compressed_volume_that_can_not_be_written_is_left_to_post_processing(self, tmp_path):
        volumes = build_set(os.path.join(tmp_path, "made"), {"text.txt": b"compressible text " * 5000}, level=3)
        download = Download(tmp_path, volumes)
        download.write(download.articles)

        with mock.patch.object(rars.MappedVolume, "read", side_effect=OSError(errno.ENOSPC, "No space left")):
            self.finish(download, *download.nzfs)

        sabnzbd.Downloader.pause.assert_called()
        assert tree(download.nzo.download_path) == {}
        mappedextraction.finish(download.nzo)
        assert tree(download.nzo.download_path) == volumes


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestPostProcessing:
    @pytest.fixture(autouse=True)
    def post_processor(self, monkeypatch):
        monkeypatch.setattr(sabnzbd, "PostProcessor", SimpleNamespace(rar_cancellation=None), raising=False)

    def downloaded(self, tmp_path, volumes: dict[str, bytes]) -> Download:
        download = Download(tmp_path, volumes)
        download.write(download.shuffled())
        download.finish_files()
        download.nzo.pp_active = True
        download.nzo.delete = True
        mappedextraction.finish(download.nzo)
        return download

    def test_a_finished_stored_set_is_handed_over_without_extracting_it_again(self, tmp_path, expected):
        download = self.downloaded(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))

        with mock.patch("sabnzbd.newsunpack.rar_extract") as rar_extract:
            error, newfiles = unpacker(download.nzo, download.extraction_path, False)

        assert not error
        rar_extract.assert_not_called()
        assert sorted(newfiles) == download.extracted(MEMBERS)
        assert tree(download.extraction_path) == expected(download.volumes)

    def test_a_compressed_set_is_unpacked_from_its_volume_files(self, tmp_path, expected):
        compressible = {"text.txt": b"compressible text " * 5000, "other.txt": b"more words here " * 4000}
        download = self.downloaded(tmp_path, build_set(os.path.join(tmp_path, "made"), compressible, level=3))

        error, newfiles = unpacker(download.nzo, download.extraction_path, False)

        assert not error
        assert sorted(newfiles) == download.extracted(compressible)
        assert tree(download.extraction_path) == expected(download.volumes)
        assert os.listdir(download.nzo.download_path) == []

    @pytest.mark.parametrize("encrypt_headers", [False, True])
    def test_a_set_mapped_without_its_password_is_unpacked_with_one_from_the_password_file(
        self, tmp_path, password_file, encrypt_headers
    ):
        volumes = build_set(os.path.join(tmp_path, "made"), MEMBERS, password="secret", encrypt_headers=encrypt_headers)
        password_file("wrong", "secret")
        download = self.downloaded(tmp_path, volumes)

        error, newfiles = unpacker(download.nzo, download.extraction_path, False)

        assert not error
        assert sorted(newfiles) == download.extracted(MEMBERS)
        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []

    def test_a_set_found_to_need_a_password_after_a_member_is_left_as_volumes_with_no_members(self, tmp_path):
        plain, encrypted = (
            build_set(os.path.join(tmp_path, name), {name: MEMBERS["one.bin"]}, volume_size=None, password=password)[
                "set.part01.rar"
            ]
            for name, password in (("plain.bin", None), ("encrypted.bin", "secret"))
        )
        # The signature, the main header's CRC32 and its one-byte size, then the member up to the 8-byte end block
        start = 8 + 4 + 1 + plain[12]
        volumes = {"set.part01.rar": plain[:-8] + encrypted[start:]}

        download = self.downloaded(tmp_path, volumes)

        assert tree(download.nzo.download_path) == volumes
        assert tree(download.extraction_path) == {}
        assert not download.nzo.mapped_sets.sets

    def test_a_file_named_as_a_volume_that_is_no_part_of_the_set_is_kept(self, tmp_path, expected):
        volumes = build_set(os.path.join(tmp_path, "made"), MEMBERS)
        stray = b"not a RAR volume " * 500
        download = Download(tmp_path, {"set.part99.rar": stray, **volumes})
        download.write(download.articles)
        download.finish_files()
        mappedextraction.finish(download.nzo)

        assert tree(download.extraction_path) == expected(volumes)
        assert tree(download.nzo.download_path) == {"set.part99.rar": stray}


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestRepair:
    @pytest.fixture(autouse=True)
    def post_processor(self, monkeypatch):
        monkeypatch.setattr(sabnzbd, "PostProcessor", SimpleNamespace(rar_cancellation=None), raising=False)

    @pytest.fixture
    def expected(self, tmp_path) -> dict[str, bytes]:
        with rars.RarFile(os.path.join(FIXTURES, VOLUMES[0])) as archive:
            archive.extractall(os.path.join(tmp_path, "expected"))
        return tree(os.path.join(tmp_path, "expected"))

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
                article.failed = True
                article.crc32 = article.block_size = article.block_crcs = None
            if key in damaged:
                data = bytes(byte ^ 0xFF for byte in data[:100]) + data[100:]
            if key not in missing:
                written.append((article, data))
        download.write(written)
        download.finish_files()
        download.nzo.pp_active = True
        download.nzo.delete = True
        mappedextraction.finish(download.nzo)
        return download

    def add_parfiles(self, download: Download, setname: str, *names: str):
        """par2 files downloaded for the set"""
        for name in names:
            shutil.copy(os.path.join(FIXTURES, name), download.path(name))
            download.nzo.extrapars.setdefault(setname, []).append(
                SimpleNamespace(filename=name, completed=True, blocks=0)
            )

    def unpacked(self, download: Download) -> list[str]:
        with mock.patch("sabnzbd.newsunpack.rar_extract") as rar_extract:
            error, newfiles = unpacker(download.nzo, download.extraction_path, False)
        assert not error
        rar_extract.assert_not_called()
        return newfiles

    def test_missing_articles_are_repaired_through_the_mapped_volumes(self, tmp_path, expected, caplog):
        download = self.downloaded(tmp_path, missing=(("set.part02.rar", 3000), ("set.part04.rar", 9000)))
        self.add_parfiles(download, "set", "set.par2", "set.vol00+04.par2", "set.vol04+30.par2")

        assert par2_repair(download.nzo, "set") == (False, True)

        # The blocks of the two missing articles, and nothing else
        assert "8 of 75 blocks missing" in caplog.text
        assert os.listdir(download.nzo.download_path) == []
        assert sorted(self.unpacked(download)) == download.extracted(expected)
        assert tree(download.extraction_path) == expected

    def test_a_member_failed_by_a_damaged_article_is_repaired_and_verified(self, tmp_path, expected, caplog):
        download = self.downloaded(tmp_path, damaged=(("set.part02.rar", 6000),))
        assert "failed one.bin: checksum" in caplog.text
        self.add_parfiles(download, "set", "set.par2", "set.vol00+04.par2")

        caplog.set_level(logging.DEBUG)
        assert par2_repair(download.nzo, "set") == (False, True)

        assert os.listdir(download.nzo.download_path) == []
        self.unpacked(download)
        assert "verified one.bin" in caplog.text
        assert tree(download.extraction_path) == expected

    def test_a_set_whose_first_header_article_is_missing_resumes_once_repaired(self, tmp_path, expected):
        download = self.downloaded(tmp_path, missing=(("set.part01.rar", 0),))
        assert "one.bin" not in tree(download.extraction_path)
        self.add_parfiles(download, "set", "set.par2", "set.vol00+04.par2")

        assert par2_repair(download.nzo, "set") == (False, True)

        assert os.listdir(download.nzo.download_path) == []
        assert sorted(self.unpacked(download)) == download.extracted(expected)
        assert tree(download.extraction_path) == expected

    def test_a_set_that_needs_repair_is_not_handed_over_without_it(self, tmp_path):
        download = self.downloaded(tmp_path, missing=(("set.part01.rar", 0),))

        error, newfiles = unpacker(download.nzo, download.extraction_path, False)

        assert error
        assert newfiles == []
        assert download.nzo.fail_msg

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
            "one.bin": contents(30_000, 1),
            "text.txt": b"compressible text " * 5000,
            "three.bin": contents(20_000, 3),
        }
        volumes = build_set(os.path.join(tmp_path, "made"), members, level=3)
        download = Download(tmp_path, volumes)
        download.write(download.shuffled())
        download.finish_files()
        download.nzo.pp_active = True
        mappedextraction.finish(download.nzo)
        # The stored member is finalised through the mapping
        assert tree(download.extraction_path) == {"one.bin": members["one.bin"]}

        assert sorted(self.unpacked(download)) == download.extracted(members)
        assert tree(download.extraction_path) == members
        assert os.listdir(download.nzo.download_path) == []

    def test_a_set_too_damaged_to_repair_is_repaired_on_a_retry_with_more_recovery_blocks(self, tmp_path, expected):
        download = self.downloaded(tmp_path, missing=(("set.part02.rar", 3000), ("set.part04.rar", 9000)))
        self.add_parfiles(download, "set", "set.par2", "set.vol00+04.par2")

        assert par2_repair(download.nzo, "set") == (False, False)
        assert "not enough repair blocks" in download.nzo.fail_msg
        assert download.nzo.mapped_sets.sets["set"].extraction.status().state is rars.MappedSetState.NEEDS_REPAIR

        self.add_parfiles(download, "set", "set.vol04+30.par2")
        download.nzo.fail_msg = ""
        mappedextraction.finish(download.nzo)
        assert par2_repair(download.nzo, "set") == (False, True)

        self.unpacked(download)
        assert tree(download.extraction_path) == expected
        assert os.listdir(download.nzo.download_path) == []

    def test_a_mapped_set_and_a_plain_file_in_one_par2_set_are_both_repaired(self, tmp_path, expected):
        download = self.downloaded(
            tmp_path, missing=(("set.part03.rar", 6000), ("readme.nfo", 3000)), names=(*VOLUMES, "readme.nfo")
        )
        assert download.nzo.files_table and all(
            (nzf.mapped_volume is None) == (nzf.filename == "readme.nfo") for nzf in download.nzfs
        )
        self.add_parfiles(download, "mixed", "mixed.par2", "mixed.vol00+30.par2")

        assert par2_repair(download.nzo, "mixed") == (False, True)

        with (
            open(download.path("readme.nfo"), "rb") as file,
            open(os.path.join(FIXTURES, "readme.nfo"), "rb") as fixture,
        ):
            assert file.read() == fixture.read()
        self.unpacked(download)
        assert tree(download.extraction_path) == expected
        assert os.listdir(download.nzo.download_path) == ["readme.nfo"]

    def retried(self, download: Download) -> NzbObject:
        """The job a retry from history makes again from its NZB, over the same folder"""
        nzo = NzbObject("job.nzb")
        nzo.download_path = download.nzo.download_path
        nzo.unpack = True
        nzo.renames = download.nzo.renames
        for nzf in download.nzfs:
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

    def test_a_failed_job_retried_from_history_repairs_through_the_same_mapped_set(self, tmp_path, expected):
        missing = (("set.part02.rar", 3000), ("set.part04.rar", 9000))
        download = self.downloaded(tmp_path, missing=missing)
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
        download.nzo.pp_active = True
        download.nzo.delete = True
        mappedextraction.finish(download.nzo)
        assert par2_repair(download.nzo, "set") == (False, True)

        self.unpacked(download)
        assert tree(download.extraction_path) == expected
        assert os.listdir(download.nzo.download_path) == []

    def test_a_healthy_set_restarted_before_post_processing_is_verified_and_handed_over(self, tmp_path, expected):
        download = Download(tmp_path, fixture_files(*VOLUMES), block_size=PAR2_BLOCK_SIZE)
        download.write(download.shuffled())
        download.finish_files()
        download.restart()
        download.nzo.finished_files = list(download.nzo.files)
        self.add_parfiles(download, "set", "set.par2")
        download.nzo.pp_active = True
        download.nzo.delete = True
        mappedextraction.finish(download.nzo)

        assert par2_repair(download.nzo, "set") == (False, True)

        self.unpacked(download)
        assert tree(download.extraction_path) == expected
        assert os.listdir(download.nzo.download_path) == []


def in_order(articles: list[tuple[Article, bytes]]) -> list[tuple[Article, bytes]]:
    return sorted(articles, key=lambda item: (item[0].nzf.filename, item[0].data_begin))


@pytest.mark.usefixtures("mapped_on", "assembler")
class TestRestart:
    @pytest.fixture(autouse=True)
    def post_processor(self, monkeypatch):
        monkeypatch.setattr(sabnzbd, "PostProcessor", SimpleNamespace(rar_cancellation=None), raising=False)

    def test_a_job_restarted_mid_download_fetches_only_what_was_not_on_disk(self, tmp_path, expected):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        articles = in_order(download.articles)
        download.write(articles[: len(articles) // 2])
        unwritten = {(article.nzf.filename, article.data_begin) for article, _ in articles[len(articles) // 2 :]}

        download.restart()

        refetched = download.to_fetch()
        assert {(article.nzf.filename, article.data_begin) for article, _ in refetched} == unwritten
        download.fetch(refetched)
        download.finish_files()
        assert tree(download.extraction_path) == expected(download.volumes)
        assert os.listdir(download.nzo.download_path) == []

    def test_a_restarted_job_opens_no_journal_until_it_is_written(self, tmp_path, expected):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        download.write(in_order(download.articles)[:-3])

        # A shutdown lets go of every handle
        for nzf in download.nzfs:
            nzf.mapped_volume.close()

        download.restart()
        assert open_journals(download.nzo.admin_path) == []

        download.fetch(download.to_fetch())
        download.finish_files()
        assert tree(download.extraction_path) == expected(download.volumes)

    def test_bytes_held_before_their_headers_are_fetched_again_after_a_restart(self, tmp_path, expected):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        # The second volume in full, finished, before anything of the first
        second = [item for item in download.articles if item[0].nzf.filename == "set.part02.rar"]
        download.write(second)
        nzf = second[0][0].nzf
        Assembler.assemble(download.nzo, nzf, file_done=True, allow_non_contiguous=False, direct_write=True)
        assert nzf.assembled
        download.nzo.remove_nzf(nzf)
        assert download.nzo.mapped_sets.sets["set"].extraction.status().held

        download.restart()

        nzf = next(nzf for nzf in download.nzo.files if nzf.filename == "set.part02.rar")
        lost = [article for article in nzf.decodetable if not article.on_disk]
        assert lost and nzf not in download.nzo.finished_files and not nzf.assembled
        assert all(article in nzf.articles for article in lost)
        download.fetch(download.to_fetch())
        download.finish_files()
        assert tree(download.extraction_path) == expected(download.volumes)
        assert os.listdir(download.nzo.download_path) == []

    def test_a_job_restarted_before_post_processing_post_processes_as_if_it_had_not_been(self, tmp_path, expected):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        download.write(download.shuffled())
        download.finish_files()

        download.restart()

        assert download.to_fetch() == []
        download.nzo.pp_active = True
        download.nzo.delete = True
        mappedextraction.finish(download.nzo)
        with mock.patch("sabnzbd.newsunpack.rar_extract") as rar_extract:
            error, newfiles = unpacker(download.nzo, download.extraction_path, False)
        assert not error
        rar_extract.assert_not_called()
        assert sorted(newfiles) == download.extracted(MEMBERS)
        assert tree(download.extraction_path) == expected(download.volumes)

    def test_a_set_renamed_mid_download_is_mapped_again_under_its_new_names(self, tmp_path, expected):
        volumes = build_set(os.path.join(tmp_path, "made"), MEMBERS)
        posted_names = {name: name.replace("set.", "posted.") for name in volumes}
        download = Download(tmp_path, volumes, posted_names=posted_names, named_late=frozenset(["set.part01.rar"]))
        articles = in_order(download.articles)
        download.write(articles[: len(articles) // 2])

        download.restart()

        assert len(download.to_fetch()) == len(articles) - len(articles) // 2
        download.fetch(download.to_fetch())
        download.finish_files()
        assert tree(download.extraction_path) == expected(download.volumes)
        assert os.listdir(download.nzo.download_path) == []

    def test_a_job_deleted_mid_download_leaves_nothing_of_its_mapped_sets_behind(self, tmp_path):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        articles = in_order(download.articles)
        download.write(articles[: len(articles) * 2 // 3])
        assert os.path.exists(os.path.join(download.extraction_path, "one.bin"))
        assert glob.glob("*.rars-journal", root_dir=os.path.join(tmp_path, "admin"))

        download.nzo.purge_data()

        assert not os.path.exists(download.extraction_path)
        assert not glob.glob("*.rars-*", root_dir=os.path.join(tmp_path, "admin"))
        assert not os.path.exists(download.nzo.download_path)

    def test_a_deleted_job_leaves_a_folder_it_shares_with_other_jobs(self, tmp_path):
        download = Download(tmp_path, build_set(os.path.join(tmp_path, "made"), MEMBERS))
        download.nzo.unpack_dir_info = (download.extraction_path, download.extraction_path, None, True, None)
        other_job = os.path.join(download.extraction_path, "other.mkv")
        with open(other_job, "wb") as file:
            file.write(b"other")
        download.write(download.articles[:1])

        download.nzo.purge_data()

        assert not download.nzo.mapped_sets.sets
        assert os.path.exists(other_job)
