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
import glob
import hashlib
import logging
import shutil
import os
import random
from types import SimpleNamespace
from typing import Optional
from unittest import mock
from zlib import crc32

import pytest
import rars
import sabctools

import sabnzbd
import sabnzbd.cfg as cfg
from sabnzbd import mappedextraction, par2repair
from sabnzbd.assembler import Assembler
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
    volume_size: int = 16384,
    password: Optional[str] = None,
    encrypt_headers: bool = False,
) -> dict[str, bytes]:
    """The volumes of a RAR set by file name"""
    builder = rars.RarBuilder(
        version="rar50", level=level, volume_size=volume_size, password=password, encrypt_headers=encrypt_headers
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

    def write(self, articles: list[tuple[Article, bytes]]):
        """Each article written on its own, as a decoder stream or the article cache does"""
        for article, data in articles:
            assert Assembler.assemble_article(article, bytearray(data))

    def finish_files(self):
        """The assembler's final pass over each file once all its articles are in"""
        for nzf in self.nzfs:
            Assembler.assemble(self.nzo, nzf, file_done=True, allow_non_contiguous=False, direct_write=True)
            if nzf.mapped_volume is not None:
                mappedextraction.file_done(self.nzo, nzf)
            self.nzo.finished_files.append(nzf)

    def shuffled(self, seed: int = 7) -> list[tuple[Article, bytes]]:
        articles = list(self.articles)
        random.Random(seed).shuffle(articles)
        return articles


@pytest.fixture
def mapped_on(monkeypatch):
    monkeypatch.setattr(cfg.mapped_extraction, "get", lambda: True)
    monkeypatch.setattr(cfg.direct_write, "get", lambda: True)


@pytest.fixture
def assembler(tmp_path, monkeypatch):
    monkeypatch.setattr(NzbObject, "admin_path", property(lambda nzo: os.path.join(tmp_path, "admin")))
    sabnzbd.Downloader = SimpleNamespace(paused=False)
    sabnzbd.ArticleCache = SimpleNamespace(load_article=lambda article: None)
    sabnzbd.Assembler = Assembler()
    monkeypatch.setattr(
        mappedextraction,
        "prepare_extraction_path",
        lambda nzo: (os.path.join(tmp_path, "complete", "_UNPACK_job"), None, None, False, None),
    )
    try:
        yield sabnzbd.Assembler
    finally:
        del sabnzbd.Downloader
        del sabnzbd.ArticleCache
        del sabnzbd.Assembler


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

    @pytest.mark.parametrize("encrypt_headers", [False, True])
    def test_an_encrypted_stored_set_is_extracted_with_the_job_password(self, tmp_path, encrypt_headers):
        volumes = build_set(os.path.join(tmp_path, "made"), MEMBERS, password="secret", encrypt_headers=encrypt_headers)
        download = Download(tmp_path, volumes)
        download.nzo.password = "secret"

        download.write(download.shuffled())
        download.finish_files()

        assert tree(download.extraction_path) == MEMBERS
        assert os.listdir(download.nzo.download_path) == []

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
        assert sorted(newfiles) == sorted(os.path.join(download.extraction_path, name) for name in MEMBERS)
        assert tree(download.extraction_path) == expected(download.volumes)

    def test_a_compressed_set_is_unpacked_from_its_volume_files(self, tmp_path, expected):
        compressible = {"text.txt": b"compressible text " * 5000, "other.txt": b"more words here " * 4000}
        download = self.downloaded(tmp_path, build_set(os.path.join(tmp_path, "made"), compressible, level=3))

        error, newfiles = unpacker(download.nzo, download.extraction_path, False)

        assert not error
        assert sorted(newfiles) == sorted(os.path.join(download.extraction_path, name) for name in compressible)
        assert tree(download.extraction_path) == expected(download.volumes)
        assert os.listdir(download.nzo.download_path) == []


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
        assert sorted(self.unpacked(download)) == sorted(
            os.path.join(download.extraction_path, name) for name in expected
        )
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

    @pytest.mark.xfail(
        reason="rars reports the set complete, and removes its journals, while the first volume's headers are missing",
        strict=True,
    )
    def test_a_set_whose_first_header_article_is_missing_resumes_once_repaired(self, tmp_path, expected):
        download = self.downloaded(tmp_path, missing=(("set.part01.rar", 0),))
        assert "one.bin" not in tree(download.extraction_path)
        self.add_parfiles(download, "set", "set.par2", "set.vol00+04.par2")

        assert par2_repair(download.nzo, "set") == (False, True)

        assert os.listdir(download.nzo.download_path) == []
        assert sorted(self.unpacked(download)) == sorted(
            os.path.join(download.extraction_path, name) for name in expected
        )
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

        assert sorted(self.unpacked(download)) == sorted(
            os.path.join(download.extraction_path, name) for name in members
        )
        assert tree(download.extraction_path) == members
        assert os.listdir(download.nzo.download_path) == []

    def test_a_set_too_damaged_to_repair_is_repaired_on_a_retry_with_more_recovery_blocks(self, tmp_path, expected):
        download = self.downloaded(tmp_path, missing=(("set.part02.rar", 3000), ("set.part04.rar", 9000)))
        self.add_parfiles(download, "set", "set.par2", "set.vol00+04.par2")

        assert par2_repair(download.nzo, "set") == (False, False)
        assert "not enough repair blocks" in download.nzo.fail_msg
        assert download.nzo.mapped_sets.sets["set"].extraction.status().needs_repair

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
