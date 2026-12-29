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
sabnzbd.mappedextraction - extract RAR sets while they download
"""

import io
import logging
import os
import threading
import time
import weakref
from typing import Iterable, Optional

import rars

import sabnzbd
import sabnzbd.cfg as cfg
from sabnzbd.directunpacker import analyze_rar_filename, rar_set_volumes, test_disk_performance
from sabnzbd.constants import JOB_ADMIN, MAPPED_FILE, MAPPED_PLACEHOLDER_DIR, MAPPED_VOLUME_COPY_SIZE, Status
from sabnzbd.filesystem import (
    clip_path,
    get_unique_dir,
    load_data,
    remove_all,
    remove_file,
    renamer,
    sanitize_filename,
)
from sabnzbd.misc import format_time_string, get_all_passwords
from sabnzbd.nzb import Article, NzbFile, NzbObject
from sabnzbd.nzb.file import WRITERS
from sabnzbd.postproc import get_complete_directory, prepare_extraction_path


class VolumeReader(io.RawIOBase):
    """Reads a mapped volume as a file"""

    def __init__(self, volume: rars.MappedVolume):
        self.volume = volume
        self.position = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_CUR:
            offset += self.position
        elif whence == os.SEEK_END:
            offset += self.volume.size
        self.position = offset
        return offset

    def readinto(self, buffer) -> int:
        data = self.volume.read(self.position, max(0, min(len(buffer), self.volume.size - self.position)))
        buffer[: len(data)] = data
        self.position += len(data)
        return len(data)


class Decoder(threading.Thread):
    """Extracts a mapped set from its first member that is not stored on, as its volumes arrive"""

    def __init__(self, nzo: NzbObject, setname: str, extraction: rars.MappedExtraction, repaired: bool):
        super().__init__(daemon=True)
        self.nzo = nzo
        self.setname = setname
        self.extraction = extraction
        # Started once par2 had repaired the mapped set
        self.repaired = repaired
        # What it extracted, once all of it is in place
        self.files: Optional[list[str]] = None
        self.error: Optional[Exception] = None

    def run(self):
        logging.info("Decoding mapped set %s", self.setname)
        try:
            self.files = [os.fspath(path) for path in self.extraction.extract_rest()]
        except (rars.Error, OSError, ValueError) as error:
            logging.info("Decoding mapped set %s stopped: %s", self.setname, error)
            self.error = error
        take_back_memory(self.extraction)

    def volumes_read(self) -> int:
        try:
            rest = self.extraction.status().rest
        except ValueError:
            return 0
        if not rest:
            return 0
        return len(rest.read)


class MappedSet:
    """One RAR set whose volumes are written through the mapped volumes of a rars.MappedExtraction"""

    def __init__(self, setname: str):
        self.setname = setname
        self.extraction: Optional[rars.MappedExtraction] = None
        self.nzfs: list[NzbFile] = []
        # The name each volume was mapped with, by nzf_id
        self.hints: dict[str, str] = {}
        self.start = time.time()
        self.verified = 0
        self.known = 0
        self.wrote_member = False
        self.decoder: Optional[Decoder] = None
        # The member paths once every member verified
        self.files: Optional[list[str]] = None
        # Extracted in full before a restart or a retry, its volumes only have their sizes
        self.placeholder = False

    def collect_events(self, nzo: NzbObject) -> rars.MappedStatus:
        """Log what the writes did since the last call and return the status of the mapped set"""
        events = self.extraction.events()
        status = self.extraction.status()
        for event in events:
            if event.kind is rars.MappedEventKind.MEMBER_VERIFIED:
                logging.debug("Mapped extraction of %s verified %s", self.setname, event.member.filename)
            elif event.kind is rars.MappedEventKind.MEMBER_FAILED:
                logging.info(
                    "Mapped extraction of %s failed %s: %s %s",
                    self.setname,
                    event.member.filename,
                    event.failure,
                    event.message or "",
                )
                nzo.set_unpack_info("Unpack", T("Direct Unpack") + " - " + event.member.filename, self.setname)
            elif event.kind is rars.MappedEventKind.STOPPED and status.state is rars.MappedSetState.STOPPED:
                logging.info("Mapped extraction of %s has to decode the rest: %s", self.setname, event.stop.kind)
            elif event.kind is rars.MappedEventKind.STOPPED:
                logging.info("Mapped extraction of %s stopped: %s", self.setname, event.stop.kind)
            else:
                logging.info("Mapped extraction of %s %s", self.setname, event.kind)

        self.known = len(status.members)
        self.verified = sum(member.state is rars.MappedMemberState.VERIFIED for member in status.members)
        self.wrote_member = any(
            member.written or member.state is not rars.MappedMemberState.WRITING for member in status.members
        )
        if self.files is None and status.state is rars.MappedSetState.COMPLETE:
            self.files = [os.fspath(member.path) for member in status.members if member.path]
            if self.decoder:
                # It is about to end
                self.decoder.join()
                self.files += self.decoder.files or []
        return status

    def start_decoder(self, nzo: NzbObject):
        repaired = not nzo.fail_msg and any(nzf.filepath in nzo.par2_rewritten for nzf in self.nzfs)
        # A decode that failed is started once more after a repair
        if not self.decoder or (self.decoder.error and repaired and not self.decoder.repaired):
            self.decoder = Decoder(nzo, self.setname, self.extraction, repaired)
            self.decoder.start()


class MappedSets:
    """The RAR sets of a job that are extracted while it downloads"""

    def __init__(self, nzo: Optional[NzbObject], setnames: dict[str, str]):
        self.nzo = nzo
        # Taken after the lock of the job, where both are needed
        self.lock = threading.Lock()
        # The RAR set of each file by its NZB name, or the name par2 has for it, by nzf_id
        self.setnames = setnames
        # RAR sets found by the names in the par2 index, whose files are placed by the md5 it has for them
        self.from_par2: set[str] = set()
        # RAR sets decided on, when their first file was written or once no password fitted
        self.decided: set[str] = set()
        # RAR sets whose passwords were checked
        self.checked: set[str] = set()
        self.sets: dict[str, MappedSet] = {}
        # Mapped sets whose members all verified, with the files they gave
        self.finished: dict[str, list[str]] = {}
        # What a restart or a retry creates the mapped sets again from
        self.saved: Optional[dict] = None
        # Whether a restart lost data that was downloaded
        self.lost = False

    def state(self) -> dict:
        """The mapped sets by the names of their volumes, for a restart or a retry to create them again"""
        with self.lock:
            if self.saved is not None:
                return dict(self.saved)
            unpack_dir_info = None
            if self.sets and self.nzo.unpack_dir_info:
                # The sorter is made again on load
                tmp_workdir_complete, workdir_complete, _, one_folder, marker_file = self.nzo.unpack_dir_info
                unpack_dir_info = (tmp_workdir_complete, workdir_complete, one_folder, marker_file)
            sets = {}
            for setname, mapped_set in self.sets.items():
                volumes = []
                for nzf in mapped_set.nzfs:
                    size = None
                    if nzf.preallocated:
                        size = nzf.file_size
                    with nzf.lock:
                        pieces = [(article.data_begin, article.data_size, article.crc32) for article in nzf.decodetable]
                    volumes.append((nzf.filename, mapped_set.hints[nzf.nzf_id], size, pieces))
                sets[setname] = {"start": mapped_set.start, "files": mapped_set.files, "volumes": volumes}
            return {
                "setnames": dict(self.setnames),
                "from_par2": set(self.from_par2),
                "decided": set(self.decided),
                "unpack_dir_info": unpack_dir_info,
                "sets": sets,
            }

    def __getstate__(self):
        return self.state()

    def __setstate__(self, state: dict):
        self.__init__(None, state["setnames"])
        self.saved = state


def find_sets(nzo: NzbObject):
    """Mark a new job for mapping when its NZB names are mostly RAR volumes"""
    if not cfg.mapped_extraction() or not cfg.direct_write():
        return
    if rar_set_volumes([nzf.filename for nzf in nzo.files]):
        nzo.mapped_sets = MappedSets(
            nzo, {nzf.nzf_id: setname for nzf in nzo.files if (setname := analyze_rar_filename(nzf.filename)[0])}
        )
    else:
        logging.info("No RAR sets to map by the NZB names of %s", nzo.final_name)


def find_sets_from_par2(nzo: NzbObject, names: Iterable[str]):
    """Mark a job that has no mapped sets for mapping by the names in its par2 index"""
    if not cfg.mapped_extraction() or nzo.reuse:
        return
    mapped = nzo.mapped_sets
    from_par2 = set()
    candidates: dict[str, list[str]] = {}
    for name in names:
        if setname := analyze_rar_filename(name)[0]:
            candidates.setdefault(setname, []).append(name)

    finished = {nzf.filename for nzf in nzo.finished_files}
    finished.update(nzo.md5of16k.get(nzf.md5of16k) for nzf in nzo.finished_files)
    for setname, volumes in candidates.items():
        if mapped and (setname in mapped.from_par2 or setname in mapped.setnames.values()):
            continue
        if mapped:
            reason = "the job already has mapped sets"
        elif not cfg.direct_write():
            reason = "direct_write is off"
        elif any(nzf.type == "uu" for nzf in nzo.files):
            reason = "its files are not yEnc"
        elif len({os.path.dirname(name) for name in volumes}) > 1:
            reason = "it is listed in more than one folder"
        elif finished.intersection(volumes):
            reason = "a volume has already finished"
        else:
            from_par2.add(setname)
            continue
        logging.info("Not mapping RAR set %s of %s, %s", setname, nzo.final_name, reason)

    if from_par2:
        mapped = MappedSets(nzo, {})
        mapped.from_par2 = from_par2
        nzo.mapped_sets = mapped


def place(nzf: NzbFile, filename: str):
    """Place a file that par2 has this name for in the mapped set of its name. One that is written
    plainly already waits for the assembler to adopt it."""
    if not (mapped := nzf.nzo.mapped_sets):
        return
    setname = analyze_rar_filename(filename)[0]
    if setname not in mapped.from_par2:
        return
    with nzf.lock, mapped.lock:
        if not nzf.filepath or nzf.mapped_volume is not None:
            mapped.setnames[nzf.nzf_id] = setname
        elif setname in mapped.sets or setname not in mapped.decided:
            nzf.adopt_as = filename


def try_passwords(nzo: NzbObject, data: bytes | bytearray) -> rars.PasswordCheck:
    """Check the passwords of the job on the headers at the start of a volume"""
    check = rars.check_password(data, [], allow_truncated=True)
    if check.needs_password:
        passwords = [password for password in get_all_passwords(nzo) if password]
        check = rars.check_password(data, passwords, allow_truncated=True)
    return check


def is_locked(nzo: NzbObject, nzf: NzbFile) -> bool:
    """Whether none of the job's passwords fits a finished mapped volume, which was mapped before they
    could be checked"""
    if not (mapped := nzo.mapped_sets) or nzf.mapped_volume is None:
        return False
    with mapped.lock:
        if mapped.setnames.get(nzf.nzf_id) in mapped.checked:
            return False
    try:
        check = try_passwords(nzo, nzf.mapped_volume.read(0, min(MAPPED_VOLUME_COPY_SIZE, nzf.mapped_volume.size)))
    except (rars.Error, OSError, ValueError) as error:
        logging.info("Could not check %s for a password: %s", nzf.filename, error)
        return False
    finally:
        nzf.mapped_volume.close()

    if not check.needs_password:
        return False
    if password := check.correct or next(iter(check.undetermined), None):
        logging.info('Password "%s" fits RAR file %s', password, nzf.filename)
        nzo.correct_password = password
        nzo.encrypted = -1
        return False
    nzo.encrypted = 1
    return True


def check_password(nzf: NzbFile, data: bytearray):
    """Find the password of the file's RAR set from the headers in its first article. One that none of
    the job's passwords is proven to fit is not mapped, and its plain volumes are left to unpacking."""
    nzo = nzf.nzo
    if not (mapped := nzo.mapped_sets) or not (setname := mapped.setnames.get(nzf.nzf_id)):
        return

    with mapped.lock:
        if setname in mapped.checked or setname in mapped.decided:
            return
        try:
            check = try_passwords(nzo, data)
        except rars.Error as error:
            logging.info("Could not check %s for a password: %s", nzf.filename, error)
            return

        mapped.checked.add(setname)
        if check.correct:
            logging.info('Password "%s" matches for RAR set %s', check.correct, setname)
            nzo.correct_password = check.correct
            nzo.encrypted = -1
        elif check.needs_password:
            logging.info("Not mapping RAR set %s, none of the passwords is known to fit", setname)
            mapped.decided.add(setname)


def take_back_memory(extraction: rars.MappedExtraction):
    """Give the article cache back what it lent a mapped set, unless that still holds data, which it only
    lets go of once closed"""
    try:
        if extraction.status().memory:
            return
    except ValueError:
        logging.debug("Mapped set was closed, it holds nothing")
    sabnzbd.ArticleCache.take_back(extraction)


def open_extraction(nzo: NzbObject, directory: str) -> rars.MappedExtraction:
    # Bytes that wait to be placed or decoded go to disk, until the article cache lends it memory
    return rars.MappedExtraction(
        directory,
        nzo.admin_path,
        password=nzo.correct_password or nzo.password or None,
        hold_budget=0,
        restore_times=not cfg.ignore_unrar_dates(),
        restore_modes=False,
        keep_journals=True,
        rebuild_packed=True,
    )


def merged(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """The (offset, length) ranges in order, those that touch as one"""
    joined = []
    for start, length in sorted(ranges):
        if joined and start <= sum(joined[-1]):
            begin = joined[-1][0]
            joined[-1] = (begin, max(sum(joined[-1]), start + length) - begin)
        else:
            joined.append((start, length))
    return joined


def received_articles(nzf: NzbFile) -> set[Article]:
    """The articles whose bytes the file's mapped volume still has"""
    received = []
    if nzf.mapped_volume is not None:
        received = merged(nzf.mapped_volume.received())
    return {
        article
        for article in nzf.decodetable
        if article.data_begin is not None
        and article.data_size
        and any(
            start <= article.data_begin and article.data_begin + article.data_size <= start + length
            for start, length in received
        )
    }


def fetch_again(article: Article):
    """Mark an article whose data is gone as lost, for a restored job to download it again"""
    logging.info("Data of %s was not kept, downloading it again", article)
    article.on_disk = False
    article.crc32 = None
    # Not set for one that was streamed
    article.decoded = True
    article.nzf.assembled = False


def open_placeholders(nzo: NzbObject):
    """Open the mapped sets extracted in full before a restart or a retry over their journals, for par2
    to read their volumes. This checks what they extracted."""
    if not (mapped := nzo.mapped_sets):
        return
    with mapped.lock:
        for setname, mapped_set in mapped.sets.items():
            if not mapped_set.placeholder:
                continue
            logging.info("Reading mapped set %s of %s again", setname, nzo.final_name)
            mapped_set.extraction = open_extraction(nzo, prepare_extraction_path(nzo)[0])
            for nzf in mapped_set.nzfs:
                nzf.mapped_volume = mapped_set.extraction.volume(
                    nzf.filepath, name_hint=mapped_set.hints[nzf.nzf_id], size=nzf.mapped_volume.size or None
                )
                nzf.mapped_volume.close()
            # Once all volumes are known
            for nzf in mapped_set.nzfs:
                received = received_articles(nzf)
                for article in nzf.decodetable:
                    if article not in received:
                        # Left for par2 to read
                        article.crc32 = None
            mapped_set.placeholder = False


def open_set(nzo: NzbObject, setname: str) -> Optional[MappedSet]:
    """The mapped set of this name, made for the first of its files, None when it is not mapped. Needs
    the lock of the mapped sets."""
    mapped = nzo.mapped_sets
    if setname in mapped.sets or setname in mapped.decided:
        return mapped.sets.get(setname)
    mapped.decided.add(setname)
    reason = None
    if not nzo.unpack:
        reason = "the job is not unpacked"
    elif cfg.flat_unpack():
        reason = "flat_unpack is on"
    elif not cfg.mapped_extraction() or not cfg.direct_write():
        reason = "mapped_extraction or direct_write is off"
    else:
        try:
            directory, _, _, one_folder, _ = prepare_extraction_path(nzo)
            if one_folder:
                reason = "the job has no folder of its own"
        except Exception:
            logging.info("Traceback: ", exc_info=True)
            reason = "it has no extraction folder"
    if reason:
        logging.info("Not mapping RAR set %s of %s, %s", setname, nzo.final_name, reason)
        return None

    logging.info("Mapping RAR set %s of %s into %s", setname, nzo.final_name, directory)
    mapped_set = MappedSet(setname)
    mapped_set.extraction = open_extraction(nzo, directory)
    mapped.sets[setname] = mapped_set
    return mapped_set


def add_volume(mapped_set: MappedSet, nzf: NzbFile, present: Optional[list[tuple[int, int]]] = None):
    """Map a file, with these ranges of what is at its path taken in and that file removed"""
    nzf.mapped_volume = mapped_set.extraction.volume(nzf.filepath, size=nzf.file_size, present=present)
    if nzf.file_size:
        nzf.preallocated = True
    mapped_set.nzfs.append(nzf)
    mapped_set.hints[nzf.nzf_id] = os.path.basename(nzf.filepath)


def volume_for(nzf: NzbFile) -> Optional[rars.MappedVolume]:
    """The mapped volume to write the file through, when it is placed in a mapped set"""
    if nzf.mapped_volume is not None:
        return nzf.mapped_volume

    nzo = nzf.nzo
    if not (mapped := nzo.mapped_sets) or nzf.type == "uu":
        return None
    if not (setname := mapped.setnames.get(nzf.nzf_id)):
        return None

    with mapped.lock:
        if mapped_set := open_set(nzo, setname):
            add_volume(mapped_set, nzf)
    return nzf.mapped_volume


def adopt(nzf: NzbFile, file_done: bool = False):
    """Take a file that waits for it into its mapped set, once no decoder stream writes it. One that
    can't be taken in stays a plain file, which leaves its set short of a volume."""
    if not nzf.adopt_as:
        return
    nzo = nzf.nzo
    with nzo.lock, nzf.file_lock:
        # The mapped sets of a deleted or aborted job are gone
        if not nzo.mapped_sets or nzo.status is Status.DELETED:
            nzf.adopt_as = None
            return
        placed = not nzf.write_failed and nzf.direct_written
        lost = []
        if (writer := WRITERS.get(nzf.nzf_id)) is not None:
            if writer.in_use and not file_done:
                return
            nzf.flush_writer()
            lost = writer.failed_ranges()
            nzf.release_kept_writer(writer)
            if file_done:
                writer.close()
            # Held by a stream that has yet to begin
            reference = weakref.ref(writer)
            del writer
            if reference() is not None and not file_done:
                return

        try:
            setname = analyze_rar_filename(nzf.adopt_as)[0]
            with nzo.mapped_sets.lock:
                mapped_set = open_set(nzo, setname)
            if not mapped_set:
                return

            nzf.filename_checked = True
            if not placed:
                logging.info("Could not take %s into its mapped set, not known where its articles are", nzf.filename)
                return
            written = merged(
                (article.data_begin, article.data_size)
                for article in nzf.decodetable
                if article.on_disk
                and article.data_size
                and not any(
                    start < article.data_begin + article.data_size and article.data_begin < start + length
                    for start, length in lost
                )
            )

            filename = sanitize_filename(nzf.adopt_as, allow_subdirs=True)
            if filename != nzf.filename:
                filename, filepath = nzo.get_unique_filepath(filename, nzf)
                if os.path.exists(nzf.filepath):
                    renamer(nzf.filepath, filepath)
                nzo.renamed_file(filename, nzf.filename)
                nzf.filename, nzf.filepath = filename, filepath
            nzf.apply_par2_file_size()

            logging.info("Taking %s of %s into mapped set %s", nzf.filename, nzo.final_name, setname)
            if not os.path.exists(nzf.filepath):
                written = None
                # Adopted before a crash, and the job was not saved since
                for article in nzf.decodetable:
                    if article.on_disk:
                        fetch_again(article)
            with nzo.mapped_sets.lock:
                add_volume(mapped_set, nzf, written)
                nzo.mapped_sets.setnames[nzf.nzf_id] = setname
        except (rars.Error, OSError, ValueError):
            logging.info("Could not take %s into its mapped set", nzf.filename, exc_info=True)
        finally:
            nzf.adopt_as = None


def can_rename(nzf: NzbFile) -> bool:
    """Whether the file is written through a mapped volume, and not written out as a plain file since"""
    with nzf.lock:
        try:
            return volume_for(nzf) is not None and not os.path.exists(nzf.filepath)
        except (rars.Error, OSError, ValueError):
            logging.info("Could not map %s", nzf.filename, exc_info=True)
            return False


def rename_volume(nzf: NzbFile):
    """Give a mapped volume the path of the name its file got after writing started"""
    try:
        filename, filepath = nzf.nzo.get_unique_filepath(sanitize_filename(nzf.filename, allow_subdirs=True), nzf)
        nzf.mapped_volume.rename(filepath)
        nzf.filename, nzf.filepath = filename, filepath
    except (rars.Error, OSError, ValueError):
        logging.info("Could not rename mapped volume %s", nzf.filepath, exc_info=True)


def write_volume_file(volume: rars.MappedVolume, path: str):
    """Write a mapped volume's bytes, kept in its journal, out as a plain volume file"""
    size = volume.size
    try:
        with open(path, "wb") as file:
            for offset in range(0, size, MAPPED_VOLUME_COPY_SIZE):
                file.write(volume.read(offset, min(MAPPED_VOLUME_COPY_SIZE, size - offset)))
    except (OSError, ValueError):
        if os.path.exists(path):
            remove_file(path)
        raise
    volume.close()


def can_decode(nzo: NzbObject) -> bool:
    """Whether another mapped set can be decoded while downloading, by the same settings as Direct Unpack"""
    if not cfg.direct_unpack_tested():
        test_disk_performance()
    # One that waits for an article that will not come takes no place
    decoding = [
        thread for thread in threading.enumerate() if isinstance(thread, Decoder) and not thread.nzo.bad_articles
    ]
    return cfg.direct_unpack() and not nzo.bad_articles and len(decoding) < cfg.direct_unpack_threads()


def file_done(nzo: NzbObject, nzf: NzbFile) -> Optional[list[str]]:
    """Collect the events of a finished file's mapped set, for the names of the members known so
    far, and have it decoded once it stopped at a member that is not stored. None once it
    stopped for good before writing any member, whose volume is then written out as a plain volume."""
    if not (mapped := nzo.mapped_sets):
        return []
    try:
        with nzo.lock, mapped.lock:
            mapped_set = mapped.sets[mapped.setnames[nzf.nzf_id]]
            if mapped_set.files is None:
                status = mapped_set.collect_events(nzo)
            if mapped_set.files is not None:
                return [os.path.basename(path) for path in mapped_set.files]
            names = [info.filename for info in mapped_set.extraction.infolist() if not info.is_dir()]
            if status.state is rars.MappedSetState.STOPPED:
                names += volume_names(nzo, nzf)
                if not mapped_set.decoder and can_decode(nzo):
                    sabnzbd.ArticleCache.lend(mapped_set.extraction)
                    mapped_set.start_decoder(nzo)
                return names
            if not status.stop or mapped_set.wrote_member or mapped_set.decoder:
                return names
        write_volume_file(nzf.mapped_volume, nzf.filepath)
        return None
    except ValueError:
        logging.debug("Mapped set of %s was closed, its job was removed", nzf.filepath)
    except OSError:
        # Written out once post-processing starts instead
        logging.info("Could not write %s", nzf.filepath, exc_info=True)
        if not nzo.pp_or_finished:
            logging.error(T("Disk error on creating file %s"), clip_path(nzf.filepath))
            sabnzbd.Downloader.pause()
    return []


def volume_names(nzo: NzbObject, nzf: NzbFile) -> list[str]:
    """The names of the members in a mapped volume, by its own headers, none once its mapped set is decoded"""
    try:
        with rars.RarFile(
            VolumeReader(nzf.mapped_volume), password=nzo.correct_password, first_volume_only=True
        ) as archive:
            return [info.filename for info in archive.infolist() if not info.is_dir()]
    except (rars.Error, OSError) as error:
        logging.info("Could not list the members of %s: %s", nzf.filename, error)
        return []
    finally:
        nzf.mapped_volume.close()


def progress(nzo: NzbObject) -> Optional[str]:
    """Members verified out of members known, over every mapped set of the job, or volumes decoded
    out of volumes for one being decoded"""
    if not (mapped := nzo.mapped_sets):
        return None
    known = verified = 0
    with mapped.lock:
        for mapped_set in mapped.sets.values():
            if mapped_set.decoder and mapped_set.decoder.is_alive():
                known += sum(setname == mapped_set.setname for setname in mapped.setnames.values())
                verified += mapped_set.decoder.volumes_read()
            else:
                known += mapped_set.known
                verified += mapped_set.verified
    if known:
        return "%02d/%02d" % (verified, known)
    return None


def hand_over(nzo: NzbObject, setname: str, mapped_set: MappedSet, files: list[str]):
    """Enter a mapped set whose members are all in place in the job's finished sets, as Direct Unpack's are,
    and write out any file that was named as one of its volumes but is no part of it"""
    left_out = [volume.path for volume, _ in mapped_set.extraction.status().left_out]
    for nzf in mapped_set.nzfs:
        if nzf.mapped_volume.path in left_out:
            logging.info("Mapped extraction of %s left out %s", setname, nzf.filename)
            write_volume_file(nzf.mapped_volume, nzf.filepath)
    nzo.mapped_sets.finished[setname] = files
    msg = T("Unpacked %s files/folders in %s") % (len(files), format_time_string(time.time() - mapped_set.start))
    nzo.set_unpack_info("Unpack", "%s - %s" % (T("Direct Unpack"), msg), setname)
    logging.info("Mapped extraction completed %s", setname)


def leave_as_volumes(nzo: NzbObject, setname: str, mapped_set: MappedSet):
    """Write the volumes of a mapped set out as plain files, and remove the members it extracted"""
    for nzf in mapped_set.nzfs:
        if not os.path.exists(nzf.filepath):
            write_volume_file(nzf.mapped_volume, nzf.filepath)
    members = {os.fspath(member.path) for member in mapped_set.collect_events(nzo).members if member.path}
    # With those that were decoded
    members.update(mapped_set.files or [])
    mapped_set.extraction.close(remove=True)
    take_back_memory(mapped_set.extraction)
    for path in members:
        if os.path.islink(path) or os.path.isfile(path):
            remove_file(path)
    for nzf in mapped_set.nzfs:
        nzf.mapped_volume = None
    del nzo.mapped_sets.sets[setname]


def decode_stopped(nzo: NzbObject, mapped_sets: list[MappedSet]) -> bool:
    """Decode each of the mapped sets that has all its bytes and stopped at a member that is not stored,
    and wait for them. False once post-processing is cancelled."""
    while nzo.pp_active:
        with nzo.mapped_sets.lock:
            for mapped_set in mapped_sets:
                if mapped_set.files is None and mapped_set.extraction.status().state is rars.MappedSetState.STOPPED:
                    mapped_set.start_decoder(nzo)
            decoders = [mapped_set.decoder for mapped_set in mapped_sets if mapped_set.decoder]
        decoders = [decoder for decoder in decoders if decoder.is_alive()]
        if not decoders:
            return True

        nzo.status = Status.EXTRACTING
        for decoder in decoders:
            while decoder.is_alive():
                nzo.set_action_line(T("Unpacking"), progress(nzo))
                decoder.join(timeout=1)
    return False


def is_short(nzo: NzbObject, mapped_set: MappedSet) -> bool:
    """Whether the mapped set lacks a volume that par2 lists or that was written as a plain file"""
    volumes = {nzf.filename for nzf in mapped_set.nzfs}
    # A RAR set can be mapped by another name than par2 has for its volumes
    setnames = {analyze_rar_filename(name)[0] for name in volumes}
    listed = {
        sanitize_filename(name, allow_subdirs=True)
        for par2pack in nzo.par2packs.values()
        for name in par2pack or {}
        if analyze_rar_filename(name)[0] in setnames
    }
    plain = any(
        nzf.mapped_volume is None
        and analyze_rar_filename(nzf.filename)[0] in setnames
        and nzf.filepath
        and os.path.exists(nzf.filepath)
        for nzf in nzo.finished_files
    )
    return plain or not listed <= volumes


def par2_covers(nzo: NzbObject, setname: str, mapped_set: MappedSet) -> bool:
    """Whether par2 finds every volume of the mapped set by name, to repair it through its mapped volumes"""
    volumes = sum(name == setname for name in nzo.mapped_sets.setnames.values())
    return (
        len(mapped_set.nzfs) == volumes
        and all(nzo.par2_file_size(nzf.filename) is not None for nzf in mapped_set.nzfs)
        and not is_short(nzo, mapped_set)
    )


def finish(nzo: NzbObject, before_repair: bool = False, unpack: bool = True):
    """Tell each mapped set nothing more is coming, and wait for those being decoded. A set whose
    members are all in place is handed to unpacking as finished, one that wrote no member, needs
    another password or is short of a volume is left as plain volume files to repair and unpack,
    as is every mapped set of a job that is no longer unpacked. Before repair, one that par2 covers is
    left as it is."""
    if not (mapped := nzo.mapped_sets):
        return

    with mapped.lock:
        ending = {
            setname: mapped_set
            for setname, mapped_set in mapped.sets.items()
            if setname not in mapped.finished
            and not (before_repair and unpack and par2_covers(nzo, setname, mapped_set))
        }
        # Those of a failed job are kept for a retry
        short = [
            mapped_set
            for mapped_set in ending.values()
            if not nzo.fail_msg and (not unpack or is_short(nzo, mapped_set))
        ]
    if any(mapped_set.placeholder for mapped_set in short):
        open_placeholders(nzo)
    with mapped.lock:
        try:
            for mapped_set in ending.values():
                if mapped_set.files is None:
                    mapped_set.extraction.finish()
        except ValueError:
            if nzo.pp_active:
                # Closed by a shutdown
                raise
            logging.debug("Mapped sets of %s were closed, its post-processing was cancelled", nzo.final_name)
            return
    # Not those short of a volume, unless a decode already runs
    decoding = [mapped_set for mapped_set in ending.values() if mapped_set not in short or mapped_set.decoder]
    if not decode_stopped(nzo, decoding):
        return

    with nzo.lock, mapped.lock:
        for setname, mapped_set in ending.items():
            if mapped_set in short:
                logging.info("Mapped set %s of %s is left as its volumes", setname, nzo.final_name)
                leave_as_volumes(nzo, setname, mapped_set)
                continue
            if mapped_set.files is not None:
                hand_over(nzo, setname, mapped_set, mapped_set.files)
                continue
            status = mapped_set.collect_events(nzo)
            # How a wrong password shows in RAR 2.9 to 4.x
            wrong_password = (
                not before_repair
                and not nzo.fail_msg
                and setname not in mapped.checked
                and any(
                    member.info.is_encrypted and member.state is rars.MappedMemberState.FAILED
                    for member in status.members
                )
            )
            if status.state is rars.MappedSetState.COMPLETE:
                hand_over(nzo, setname, mapped_set, mapped_set.files)
            elif status.state is rars.MappedSetState.NEEDS_PASSWORD or wrong_password or not mapped_set.wrote_member:
                logging.info("Mapped extraction of %s ended as %s, unpacking its volumes", setname, status.state.value)
                leave_as_volumes(nzo, setname, mapped_set)


def complete_sets(nzo: NzbObject) -> bool:
    """Hand each mapped set left after repair to unpacking. False when one could not be completed."""
    if not (mapped := nzo.mapped_sets):
        return True

    if not nzo.pp_active:
        return False

    with nzo.lock, mapped.lock:
        for setname, mapped_set in mapped.sets.items():
            if setname in mapped.finished:
                continue
            status = mapped_set.collect_events(nzo)
            if status.state is rars.MappedSetState.COMPLETE:
                hand_over(nzo, setname, mapped_set, mapped_set.files)
                continue

            error = T("Missing files")
            if status.state is rars.MappedSetState.STOPPED:
                error = str(mapped_set.decoder.error)
            elif status.stop:
                error = status.stop.kind.value

            msg = T("Unpacking failed, %s") % error
            nzo.fail_msg = msg
            nzo.set_unpack_info("Unpack", msg, setname)
            logging.info("Mapped extraction of %s could not be completed: %s", setname, error)
            return False
    return True


def reopen(nzo: NzbObject):
    """Create the mapped sets of a job loaded after a restart, or taken back on a retry, again over
    their volumes. An article marked on disk that rars did not keep is marked to be downloaded again,
    and an undamaged one a retry left to download that rars kept is marked on disk."""
    if not (mapped := nzo.mapped_sets) or not (state := mapped.saved):
        return

    by_name = {nzf.filename: nzf for nzf in nzo.files + nzo.finished_files}
    kept_articles = []
    with mapped.lock:
        mapped.nzo = nzo
        mapped.saved = None
        mapped.from_par2 = state.get("from_par2", set())
        # A retry has none yet, its files have their NZB names
        if not mapped.from_par2 and not mapped.setnames:
            for nzf in nzo.files:
                if setname := analyze_rar_filename(nzf.filename)[0]:
                    mapped.setnames[nzf.nzf_id] = setname
        mapped.decided = state["decided"]
        if state["unpack_dir_info"]:
            tmp_workdir_complete, workdir_complete, one_folder, marker_file = state["unpack_dir_info"]
            if os.path.isdir(tmp_workdir_complete):
                file_sorter = get_complete_directory(nzo)[1]
                nzo.unpack_dir_info = (tmp_workdir_complete, workdir_complete, file_sorter, one_folder, marker_file)

        for setname, saved_set in state["sets"].items():
            mapped_set = MappedSet(setname)
            mapped_set.start = saved_set["start"]
            mapped_set.files = saved_set["files"]
            if mapped_set.files is not None and not all(map(os.path.exists, mapped_set.files)):
                logging.info("What mapped set %s extracted is gone, downloading it again", setname)
                mapped_set.files = None
            volumes = []
            crcs = {}
            for filename, hint, size, pieces in saved_set["volumes"]:
                if not (nzf := by_name.get(filename) or by_name.get(nzo.renames.get(filename))):
                    logging.info("No file %s left for mapped set %s", filename, setname)
                    continue
                if not nzf.filepath:
                    # Made again from the NZB by a retry, under its NZB name
                    nzf.filename = filename
                    nzf.filename_checked = True
                    nzf.filepath = os.path.join(nzo.download_path, filename)
                    nzo.filenames.add(filename)
                if not nzf.import_finished:
                    nzf.finish_import()
                if len(pieces) == len(nzf.decodetable):
                    for article, (data_begin, data_size, crc) in zip(nzf.decodetable, pieces):
                        if article.data_begin is None:
                            article.data_begin = data_begin
                            article.data_size = article.decoded_size = data_size
                            crcs[article] = crc
                mapped.setnames[nzf.nzf_id] = setname
                mapped_set.nzfs.append(nzf)
                mapped_set.hints[nzf.nzf_id] = hint
                volumes.append((nzf, hint, size))
            mapped.sets[setname] = mapped_set

            logging.info("Mapping RAR set %s of %s again", setname, nzo.final_name)
            # Not received, though no member needed them
            lost = {article for nzf, _, _ in volumes for article in nzf.articles if crcs.get(article, True) is None}
            mapped_set.placeholder = mapped_set.files is not None and not lost
            try:
                if mapped_set.placeholder:
                    placeholder_path = os.path.join(nzo.admin_path, MAPPED_PLACEHOLDER_DIR)
                    mapped_set.extraction = rars.MappedExtraction(placeholder_path, placeholder_path)
                else:
                    mapped_set.extraction = open_extraction(nzo, prepare_extraction_path(nzo)[0])
                for nzf, hint, size in volumes:
                    nzf.mapped_volume = mapped_set.extraction.volume(nzf.filepath, name_hint=hint, size=size)
                    nzf.mapped_volume.close()
                    nzf.preallocated = size is not None
            except (rars.Error, OSError):
                logging.warning(T("Cannot map RAR set %s again, downloading it again"), setname)
                logging.info("Traceback: ", exc_info=True)
                del mapped.sets[setname]
                mapped_set.extraction = None
                for nzf, _, _ in volumes:
                    nzf.mapped_volume = None
                    nzf.preallocated = False

            for nzf, _, _ in volumes:
                if mapped_set.files is not None:
                    # Extracted in full, only a retry has anything left to download
                    for article in nzf.articles:
                        if article not in lost:
                            article.crc32 = crcs.get(article)
                            kept_articles.append(article)
                    continue
                received = received_articles(nzf)
                for article in nzf.decodetable:
                    if article.data_begin is None or not article.data_size or article.failed:
                        continue
                    kept = article in received
                    if not kept and article not in nzf.articles:
                        mapped.lost = True
                    if article.on_disk and not kept:
                        fetch_again(article)
                    elif kept and article in nzf.articles and crcs.get(article) is not None:
                        article.crc32 = crcs[article]
                        kept_articles.append(article)
            if mapped_set.extraction is not None and mapped_set.files is None:
                mapped_set.collect_events(nzo)

    for article in kept_articles:
        article.on_disk = True
        nzo.remove_article(article, True)

    # Those that waited to be adopted
    for nzf in nzo.files + nzo.finished_files:
        if mapped.from_par2 and nzf.filepath and nzf.mapped_volume is None and not nzf.assembled:
            nzo.verify_nzf_filename(nzf)
            adopt(nzf)


def restore(nzo: NzbObject):
    """Take back the mapped sets a retried job left in its admin folder"""
    if state := load_data(MAPPED_FILE, nzo.admin_path, remove=True):
        nzo.mapped_sets = MappedSets(nzo, {})
        nzo.mapped_sets.saved = state
        reopen(nzo)
    elif cfg.mapped_extraction():
        logging.info("Not mapping the RAR sets of %s, a retry only carries on with those it had", nzo.final_name)


def close(nzo: NzbObject, remove: bool = False, discard: bool = False):
    """Close the job's mapped sets, which keep what a restart needs unless removed. Discarding
    also deletes the members they extracted, with the job's extraction folder."""
    if not (mapped := nzo.mapped_sets):
        return
    with mapped.lock:
        for mapped_set in mapped.sets.values():
            if mapped_set.extraction is not None:
                try:
                    mapped_set.extraction.close(remove=remove)
                except (rars.Error, OSError, ValueError):
                    logging.info("Could not close mapped set %s", mapped_set.setname, exc_info=True)
                take_back_memory(mapped_set.extraction)
        if discard and nzo.unpack_dir_info:
            directory, _, _, one_folder, _ = nzo.unpack_dir_info
            # Without a job folder it holds other jobs too
            if not one_folder:
                try:
                    remove_all(directory, recursive=True)
                except OSError:
                    logging.info("Failed to remove %s", directory, exc_info=True)


def keep_failed(nzo: NzbObject, newfiles: list[str]) -> Optional[tuple[str, list[str]]]:
    """Give the extraction folder of a failed job its failed name, for a retry to carry on from. Returns
    the folder and the new paths of the files, None when there is no mapped set or no job folder."""
    if not nzo.mapped_sets or not nzo.mapped_sets.sets or not nzo.unpack_dir_info:
        return None
    directory, workdir_complete, file_sorter, one_folder, marker_file = nzo.unpack_dir_info
    if one_folder:
        return None

    failed = directory.replace("_UNPACK_", "_FAILED_")
    if not cfg.folder_rename() or failed == directory:
        return directory, newfiles

    # Lets go of the files in the folder
    close(nzo)
    failed = get_unique_dir(failed, create_dir=False)
    try:
        renamer(directory, failed)
    except Exception:
        logging.error(T('Error renaming "%s" to "%s"'), clip_path(directory), clip_path(failed))
        logging.info("Traceback: ", exc_info=True)
        return directory, newfiles

    nzo.unpack_dir_info = (failed, workdir_complete, file_sorter, one_folder, marker_file)
    with nzo.mapped_sets.lock:
        for mapped_set in nzo.mapped_sets.sets.values():
            if mapped_set.files is not None:
                mapped_set.files = [path.replace(directory, failed, 1) for path in mapped_set.files]
    return failed, [path.replace(directory, failed, 1) for path in newfiles]


def remove_failed(download_path: str):
    """Delete the _FAILED_ folder that was kept for a retry of the failed job with this download folder"""
    if not (state := load_data(MAPPED_FILE, os.path.join(download_path, JOB_ADMIN), remove=False, silent=True)):
        return
    if state["unpack_dir_info"] and os.path.basename(state["unpack_dir_info"][0]).startswith("_FAILED_"):
        remove_all(state["unpack_dir_info"][0], recursive=True)


def discard(nzo: NzbObject):
    """Delete the job's mapped sets with all they extracted"""
    if nzo.mapped_sets:
        nzo.abort_direct_unpacker()
        close(nzo, remove=True, discard=True)
        nzo.mapped_sets = None
        nzo.unpack_dir_info = None
