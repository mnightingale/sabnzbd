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
sabnzbd.mappedextraction - extract RAR sets of stored members while they download
"""

import logging
import os
import threading
import time
from typing import Optional

import rars

import sabnzbd
import sabnzbd.cfg as cfg
from sabnzbd.directunpacker import analyze_rar_filename, rar_set_volumes
from sabnzbd.constants import MAPPED_FILE, MAPPED_VOLUME_COPY_SIZE
from sabnzbd.filesystem import clip_path, load_data, remove_all, remove_file
from sabnzbd.misc import format_time_string, get_all_passwords
from sabnzbd.nzb import NzbFile, NzbObject
from sabnzbd.postproc import get_complete_directory, prepare_extraction_path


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
        # The member paths once every member verified, after which its volumes are sized
        # placeholders in the admin folder on a restart
        self.files: Optional[list[str]] = None

    def collect_events(self, nzo: NzbObject) -> rars.MappedStatus:
        """Log what the writes did since the last call and return the set's status"""
        for event in self.extraction.events():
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
            elif event.kind is rars.MappedEventKind.STOPPED:
                logging.info("Mapped extraction of %s stopped: %s", self.setname, event.stop.kind)
            else:
                logging.info("Mapped extraction of %s %s", self.setname, event.kind)

        status = self.extraction.status()
        self.known = len(status.members)
        self.verified = sum(member.state is rars.MappedMemberState.VERIFIED for member in status.members)
        self.wrote_member = any(
            member.written or member.state is not rars.MappedMemberState.WRITING for member in status.members
        )
        if self.files is None and status.state is rars.MappedSetState.COMPLETE:
            self.files = [os.fspath(member.path) for member in status.members if member.path]
        return status


class MappedSets:
    """The RAR sets of a job that are extracted while it downloads"""

    def __init__(self, nzo: Optional[NzbObject], setnames: dict[str, str]):
        self.nzo = nzo
        self.lock = threading.Lock()
        # The set of each file by the name it was posted with, by nzf_id
        self.setnames = setnames
        # Sets decided on, when their first file was written or once no password fitted
        self.decided: set[str] = set()
        # Sets whose passwords were checked
        self.checked: set[str] = set()
        self.sets: dict[str, MappedSet] = {}
        # Sets whose members all verified, as (volumes, files) like Direct Unpack's
        self.finished: dict[str, tuple[list[str], list[str]]] = {}
        # What a restart or a retry creates the sets again from
        self.saved: Optional[dict] = None

    def state(self) -> dict:
        """The sets by the names of their volumes, for a restart or a retry to create them again"""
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
                        offsets = [(article.data_begin, article.data_size) for article in nzf.decodetable]
                    volumes.append((nzf.filename, mapped_set.hints[nzf.nzf_id], size, offsets))
                sets[setname] = {"start": mapped_set.start, "files": mapped_set.files, "volumes": volumes}
            return {
                "setnames": dict(self.setnames),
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
    """Mark a new job for mapping when the names it was posted with are mostly RAR volumes"""
    if not cfg.mapped_extraction() or not cfg.direct_write():
        return
    if rar_set_volumes([nzf.filename for nzf in nzo.files]):
        nzo.mapped_sets = MappedSets(
            nzo, {nzf.nzf_id: setname for nzf in nzo.files if (setname := analyze_rar_filename(nzf.filename)[0])}
        )


def check_password(nzf: NzbFile, data: bytearray):
    """Find the password of the file's set from the headers in its first article. A set that none of
    the job's passwords is proven to fit is not mapped, and its plain volumes are left to unpacking."""
    nzo = nzf.nzo
    if not (mapped := nzo.mapped_sets) or not (setname := mapped.setnames.get(nzf.nzf_id)):
        return

    with mapped.lock:
        if setname in mapped.checked or setname in mapped.decided:
            return
        try:
            check = rars.check_password(data, [], allow_truncated=True)
            if check.needs_password:
                passwords = [password for password in get_all_passwords(nzo) if password]
                check = rars.check_password(data, passwords, allow_truncated=True)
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


def volume_for(nzf: NzbFile) -> Optional[rars.MappedVolume]:
    """The mapped volume to write the file through, when the name it was posted with places it in a mapped set"""
    if nzf.mapped_volume is not None:
        return nzf.mapped_volume

    nzo = nzf.nzo
    if not (mapped := nzo.mapped_sets) or nzf.type == "uu":
        return None
    if not (setname := mapped.setnames.get(nzf.nzf_id)):
        return None

    with mapped.lock:
        if not (mapped_set := mapped.sets.get(setname)):
            if setname in mapped.decided:
                return None
            # Decided once per set
            mapped.decided.add(setname)
            if not nzo.unpack or cfg.flat_unpack() or not cfg.mapped_extraction() or not cfg.direct_write():
                return None

            try:
                directory, _, _, one_folder, _ = prepare_extraction_path(nzo)
            except Exception:
                logging.info("No extraction folder to map %s into", setname, exc_info=True)
                return None
            if one_folder:
                return None

            logging.info("Mapping RAR set %s of %s into %s", setname, nzo.final_name, directory)
            mapped_set = mapped.sets[setname] = MappedSet(setname)
            mapped_set.extraction = rars.MappedExtraction(
                directory,
                nzo.admin_path,
                password=nzo.correct_password or nzo.password or None,
                restore_times=not cfg.ignore_unrar_dates(),
                restore_modes=False,
            )

        nzf.mapped_volume = mapped_set.extraction.volume(nzf.filepath, size=nzf.file_size)
        if nzf.file_size:
            nzf.preallocated = True
        mapped_set.nzfs.append(nzf)
        mapped_set.hints[nzf.nzf_id] = os.path.basename(nzf.filepath)
    return nzf.mapped_volume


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


def file_done(nzo: NzbObject, nzf: NzbFile) -> Optional[list[str]]:
    """Collect the events of a finished file's mapped set, for the names of the members known so
    far. None once the set stopped before writing any member, as for a compressed set, whose
    volume is then written out as a plain volume."""
    if not (mapped := nzo.mapped_sets):
        return []
    try:
        with mapped.lock:
            mapped_set = mapped.sets[mapped.setnames[nzf.nzf_id]]
            if mapped_set.files is not None:
                return []
            status = mapped_set.collect_events(nzo)
            if not status.stop or mapped_set.wrote_member:
                return [info.filename for info in mapped_set.extraction.infolist() if not info.is_dir()]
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


def progress(nzo: NzbObject) -> Optional[str]:
    """Members verified out of members known, over every mapped set of the job"""
    if not (mapped := nzo.mapped_sets):
        return None
    with mapped.lock:
        known = sum(mapped_set.known for mapped_set in mapped.sets.values())
        verified = sum(mapped_set.verified for mapped_set in mapped.sets.values())
    if known:
        return "%02d/%02d" % (verified, known)
    return None


def hand_over(nzo: NzbObject, setname: str, mapped_set: MappedSet, files: list[str]):
    """Enter a set whose members are all in place in the job's finished sets, as Direct Unpack's are,
    and write out any file that was named as one of its volumes but is no part of it"""
    left_out = [volume.path for volume, _ in mapped_set.extraction.status().left_out]
    for nzf in mapped_set.nzfs:
        if nzf.mapped_volume.path in left_out:
            logging.info("Mapped extraction of %s left out %s", setname, nzf.filename)
            write_volume_file(nzf.mapped_volume, nzf.filepath)
    nzo.mapped_sets.finished[setname] = ([nzf.filepath for nzf in mapped_set.nzfs], files)
    msg = T("Unpacked %s files/folders in %s") % (len(files), format_time_string(time.time() - mapped_set.start))
    nzo.set_unpack_info("Unpack", "%s - %s" % (T("Direct Unpack"), msg), setname)
    logging.info("Mapped extraction completed %s", setname)


def finish(nzo: NzbObject):
    """Tell each mapped set nothing more is coming. A set whose members all verified is
    handed to unpacking as finished, one that stopped before writing any member or needs another
    password is left as plain volume files to unpack."""
    if not (mapped := nzo.mapped_sets):
        return

    with mapped.lock:
        for setname, mapped_set in list(mapped.sets.items()):
            if mapped_set.files is not None:
                hand_over(nzo, setname, mapped_set, mapped_set.files)
                continue
            mapped_set.extraction.finish()
            status = mapped_set.collect_events(nzo)
            if status.state is rars.MappedSetState.COMPLETE:
                hand_over(nzo, setname, mapped_set, mapped_set.files)
            elif status.state is rars.MappedSetState.NEEDS_PASSWORD or not mapped_set.wrote_member:
                logging.info("Mapped extraction of %s ended as %s, unpacking its volumes", setname, status.state.value)
                for nzf in mapped_set.nzfs:
                    if not os.path.exists(nzf.filepath):
                        write_volume_file(nzf.mapped_volume, nzf.filepath)
                mapped_set.extraction.close(remove=True)
                for member in status.members:
                    if member.path and not os.path.isdir(member.path):
                        remove_file(os.fspath(member.path))
                for nzf in mapped_set.nzfs:
                    nzf.mapped_volume = None
                del mapped.sets[setname]


def complete_sets(nzo: NzbObject) -> bool:
    """Hand each mapped set left after repair to unpacking, extracting the rest of one that
    stopped at a compressed member first. False when a set could not be completed."""
    if not (mapped := nzo.mapped_sets):
        return True

    with mapped.lock:
        for setname, mapped_set in mapped.sets.items():
            if setname in mapped.finished:
                continue
            status = mapped_set.collect_events(nzo)
            if status.state is rars.MappedSetState.COMPLETE:
                hand_over(nzo, setname, mapped_set, mapped_set.files)
                continue

            error = T("Missing files")
            if status.state is rars.MappedSetState.STOPPED:
                logging.info("Mapped extraction of %s extracts the rest from %s", setname, status.stop.name)
                try:
                    rest = [os.fspath(path) for path in mapped_set.extraction.extract_rest()]
                except (rars.Error, OSError, ValueError) as rest_error:
                    error = str(rest_error)
                else:
                    files = [os.fspath(member.path) for member in status.members if member.path]
                    hand_over(nzo, setname, mapped_set, files + rest)
                    continue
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
    and an article a retry left to download that rars kept is marked on disk."""
    if not (mapped := nzo.mapped_sets) or not (state := mapped.saved):
        return

    by_name = {nzf.filename: nzf for nzf in nzo.files + nzo.finished_files}
    kept_articles = []
    with mapped.lock:
        mapped.nzo = nzo
        mapped.saved = None
        # Sets by the names the files were posted with, overridden by the saved sets
        for nzf in nzo.files:
            if setname := analyze_rar_filename(nzf.filename)[0]:
                mapped.setnames.setdefault(nzf.nzf_id, setname)
        mapped.decided = state["decided"]
        if state["unpack_dir_info"]:
            tmp_workdir_complete, workdir_complete, one_folder, marker_file = state["unpack_dir_info"]
            file_sorter = get_complete_directory(nzo)[1]
            nzo.unpack_dir_info = (tmp_workdir_complete, workdir_complete, file_sorter, one_folder, marker_file)

        for setname, saved_set in state["sets"].items():
            mapped_set = MappedSet(setname)
            mapped_set.start = saved_set["start"]
            mapped_set.files = saved_set["files"]
            volumes = []
            for filename, hint, size, offsets in saved_set["volumes"]:
                if not (nzf := by_name.get(filename) or by_name.get(nzo.renames.get(filename))):
                    logging.info("No file %s left for mapped set %s", filename, setname)
                    continue
                if not nzf.filepath:
                    # Made again from the NZB by a retry, under the name it was posted with
                    nzf.filename = filename
                    nzf.filename_checked = True
                    nzf.filepath = os.path.join(nzo.download_path, filename)
                    nzo.filenames.add(filename)
                if not nzf.import_finished:
                    nzf.finish_import()
                if len(offsets) == len(nzf.decodetable):
                    for article, (data_begin, data_size) in zip(nzf.decodetable, offsets):
                        if article.data_begin is None:
                            article.data_begin = data_begin
                            article.data_size = data_size
                mapped.setnames[nzf.nzf_id] = setname
                mapped_set.nzfs.append(nzf)
                mapped_set.hints[nzf.nzf_id] = hint
                volumes.append((nzf, hint, size))
            mapped.sets[setname] = mapped_set

            logging.info("Mapping RAR set %s of %s again", setname, nzo.final_name)
            try:
                if mapped_set.files is not None:
                    mapped_set.extraction = rars.MappedExtraction(nzo.admin_path, nzo.admin_path)
                else:
                    mapped_set.extraction = rars.MappedExtraction(
                        nzo.unpack_dir_info[0],
                        nzo.admin_path,
                        password=nzo.correct_password or nzo.password or None,
                        restore_times=not cfg.ignore_unrar_dates(),
                        restore_modes=False,
                    )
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
            if mapped_set.files is not None:
                continue

            for nzf, _, _ in volumes:
                received = []
                if nzf.mapped_volume is not None:
                    for start, length in sorted(nzf.mapped_volume.received()):
                        if received and start <= received[-1][1]:
                            received[-1][1] = max(received[-1][1], start + length)
                        else:
                            received.append([start, start + length])
                for article in nzf.decodetable:
                    if article.data_begin is None or not article.data_size or article.failed:
                        continue
                    end = article.data_begin + article.data_size
                    kept = any(start <= article.data_begin and end <= stop for start, stop in received)
                    if article.on_disk and not kept:
                        logging.info("Data of %s was not kept by its mapped set, downloading it again", article)
                        article.on_disk = False
                        article.crc32 = None
                        nzf.assembled = False
                    elif kept and not article.on_disk and article in nzf.articles:
                        kept_articles.append(article)
            if mapped_set.extraction is not None:
                mapped_set.collect_events(nzo)

    for article in kept_articles:
        article.on_disk = True
        nzo.remove_article(article, True)


def in_progress(nzo: NzbObject) -> bool:
    """A mapped set of the job is not extracted in full yet"""
    if mapped := nzo.mapped_sets:
        with mapped.lock:
            return any(mapped_set.files is None for mapped_set in mapped.sets.values())
    return False


def restore(nzo: NzbObject):
    """Take back the mapped sets a retried job left in its admin folder"""
    if state := load_data(MAPPED_FILE, nzo.admin_path, remove=True):
        nzo.mapped_sets = MappedSets(nzo, {})
        nzo.mapped_sets.saved = state
        reopen(nzo)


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
        if discard and nzo.unpack_dir_info:
            directory, _, _, one_folder, _ = nzo.unpack_dir_info
            # Without a job folder it holds other jobs too
            if not one_folder:
                try:
                    remove_all(directory, recursive=True)
                except OSError:
                    logging.info("Failed to remove %s", directory, exc_info=True)


def discard(nzo: NzbObject):
    """Delete the job's mapped sets with all they extracted, so a retry downloads them again"""
    if nzo.mapped_sets:
        nzo.abort_direct_unpacker()
        close(nzo, remove=True, discard=True)
        nzo.mapped_sets = None
        nzo.unpack_dir_info = None
