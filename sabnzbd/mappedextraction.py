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

import sabnzbd.cfg as cfg
from sabnzbd.directunpacker import analyze_rar_filename, rar_set_volumes
from sabnzbd.constants import MAPPED_VOLUME_COPY_SIZE
from sabnzbd.misc import format_time_string
from sabnzbd.nzb import NzbFile, NzbObject
from sabnzbd.postproc import prepare_extraction_path


class MappedSet:
    """One RAR set whose volumes are written through the mapped volumes of a rars.MappedExtraction"""

    def __init__(self, setname: str, directory: str, admin: str, password: Optional[str]):
        self.setname = setname
        self.extraction = rars.MappedExtraction(
            directory,
            admin,
            password=password,
            restore_times=not cfg.ignore_unrar_dates(),
            restore_modes=False,
        )
        self.nzfs: list[NzbFile] = []
        self.start = time.time()
        self.verified = 0
        self.known = 0
        self.wrote_member = False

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
        return status


class MappedSets:
    """The RAR sets of a job that are extracted while it downloads"""

    def __init__(self, setnames: dict[str, str]):
        self.lock = threading.Lock()
        # The set of each file by the name it was posted with, by nzf_id
        self.setnames = setnames
        # Sets decided on when their first file was written
        self.decided: set[str] = set()
        self.sets: dict[str, MappedSet] = {}
        # Sets whose members all verified, as (volumes, files) like Direct Unpack's
        self.finished: dict[str, tuple[list[str], list[str]]] = {}


def find_sets(nzo: NzbObject):
    """Mark a new job for mapping when the names it was posted with are mostly RAR volumes"""
    if not cfg.mapped_extraction() or not cfg.direct_write():
        return
    if rar_set_volumes([nzf.filename for nzf in nzo.files]):
        nzo.mapped_sets = MappedSets(
            {nzf.nzf_id: setname for nzf in nzo.files if (setname := analyze_rar_filename(nzf.filename)[0])}
        )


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
            mapped_set = mapped.sets[setname] = MappedSet(
                setname, directory, nzo.admin_path, nzo.correct_password or nzo.password or None
            )

        nzf.mapped_volume = mapped_set.extraction.volume(nzf.filepath, size=nzf.file_size)
        if nzf.file_size:
            nzf.preallocated = True
        mapped_set.nzfs.append(nzf)
    return nzf.mapped_volume


def write_volume_file(volume: rars.MappedVolume, path: str):
    """Write a mapped volume's bytes, kept in its journal, out as a plain volume file"""
    size = volume.size
    with open(path, "wb") as file:
        for offset in range(0, size, MAPPED_VOLUME_COPY_SIZE):
            file.write(volume.read(offset, min(MAPPED_VOLUME_COPY_SIZE, size - offset)))
    volume.close()


def file_done(nzo: NzbObject, nzf: NzbFile) -> bool:
    """Collect the events of a finished file's mapped set. False once the set stopped before
    writing any member, as for a compressed set, whose volume is then written out as a plain volume."""
    with nzo.mapped_sets.lock:
        mapped_set = nzo.mapped_sets.sets[nzo.mapped_sets.setnames[nzf.nzf_id]]
        status = mapped_set.collect_events(nzo)
        if not status.stop or mapped_set.wrote_member:
            return True
    write_volume_file(nzf.mapped_volume, nzf.filepath)
    return False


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


def hand_over(
    nzo: NzbObject, setname: str, mapped_set: MappedSet, status: rars.MappedStatus, rest: Optional[list[str]] = None
):
    """Enter a set whose members are all in place in the job's finished sets, as Direct Unpack's are,
    and write out any file that was named as one of its volumes but is no part of it"""
    left_out = [volume.path for volume, _ in mapped_set.extraction.status().left_out]
    for nzf in mapped_set.nzfs:
        if nzf.mapped_volume.path in left_out:
            logging.info("Mapped extraction of %s left out %s", setname, nzf.filename)
            write_volume_file(nzf.mapped_volume, nzf.filepath)
    files = [os.fspath(member.path) for member in status.members if member.path] + (rest or [])
    nzo.mapped_sets.finished[setname] = ([nzf.filepath for nzf in mapped_set.nzfs], files)
    msg = T("Unpacked %s files/folders in %s") % (len(files), format_time_string(time.time() - mapped_set.start))
    nzo.set_unpack_info("Unpack", "%s - %s" % (T("Direct Unpack"), msg), setname)
    logging.info("Mapped extraction completed %s", setname)


def finish(nzo: NzbObject):
    """Tell each mapped set nothing more is coming. A set whose members all verified is
    handed to unpacking as finished, one that stopped before writing any member is left as
    plain volume files to unpack."""
    if not (mapped := nzo.mapped_sets):
        return

    with mapped.lock:
        for setname, mapped_set in list(mapped.sets.items()):
            mapped_set.extraction.finish()
            status = mapped_set.collect_events(nzo)
            if status.state is rars.MappedSetState.COMPLETE:
                hand_over(nzo, setname, mapped_set, status)
            elif not mapped_set.wrote_member:
                logging.info("Mapped extraction of %s wrote no member, unpacking its volumes", setname)
                for nzf in mapped_set.nzfs:
                    if not os.path.exists(nzf.filepath):
                        write_volume_file(nzf.mapped_volume, nzf.filepath)
                mapped_set.extraction.close(remove=True)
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
                hand_over(nzo, setname, mapped_set, status)
                continue

            error = T("Missing files")
            if status.state is rars.MappedSetState.STOPPED:
                logging.info("Mapped extraction of %s extracts the rest from %s", setname, status.stop.name)
                try:
                    rest = [os.fspath(path) for path in mapped_set.extraction.extract_rest()]
                except (rars.Error, OSError, ValueError) as rest_error:
                    error = str(rest_error)
                else:
                    hand_over(nzo, setname, mapped_set, status, rest)
                    continue
            elif status.stop:
                error = status.stop.kind.value

            msg = T("Unpacking failed, %s") % error
            nzo.fail_msg = msg
            nzo.set_unpack_info("Unpack", msg, setname)
            logging.info("Mapped extraction of %s could not be completed: %s", setname, error)
            return False
    return True
