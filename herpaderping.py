"""Detect processes executed from an image whose file changed after mapping."""

import logging
import re
from typing import Iterable, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins import timeliner
from volatility3.plugins.windows import pslist, threads, vadinfo

vollog = logging.getLogger(__name__)

TEMP_PAYLOAD = re.compile(r"\\TH[0-9a-fA-F]{4}\.tmp$", re.IGNORECASE)


def _basename(path: Optional[str]) -> str:
    if not path or not isinstance(path, str):
        return ""
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _string(value) -> Optional[str]:
    try:
        result = value.get_string()
    except (AttributeError, exceptions.InvalidAddressException, TypeError, ValueError):
        return None
    return result if isinstance(result, str) and result else None


def _peb(proc) -> Tuple[Optional[int], Optional[str]]:
    try:
        peb = proc.get_peb()
    except (AttributeError, ValueError, exceptions.InvalidAddressException):
        return None, None
    try:
        image_base = int(peb.ImageBaseAddress)
    except (AttributeError, exceptions.InvalidAddressException, TypeError, ValueError):
        image_base = None
    try:
        image_path = _string(peb.ProcessParameters.ImagePathName)
    except (AttributeError, exceptions.InvalidAddressException):
        image_path = None
    return image_base, image_path


def _image_file_state(proc) -> Tuple[bool, bool]:
    """Return (null pointer, DeletePending)."""
    if not proc.has_member("ImageFilePointer"):
        return False, False
    try:
        file_object = proc.ImageFilePointer
        if file_object.vol.offset == 0:
            return True, False
        return False, bool(file_object.DeletePending == 1)
    except (AttributeError, exceptions.InvalidAddressException, TypeError, ValueError):
        return False, False


def _control_area(vad):
    try:
        if vad.has_member("ControlArea"):
            return vad.ControlArea
        if vad.has_member("Subsection"):
            return vad.Subsection.ControlArea
    except (AttributeError, exceptions.InvalidAddressException):
        pass
    return None


def _writable_references(vad) -> bool:
    """Section/file coherency is broken."""
    control_area = _control_area(vad)
    if control_area is None:
        return False
    for value in (
        lambda: control_area.Segment.WritableUserReferences,
        lambda: control_area.u.WritableUserReferences,
    ):
        try:
            return int(value()) > 0
        except (AttributeError, exceptions.InvalidAddressException, TypeError, ValueError):
            continue
    return False


def _vads(proc) -> List[Tuple[int, int, Optional[str], object]]:
    result = []
    for vad in vadinfo.VadInfo.list_vads(proc):
        try:
            start, end = vad.get_start(), vad.get_end()
        except (AttributeError, exceptions.InvalidAddressException, TypeError):
            continue
        path = vad.get_file_name()
        result.append((start, end, path if isinstance(path, str) and path else None, vad))
    return result


def _vad_at(vads, address: Optional[int]):
    if address is None:
        return None
    for vad in vads:
        if vad[0] <= address < vad[1]:
            return vad
    return None


def _temporary(path: Optional[str]) -> bool:
    if not path:
        return False
    return bool(TEMP_PAYLOAD.search(path)) or (
        _basename(path).endswith(".tmp") and "\\temp\\" in path.lower()
    )


def _display(value) -> object:
    return value if isinstance(value, str) and value else renderers.NotAvailableValue()


class Herpaderping(interfaces.plugins.PluginInterface, timeliner.TimeLinerInterface):
    """Lists processes executed from a file changed after the image was mapped."""

    _required_framework_version = (2, 4, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel", architectures=["Intel32", "Intel64"]
            ),
            requirements.ListRequirement(
                name="pid", element_type=int,
                description="Process IDs to include (all other processes are excluded)",
                optional=True,
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 1)
            ),
            requirements.VersionRequirement(
                name="threads", component=threads.Threads, version=(3, 0, 0)
            ),
        ]

    def _generator(self) -> Iterable[Tuple[int, Tuple]]:
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))

        for proc in pslist.PsList.list_processes(
            context=self.context,
            kernel_module_name=self.config["kernel"],
            filter_func=filter_func,
        ):
            try:
                pid = int(proc.UniqueProcessId)
                name = utility.array_to_string(proc.ImageFileName) or ""
                peb_base, peb_path = _peb(proc)
                section_base = int(proc.SectionBaseAddress)
                vads = _vads(proc)
                image_null, delete_pending = _image_file_state(proc)
            except (AttributeError, exceptions.InvalidAddressException, TypeError, ValueError) as exc:
                vollog.debug("Skipping process: %s", exc)
                continue

            section_vad = _vad_at(vads, section_base)
            peb_vad = _vad_at(vads, peb_base)
            section_path = section_vad[2] if section_vad else None
            peb_image_path = peb_vad[2] if peb_vad else None

            kernel_name = _basename(section_path)
            claimed = _basename(peb_path)
            path_mismatch = bool(kernel_name and claimed and kernel_name != claimed)
            temp_backer = any(_temporary(path) for path in (section_path, peb_image_path))

            broken = _writable_references(section_vad[3]) if section_vad else False
            # Classic keeps the path; check section state.
            legacy = image_null and not delete_pending and section_vad is not None and (
                broken or path_mismatch or temp_backer
            )
            if not ((path_mismatch and temp_backer) or legacy):
                continue

            evidence = []
            if path_mismatch:
                evidence.append("PEB path '%s' != image VAD '%s'" % (peb_path, section_path))
            if temp_backer:
                evidence.append("temporary payload backer")
            if image_null:
                evidence.append("null ImageFilePointer (section-based creation)")
            if broken:
                evidence.append("broken image/file coherency")

            yield 0, (
                pid,
                name,
                _display(peb_path),
                _display(section_path),
                format_hints.Hex(section_base),
                "; ".join(evidence) or "herpaderping candidate",
            )

    def generate_timeline(self):
        for row in self._generator():
            _, row_data = row
            yield (
                "Herpaderping candidate: %s (%d)" % (row_data[1], row_data[0]),
                timeliner.TimeLinerType.CREATED,
                row_data,
            )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("PEB ImagePathName", str),
                ("Image VAD Path", str),
                ("Section Base", format_hints.Hex),
                ("Evidence", str),
            ],
            self._generator(),
        )
