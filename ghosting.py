"""Detect processes started from delete-pending image sections."""

import logging
from typing import Iterable, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, threads, vadinfo

vollog = logging.getLogger(__name__)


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
    if not proc.has_member("ImageFilePointer"):
        return False, False
    try:
        file_object = proc.ImageFilePointer
        if file_object.vol.offset == 0:
            return True, False
        return False, bool(file_object.DeletePending == 1)
    except (AttributeError, exceptions.InvalidAddressException, TypeError, ValueError):
        return False, False


def _delete_on_close(vad) -> bool:
    try:
        if vad.has_member("ControlArea"):
            control_area = vad.ControlArea
        elif vad.has_member("Subsection"):
            control_area = vad.Subsection.ControlArea
        else:
            return False
        return bool(control_area.u.Flags.DeleteOnClose)
    except (AttributeError, exceptions.InvalidAddressException, TypeError, ValueError):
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


def _display(value) -> object:
    return value if isinstance(value, str) and value else renderers.NotAvailableValue()


class Ghosting(interfaces.plugins.PluginInterface):
    """Lists processes whose image came from a delete-pending file."""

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
                _, peb_path = _peb(proc)
                section_base = int(proc.SectionBaseAddress)
                vads = _vads(proc)
                image_null, delete_pending = _image_file_state(proc)
            except (AttributeError, exceptions.InvalidAddressException, TypeError, ValueError) as exc:
                vollog.debug("Skipping process: %s", exc)
                continue

            vads_to_check = [vad for vad in vads if vad[2] or vad[0] == section_base]
            delete_on_close_vads = [vad for vad in vads_to_check if _delete_on_close(vad[3])]
            if not (delete_pending or delete_on_close_vads or image_null):
                continue

            evidence = []
            if delete_pending:
                evidence.append("DeletePending image FILE_OBJECT")
            if delete_on_close_vads:
                evidence.append("DeleteOnClose VAD at %#x" % delete_on_close_vads[0][0])
            if image_null:
                evidence.append("null ImageFilePointer (weaker: legacy section creation)")

            yield 0, (
                pid,
                name,
                _display(peb_path),
                format_hints.Hex(section_base),
                format_hints.Hex(delete_on_close_vads[0][0]) if delete_on_close_vads else renderers.NotAvailableValue(),
                "; ".join(evidence),
            )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("PEB ImagePathName", str),
                ("Section Base", format_hints.Hex),
                ("DeleteOnClose VAD", format_hints.Hex),
                ("Evidence", str),
            ],
            self._generator(),
        )
