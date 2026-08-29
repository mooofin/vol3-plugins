"""Detect processes running from a second image VAD."""

import logging
from typing import Iterable, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, threads, vadinfo

vollog = logging.getLogger(__name__)


def _basename(path: Optional[str]) -> str:
    if not path or not isinstance(path, str):
        return ""
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _peb_base(proc) -> Optional[int]:
    try:
        return int(proc.get_peb().ImageBaseAddress)
    except (AttributeError, ValueError, exceptions.InvalidAddressException, TypeError):
        return None


def _vads(proc) -> List[Tuple[int, int, Optional[str]]]:
    result = []
    for vad in vadinfo.VadInfo.list_vads(proc):
        try:
            start, end = vad.get_start(), vad.get_end()
        except (AttributeError, exceptions.InvalidAddressException, TypeError):
            continue
        path = vad.get_file_name()
        result.append((start, end, path if isinstance(path, str) and path else None))
    return result


def _vad_at(vads, address: Optional[int]):
    if address is None:
        return None
    for vad in vads:
        if vad[0] <= address < vad[1]:
            return vad
    return None


def _thread_addresses(context, kernel_module_name: str, proc) -> Tuple[Optional[int], Optional[int]]:
    try:
        for thread in threads.Threads.list_threads(context, kernel_module_name, proc):
            try:
                return int(thread.StartAddress), int(thread.Win32StartAddress)
            except (AttributeError, exceptions.InvalidAddressException, TypeError, ValueError):
                continue
    except (AttributeError, exceptions.InvalidAddressException, TypeError, ValueError):
        pass
    return None, None


def _hex(value) -> object:
    return format_hints.Hex(value) if value is not None else renderers.NotAvailableValue()


def _display(value) -> object:
    return value if isinstance(value, str) and value else renderers.NotAvailableValue()


class HerpaderplyHollowing(interfaces.plugins.PluginInterface):
    """Lists processes running from an image VAD other than the kernel's."""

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
        kernel_name = self.config["kernel"]
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))

        for proc in pslist.PsList.list_processes(
            context=self.context,
            kernel_module_name=kernel_name,
            filter_func=filter_func,
        ):
            try:
                pid = int(proc.UniqueProcessId)
                name = utility.array_to_string(proc.ImageFileName) or ""
                section_base = int(proc.SectionBaseAddress)
                peb_base = _peb_base(proc)
                vads = _vads(proc)
            except (AttributeError, exceptions.InvalidAddressException, TypeError, ValueError) as exc:
                vollog.debug("Skipping process: %s", exc)
                continue

            if peb_base is None or peb_base == section_base:
                continue

            section_vad = _vad_at(vads, section_base)
            peb_vad = _vad_at(vads, peb_base)
            if not (section_vad and peb_vad and section_vad[2] and peb_vad[2]):
                continue
            if _basename(section_vad[2]) == _basename(peb_vad[2]):
                continue

            start_address, win32_start = _thread_addresses(self.context, kernel_name, proc)
            thread_vad = _vad_at(vads, win32_start if win32_start is not None else start_address)
            thread_path = thread_vad[2] if thread_vad else None
            if thread_path and _basename(thread_path) == _basename(peb_vad[2]):
                note = "thread starts in the second image VAD"
            else:
                note = "PEB image base differs from the kernel's section base"

            yield 0, (
                pid,
                name,
                _hex(section_base),
                _hex(peb_base),
                _hex(start_address),
                _hex(win32_start),
                _display(section_vad[2]),
                _display(peb_vad[2]),
                note,
            )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Section Base", format_hints.Hex),
                ("PEB Image Base", format_hints.Hex),
                ("Thread Start", format_hints.Hex),
                ("Win32 Start", format_hints.Hex),
                ("Kernel Image VAD", str),
                ("PEB Image VAD", str),
                ("Note", str),
            ],
            self._generator(),
        )
