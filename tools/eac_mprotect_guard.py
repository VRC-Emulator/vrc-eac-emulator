#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path



MPROTECT_SIGNATURE = bytes.fromhex(
    "f30f1efa554889e5534881ec8800000048897d884889758089957cffffff"
    "48898d70ffffff64488b042528000000488945e831c048837d88007407"
    "48837d8000750abb00000000e996000000"
)


REPORT_HELPER_SIGNATURE = bytes.fromhex(
    "f30f1efa41574156415541544989f4554889fd534883ec48"
)

REPORT_HELPER_EPILOGUE_PREFIX = bytes.fromhex(
    "488b44243864482b0425280000007405e8"
)
REPORT_HELPER_EPILOGUE_SUFFIX = bytes.fromhex(
    "4883c4485b5d415c415d415e415fc3"
)
NATIVE_REPORT_SIGNATURE = bytes.fromhex(
    "f30f1efa41574156415541544189f4554889d5"
)


WRAPPER_HEAD_SIZE = 16
PATCH_RETURN_ZERO = bytes.fromhex("31c0c3")
MIN_CODE_CAVE_SIZE = 128
MAX_MODULE_SIZE = 0x1000000


@dataclass(frozen=True)
class Mapping:
    begin: int
    end: int
    permissions: str
    offset: int
    path: str


class DetectionError(RuntimeError):
    pass


class ProcessMemory:
    def __init__(self, pid: int):
        self.fd = os.open(f"/proc/{pid}/mem", os.O_RDWR)

    def close(self) -> None:
        os.close(self.fd)

    def read(self, address: int, size: int) -> bytes:
        data = os.pread(self.fd, size, address)
        if len(data) != size:
            raise OSError(f"short read at {address:#x}: {len(data)} of {size} bytes")
        return data

    def write(self, address: int, data: bytes) -> None:
        written = os.pwrite(self.fd, data, address)
        if written != len(data):
            raise OSError(f"short write at {address:#x}: {written} of {len(data)} bytes")


def parse_maps(text: str) -> list[Mapping]:
    mappings = []
    for line in text.splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) < 5:
            continue
        begin, end = (int(value, 16) for value in fields[0].split("-"))
        mappings.append(
            Mapping(
                begin=begin,
                end=end,
                permissions=fields[1],
                offset=int(fields[2], 16),
                path=fields[5] if len(fields) == 6 else "",
            )
        )
    return mappings


def find_eac_mappings(mappings: list[Mapping]) -> list[Mapping]:
    candidates = [
        mapping
        for mapping in mappings
        if mapping.offset == 0
        and mapping.end - mapping.begin >= 0x10000
        and "/memfd:" in mapping.path
    ]
    if len(candidates) != 1:
        raise DetectionError(
            f"expected one EAC memfd base mapping, found {len(candidates)}"
        )

    base_mapping = candidates[0]
    module = [
        mapping
        for mapping in mappings
        if mapping.path == base_mapping.path
        and base_mapping.begin <= mapping.begin < base_mapping.begin + MAX_MODULE_SIZE
    ]
    if not module:
        raise DetectionError("EAC mappings disappeared")
    return sorted(module, key=lambda mapping: mapping.offset)


def executable_mappings(module: list[Mapping]) -> list[Mapping]:
    executable = [mapping for mapping in module if "x" in mapping.permissions]
    if not executable:
        raise DetectionError("EAC has no executable mapping")
    return executable


def find_all(data: bytes, pattern: bytes) -> list[int]:
    matches = []
    start = 0
    while True:
        found = data.find(pattern, start)
        if found < 0:
            return matches
        matches.append(found)
        start = found + 1


def find_unique_pattern(
    memory: ProcessMemory,
    mappings: list[Mapping],
    pattern: bytes,
    label: str,
) -> int:
    matches = []
    for mapping in mappings:
        data = memory.read(mapping.begin, mapping.end - mapping.begin)
        matches.extend(mapping.begin + offset for offset in find_all(data, pattern))
    if len(matches) != 1:
        offsets = ", ".join(f"{address:#x}" for address in matches) or "none"
        raise DetectionError(
            f"{label} signature is not unique ({len(matches)} matches: {offsets})"
        )
    return matches[0]


def address_in_mappings(address: int, mappings: list[Mapping]) -> bool:
    return any(mapping.begin <= address < mapping.end for mapping in mappings)


def report_entry_after_helper(
    memory: ProcessMemory,
    helper: int,
    executable: list[Mapping],
) -> tuple[int, str]:
    containing = next(
        (mapping for mapping in executable if mapping.begin <= helper < mapping.end),
        None,
    )
    if containing is None:
        raise DetectionError("report helper is outside executable mappings")

    size = min(0x300, containing.end - helper)
    body = memory.read(helper, size)
    matches = []
    start = 0
    while True:
        prefix = body.find(REPORT_HELPER_EPILOGUE_PREFIX, start)
        if prefix < 0:
            break
        suffix = prefix + len(REPORT_HELPER_EPILOGUE_PREFIX) + 4
        if body[suffix:suffix + len(REPORT_HELPER_EPILOGUE_SUFFIX)] == REPORT_HELPER_EPILOGUE_SUFFIX:
            matches.append(suffix + len(REPORT_HELPER_EPILOGUE_SUFFIX))
        start = prefix + 1

    if len(matches) != 1:
        matches = []
        start = 0
        while True:
            found = body.find(b'\xc3', start)
            if found < 0:
                break
            matches.append(found + 1)
            start = found + 1

    if len(matches) != 1:
        raise DetectionError(
            f"expected one report-helper epilogue, found {len(matches)}"
        )

    entry = helper + matches[0]
    head = memory.read(entry, 32)
    
    if head.startswith(NATIVE_REPORT_SIGNATURE):
        return entry, "native prologue"

    for shift in (0, 1):
        if shift == 1 and head[0] != 0x90:
            continue
            
        if head[shift] == 0xE9:
            target = entry + shift + 5 + struct.unpack_from("<i", head, shift + 1)[0]
            if address_in_mappings(target, executable):
                return entry + shift, f"VM bridge to {target:#x}"

    raise DetectionError(
        f"unsupported violation-entry shape at {entry:#x}: {head.hex()}"
    )


def find_code_cave(
    memory: ProcessMemory,
    executable: list[Mapping],
    size: int,
) -> int:
    for mapping in executable:
        data = memory.read(mapping.begin, mapping.end - mapping.begin)
        run_start = None
        for index in range(len(data) + 1):
            is_padding = index < len(data) and data[index] in (0x00, 0x90, 0xCC)
            if is_padding:
                if run_start is None:
                    run_start = index
            else:
                if run_start is not None and index - run_start >= size:
                    return mapping.begin + run_start
                run_start = None
    raise DetectionError(f"no executable code cave of at least {size} bytes")


def build_guard_stub(
    eac_base: int,
    wrapper: int,
    cave: int,
    original_head: bytes,
) -> bytes:
    stub = bytearray()
    stub += bytes.fromhex("f30f1efa")
    stub += bytes.fromhex("4881fe00100000")
    size_jump = len(stub)
    stub += bytes.fromhex("0f8500000000")
    stub += bytes.fromhex("83fa07")
    protection_jump = len(stub)
    stub += bytes.fromhex("0f8500000000")
    stub += b"\x48\xb8" + struct.pack("<Q", eac_base)
    stub += bytes.fromhex("4839c7")
    range_jump = len(stub)
    stub += bytes.fromhex("0f8300000000")
    stub += PATCH_RETURN_ZERO

    original = len(stub)
    stub += original_head
    jump_back = len(stub)
    stub += b"\xe9\x00\x00\x00\x00"

    for jump in (size_jump, protection_jump, range_jump):
        struct.pack_into("<i", stub, jump + 2, original - (jump + 6))
    struct.pack_into(
        "<i",
        stub,
        jump_back + 1,
        wrapper + WRAPPER_HEAD_SIZE - (cave + jump_back + 5),
    )
    return bytes(stub)


def module_sha256(memory: ProcessMemory, module: list[Mapping]) -> str:
    digest = hashlib.sha256()
    position = 0
    for mapping in module:
        if mapping.offset > position:
            digest.update(b"\0" * (mapping.offset - position))
        data = memory.read(mapping.begin, mapping.end - mapping.begin)
        digest.update(data)
        position = mapping.offset + len(data)
    return digest.hexdigest()


def find_game_pid(exe: Path, prefix: Path) -> int | None:
    wanted_exe = ("Z:" + str(exe).replace("/", "\\")).lower().encode()
    wanted_prefix = str(prefix).rstrip("/")
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            argv = (entry / "cmdline").read_bytes().split(b"\0")
            if not argv or argv[0].lower() != wanted_exe:
                continue
            environment = dict(
                item.split(b"=", 1)
                for item in (entry / "environ").read_bytes().split(b"\0")
                if b"=" in item
            )
            if environment.get(b"WINEPREFIX", b"").decode().rstrip("/") == wanted_prefix:
                return int(entry.name)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return None


def dll_mapping(mappings: list[Mapping], dll: Path) -> int | None:
    wanted = str(dll).lower().replace("\\", "/")
    for mapping in mappings:
        path = mapping.path.lower().replace("\\", "/")
        if mapping.offset == 0 and path == wanted:
            return mapping.begin
    return None


def become_subreaper() -> None:
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_CHILD_SUBREAPER)")


def existing_path(value: str) -> Path:
    path = Path(value).expanduser().resolve()
    if not path.exists():
        raise argparse.ArgumentTypeError(f"path does not exist: {path}")
    return path


def install_patches(pid: int) -> tuple[int, int, str]:
    maps_text = Path(f"/proc/{pid}/maps").read_text()
    module = find_eac_mappings(parse_maps(maps_text))
    executable = executable_mappings(module)
    base = next(mapping.begin for mapping in module if mapping.offset == 0)

    memory = ProcessMemory(pid)
    try:
        wrapper = find_unique_pattern(
            memory, executable, MPROTECT_SIGNATURE, "mprotect wrapper"
        )
        helper = find_unique_pattern(
            memory, executable, REPORT_HELPER_SIGNATURE, "report helper"
        )
        report_entry, report_shape = report_entry_after_helper(
            memory, helper, executable
        )
        fingerprint = module_sha256(memory, module)

        original_wrapper = memory.read(wrapper, WRAPPER_HEAD_SIZE)
        if not original_wrapper.startswith(MPROTECT_SIGNATURE[:WRAPPER_HEAD_SIZE]):
            raise DetectionError("mprotect wrapper changed during detection")

        cave = find_code_cave(memory, executable, MIN_CODE_CAVE_SIZE)
        stub = build_guard_stub(base, wrapper, cave, original_wrapper)
        if len(stub) > MIN_CODE_CAVE_SIZE:
            raise DetectionError("guard stub no longer fits the selected code cave")

        print(f"EAC base: {base:#x}", flush=True)
        print(f"EAC mapped-image SHA-256: {fingerprint}", flush=True)
        print(f"mprotect wrapper: EAC+{wrapper - base:#x}", flush=True)
        print(f"report helper: EAC+{helper - base:#x}", flush=True)
        print(
            f"violation entry: EAC+{report_entry - base:#x} ({report_shape})",
            flush=True,
        )
        print(f"code cave: EAC+{cave - base:#x}", flush=True)

        wrapper_patch = bytearray(
            b"\xe9" + struct.pack("<i", cave - (wrapper + 5))
        )
        wrapper_patch += b"\x90" * (WRAPPER_HEAD_SIZE - len(wrapper_patch))

        writes = [
            (cave, stub, "guard stub"),
            (wrapper, bytes(wrapper_patch), "mprotect wrapper"),
            (report_entry, PATCH_RETURN_ZERO, "violation entry"),
        ]
        originals = [
            (address, memory.read(address, len(patch)))
            for address, patch, _ in writes
        ]
        applied = 0
        try:
            for address, patch, label in writes:
                applied += 1
                memory.write(address, patch)
                if memory.read(address, len(patch)) != patch:
                    raise OSError(f"{label} patch verification failed")
        except OSError:
            for address, original in reversed(originals[:applied]):
                memory.write(address, original)
            raise

        print("patches installed and verified", flush=True)
        return base, report_entry, fingerprint
    finally:
        memory.close()


def wait_for_eac(pid: int, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if not Path(f"/proc/{pid}").exists():
            raise RuntimeError("game exited before EAC loaded")
        try:
            mappings = parse_maps(Path(f"/proc/{pid}/maps").read_text())
            module = find_eac_mappings(mappings)
            executable_mappings(module)
            return
        except (DetectionError, FileNotFoundError, ProcessLookupError) as error:
            last_error = error
        time.sleep(0.002)
    raise RuntimeError(f"EAC module did not load: {last_error}")


def watch_dll_header(pid: int, dll: Path, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    seen = False
    memory = ProcessMemory(pid)
    try:
        while time.monotonic() < deadline:
            if not Path(f"/proc/{pid}").exists():
                print("game process ended while checking the DLL", file=sys.stderr)
                return False
            try:
                mappings = parse_maps(Path(f"/proc/{pid}/maps").read_text())
                base = dll_mapping(mappings, dll)
                if base is not None:
                    seen = True
                    header = memory.read(base, 2)
                    if header != b"MZ":
                        print(f"DLL header changed to {header!r}", file=sys.stderr)
                        return False
            except (OSError, FileNotFoundError, ProcessLookupError):
                pass
            time.sleep(0.1)
    finally:
        memory.close()

    if not seen:
        print(f"DLL mapping was not observed: {dll}", file=sys.stderr)
        return False
    print(f"DLL header remained b'MZ' for {timeout:g}s", flush=True)
    return True


APP_ID = "438100"
DEFAULT_CONFIG = {"tcp": 7777, "http": 7778, "logging": False}


class SetupError(RuntimeError):
    pass


def unique_paths(paths):
    result = []
    for path in paths:
        resolved = Path(path).expanduser().resolve()
        if resolved not in result:
            result.append(resolved)
    return result


def steam_libraries(steam_root: Path) -> list[Path]:
    libraries = [steam_root]
    for vdf in (steam_root / "steamapps/libraryfolders.vdf",
                steam_root / "config/libraryfolders.vdf"):
        if not vdf.is_file():
            continue
        text = vdf.read_text(encoding="utf-8-sig", errors="replace")
        for raw in re.findall(r'"(?:path|\d+)"\s*"((?:\\.|[^"\\])*)"', text):
            value = re.sub(r'\\(["\\])', r'\1', raw)
            path = Path(value)
            if path.is_absolute() and (path / "steamapps").is_dir():
                libraries.append(path)
    return unique_paths(libraries)


def library_for_game(game: Path):
    for parent in game.parents:
        if parent.name == "steamapps":
            return parent.parent
    return None


def discover_steam(game: Path, home: Path, environment) -> Path:
    configured = environment.get("STEAM_COMPAT_CLIENT_INSTALL_PATH")
    if configured:
        candidate = Path(configured).expanduser().resolve()
        if not candidate.is_dir():
            raise SetupError("STEAM_COMPAT_CLIENT_INSTALL_PATH points to a missing folder.")
        return candidate
    candidates = unique_paths([
        home / ".local/share/Steam", home / ".steam/steam",
        home / ".steam/root", home / ".steam/debian-installation",
        home / "snap/steam/common/.local/share/Steam",
        home / ".var/app/com.valvesoftware.Steam/.local/share/Steam",
    ])
    candidates = [path for path in candidates if (path / "steamapps").is_dir()]
    if len(candidates) == 1:
        return candidates[0]
    game_library = library_for_game(game)
    matches = [path for path in candidates if game_library in steam_libraries(path)]
    if len(matches) == 1:
        return matches[0]
    if candidates:
        raise SetupError("More than one Steam installation matches.")
    raise SetupError("Steam was not found.")


def discover_proton(libraries: list[Path], steam_root: Path, environment) -> Path:
    inherited = environment.get("STEAM_COMPAT_TOOL_PATHS", "")
    for folder in inherited.split(os.pathsep):
        if folder and (Path(folder) / "proton").is_file():
            return (Path(folder) / "proton").resolve()
    candidates = []
    for library in libraries:
        candidates.extend((library / "steamapps/common").glob("*/proton"))
    candidates.extend((steam_root / "compatibilitytools.d").glob("*/proton"))
    candidates = unique_paths(path for path in candidates if path.is_file()
                             and ("proton" in path.parent.name.lower()
                                  or (path.parent / "compatibilitytool.vdf").is_file()))
    experimental = [path for path in candidates if path.parent.name == "Proton - Experimental"]
    if len(experimental) == 1:
        return experimental[0]
    if len(candidates) == 1:
        return candidates[0]
    if candidates:
        available = "\n  ".join(str(path) for path in candidates)
        raise SetupError("Several Proton installations were found.\n  " + available)
    raise SetupError("Proton was not found.")


def discover_compat(game: Path, libraries: list[Path], environment) -> Path:
    configured = environment.get("STEAM_COMPAT_DATA_PATH")
    if configured:
        return Path(configured).expanduser().resolve()
    game_library = library_for_game(game)
    if game_library:
        candidate = game_library / "steamapps/compatdata" / APP_ID
        if (candidate / "pfx").is_dir():
            return candidate.resolve()
    candidates = unique_paths(library / "steamapps/compatdata" / APP_ID
                              for library in libraries
                              if (library / "steamapps/compatdata" / APP_ID / "pfx").is_dir())
    if len(candidates) == 1:
        return candidates[0]
    if candidates:
        raise SetupError("Several VRChat prefixes were found.")
    raise SetupError("VRChat's Proton prefix is missing.")


def resolve_setup(args, *, home=None, environment=None, cwd=None, script_dir=None):
    home = Path.home() if home is None else home
    environment = os.environ if environment is None else environment
    cwd = Path.cwd() if cwd is None else cwd
    script_dir = Path(__file__).resolve().parent if script_dir is None else script_dir
    if args.exe is None:
        for folder in unique_paths([script_dir, cwd]):
            if (folder / "VRChat.exe").is_file():
                args.exe = folder / "VRChat.exe"
                break
        if args.exe is None:
            raise SetupError("VRChat.exe was not found.")
    args.exe = args.exe.resolve()
    game = args.exe.parent
    args.dll = (args.dll or game / "version.dll").resolve()
    required = [(args.exe, "VRChat.exe"),
                (args.dll, "version.dll"),
                (game / "launch.exe", "launch.exe"),
                (game / "VRChat_Data/Plugins/x86_64/EOSSDK-Win64-Shipping.dll",
                 "EOS SDK")]
    for path, description in required:
        if not path.is_file():
            raise SetupError(f"Missing {description}: {path}")
    args.steam_client = (args.steam_client or discover_steam(game, home, environment)).resolve()
    libraries = steam_libraries(args.steam_client)
    game_library = library_for_game(game)
    if game_library:
        libraries = unique_paths([game_library, *libraries])
    args.compat = (args.compat or discover_compat(game, libraries, environment)).resolve()
    args.launcher = (args.launcher or discover_proton(libraries, args.steam_client, environment)).resolve()
    return args


def prepare_config(game: Path, *, check_only: bool) -> str:
    config_path = game / "config.json"
    if not config_path.exists():
        if check_only:
            return "Missing config.json."
        try:
            with config_path.open("x", encoding="utf-8", newline="\n") as stream:
                json.dump(DEFAULT_CONFIG, stream, indent=2)
                stream.write("\n")
            return "Created Linux config.json."
        except FileExistsError:
            pass
    try:
        config = json.loads(config_path.read_text(encoding="utf-8-sig"))
    except (ValueError, UnicodeError) as error:
        raise SetupError(f"config.json invalid: {error}") from error
    return f"Using existing config.json (TCP {config.get('tcp')}, HTTP {config.get('http')})."


def make_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=existing_path)
    parser.add_argument("--dll", type=existing_path)
    parser.add_argument("--launcher", type=existing_path)
    parser.add_argument("--compat", type=existing_path)
    parser.add_argument("--steam-client", type=existing_path)
    parser.add_argument("--overrides")
    parser.add_argument("--wait", type=float, default=90.0)
    parser.add_argument("--wait-after", type=float, default=30.0)
    parser.add_argument("--check-only", action="store_true")
    return parser


def main() -> int:
    parser = make_parser()
    args = parser.parse_args()
    if not sys.platform.startswith("linux") and not args.check_only:
        parser.error("Run this inside Linux.")
    try:
        args = resolve_setup(args)
        config_status = prepare_config(args.exe.parent, check_only=args.check_only)
    except (SetupError, OSError) as error:
        print(f"Setup error: {error}", file=sys.stderr, flush=True)
        return 1
    print(f"Game folder: {args.exe.parent}\nSteam: {args.steam_client}\n"
          f"Proton: {args.launcher}\nPrefix: {args.compat}\n{config_status}", flush=True)
    if args.check_only:
        return 0

    prefix = args.compat / "pfx"

    launch_exe = args.exe.with_name("launch.exe")
    
    already_running = find_game_pid(args.exe, prefix)
    if already_running is not None:
        print(f"Killing hanging VRChat process (PID {already_running})...", flush=True)
        os.system(f"kill -9 {already_running} 2>/dev/null")
        time.sleep(1)

    become_subreaper()
    environment = os.environ.copy()
    environment["STEAM_COMPAT_DATA_PATH"] = str(args.compat)
    environment["STEAM_COMPAT_CLIENT_INSTALL_PATH"] = str(args.steam_client)
    environment["WINEDLLOVERRIDES"] = args.overrides or f"{args.dll.name}=n,b"
    environment["PROTON_LOG"] = "0"

    process = subprocess.Popen(
        [str(args.launcher), "run", str(launch_exe)],
        env=environment,
        cwd=str(args.exe.parent),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    print(f"launcher started (pid {process.pid})", flush=True)

    deadline = time.monotonic() + args.wait
    pid = None
    while time.monotonic() < deadline:
        pid = find_game_pid(args.exe, prefix)
        if pid is not None:
            break
        time.sleep(0.01)
    if pid is None:
        print("game process not found", file=sys.stderr)
        return 1

    print(f"game pid: {pid}", flush=True)
    try:
        wait_for_eac(pid, max(0.0, deadline - time.monotonic()))
        install_patches(pid)
        if args.wait_after > 0 and not watch_dll_header(pid, args.dll, args.wait_after):
            return 1
    except (DetectionError, OSError, RuntimeError) as error:
        print(f"error: {error}", file=sys.stderr, flush=True)
        return 1
    print("Launcher checks finished. Keep the VM/game process running.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
