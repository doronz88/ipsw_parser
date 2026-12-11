import base64
import errno
import hashlib
import json
import logging
import os
import shutil
import struct
import threading
from collections import UserDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from functools import cached_property
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Any, Callable, Optional, Union

import requests
from pyimg4 import IM4P  # pyright: ignore[reportMissingTypeStubs]
from rich.progress import Progress, TaskID

from ipsw_parser.archive import Archive
from ipsw_parser.component import Component, SupportsPathByEntry
from ipsw_parser.dsc import DSC_DIRECTORIES, find_dsc, split_dsc
from ipsw_parser.process import ProcessExecutionError, run
from ipsw_parser.sandbox import SandboxDecompileError, decompile_collection
from ipsw_parser.sandbox.kernel import find_sandbox_data
from ipsw_parser.sandbox.processes import INDEX_NAME, find_executables, index_processes, write_index
from ipsw_parser.sandbox.report import WEBUI_NAME, load_graphs, write_agents, write_html

if TYPE_CHECKING:
    from ipsw_parser.build_manifest import BuildManifest

try:
    from ipsw_parser._version import __version__
except ImportError:  # a checkout which was not installed
    __version__ = "unknown"

logger = logging.getLogger(__name__)

# What an extraction did, at the root of its output, for the next extraction into it to skip what is done
STATE_NAME = ".ipsw-parser.json"
# Bumped when extracting an image writes something else, for the images extracted before to be extracted again
IMAGE_FORMAT = 1

AEA_MAGIC = b"AEA1"
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 2


def fat_slice(data: bytes, arch: str) -> bytes:
    """
    Return the ``arch`` (arm64 or arm64e) slice of a FAT Mach-O. A thin one is returned as it is.

    :raises ValueError: if the FAT Mach-O has no such slice.
    """
    fat_arch = {b"\xca\xfe\xba\xbe": ">IIII4x", b"\xca\xfe\xba\xbf": ">IIQQ8x"}.get(data[:4])
    if fat_arch is None:
        return data
    (count,) = struct.unpack_from(">I", data, 4)
    for i in range(count):
        cpu_type, cpu_subtype, offset, size = struct.unpack_from(fat_arch, data, 8 + i * struct.calcsize(fat_arch))
        is_arm64e = cpu_subtype & 0xFFFFFF == CPU_SUBTYPE_ARM64E
        if cpu_type == CPU_TYPE_ARM64 and arch == ("arm64e" if is_arm64e else "arm64"):
            return data[offset : offset + size]
    raise ValueError(f"The FAT Mach-O has no {arch} slice.")


def aea_key(aea: Path, pem_db: Optional[str] = None) -> str:
    """
    Return the symmetric key of an Apple Encrypted Archive, base64 encoded.

    Its header carries the key wrapped (HPKE) for a private key which Apple publishes at a URL also found
    there. ``pem_db`` is the path or the URL of a JSON object of such private keys (base64 encoded PEMs) by
    the last part of their URL, looked at before the URL itself.
    """
    # Not at the top: it takes over 10 ms to import, for a key which few of the users of this module unwrap
    from Crypto.Protocol import HPKE
    from Crypto.PublicKey import ECC

    with aea.open("rb") as f:
        magic, _, auth_data_size = struct.unpack("<4sII", f.read(12))
        if magic != AEA_MAGIC:
            raise ValueError(f"{aea} is not an Apple Encrypted Archive.")
        auth_data = f.read(auth_data_size)

    # Entries of a length (its own 4 bytes included) followed by `key\0value`
    metadata: dict[str, bytes] = {}
    offset = 0
    while offset < len(auth_data):
        (size,) = struct.unpack_from("<I", auth_data, offset)
        if size < 5:
            raise ValueError(f"{aea} has a malformed header.")
        key, _, value = auth_data[offset + 4 : offset + size].partition(b"\0")
        metadata[key.decode()] = value
        offset += size
    response = json.loads(metadata["com.apple.wkms.fcs-response"])
    key_url = metadata["com.apple.wkms.fcs-key-url"].decode()

    pem: Optional[str] = None
    if pem_db is not None:
        keys = requests.get(pem_db, verify=False).json() if "://" in pem_db else json.loads(Path(pem_db).read_text())
        key_name = key_url.rsplit("/", 1)[-1].lower()
        pem = next((base64.b64decode(value).decode() for name, value in keys.items() if name.lower() == key_name), None)
    if pem is None:
        key_response = requests.get(key_url)
        key_response.raise_for_status()
        pem = key_response.text

    # DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM: the KEM and the KDF follow the curve of the key
    cipher = HPKE.new(
        receiver_key=ECC.import_key(pem),
        aead_id=HPKE.AEAD.AES256_GCM,
        enc=base64.b64decode(response["enc-request"]),
    )
    return base64.b64encode(cipher.unseal(base64.b64decode(response["wrapped-key"]))).decode()


def _code_digest() -> str:
    """Return the digest of the code of this package, which a kernelcache and the index are made with."""
    digest = hashlib.sha256()
    package = Path(__file__).parent
    for path in sorted(package.rglob("*")):
        if path.suffix in (".py", ".html") and path.is_file():
            digest.update(str(path.relative_to(package)).encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()


class _State:
    """
    The stages an extraction into an output did (an image, a kernelcache, the index), each with what it was made
    from: the next extraction skips those it would make from the same.
    """

    def __init__(self, output: Path, force: bool = False) -> None:
        self.path = output / STATE_NAME
        self._lock = threading.Lock()
        self.stages: dict[str, dict[str, str]] = {}
        if not force:
            with suppress(OSError, ValueError, KeyError, TypeError):
                self.stages = dict(json.loads(self.path.read_text())["stages"])

    def done(self, stage: str, key: str) -> bool:
        return self.stages.get(stage, {}).get("key") == key

    def _set(self, stage: str, key: Optional[str]) -> None:
        with self._lock:
            if key is None:
                self.stages.pop(stage, None)
            else:
                self.stages[stage] = {"key": key, "version": __version__}
            temporary = self.path.with_name(self.path.name + ".tmp")
            temporary.write_text(json.dumps({"stages": self.stages}, indent=1, sort_keys=True) + "\n")
            temporary.replace(self.path)

    def start(self, stage: str) -> None:
        # A stage which does not finish is not done, whatever an earlier extraction did
        self._set(stage, None)

    def finish(self, stage: str, key: str) -> None:
        self._set(stage, key)


def _start(progress: Progress, name: str, phase: str) -> TaskID:
    return progress.add_task(name, total=None, phase=phase)


def _done(progress: Progress, task: TaskID) -> None:
    progress.update(task, phase="done", total=1, completed=1)


def extract_as(
    archive: Archive, member_name: str, output_path: Union[str, "os.PathLike[str]"], chunk_size: int = 64 * 1024
) -> None:
    """Extract one archive member into a caller-provided path."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with archive.open(member_name) as source, open(output_path, "wb") as target:
        shutil.copyfileobj(source, target, length=chunk_size)


def _copy_tree(
    src: Path, output: Path, max_reported: int = 20, copied: Optional[Callable[[int], object]] = None
) -> None:
    """
    Copy ``src`` into ``output``, reporting the entries which could not be copied.

    ``copied`` is called with the size on disk of each file which is copied.
    """

    def copy(source: str, target: str) -> None:
        shutil.copy2(source, target)
        if copied is not None:
            # st_blocks does not exist on Windows (where no image gets mounted anyway)
            copied(getattr(os.lstat(source), "st_blocks", 0) * 512)

    try:
        shutil.copytree(src, output, symlinks=True, dirs_exist_ok=True, copy_function=copy)
    except shutil.Error as e:
        # An incomplete copy would otherwise go unnoticed. When overwriting a previous extraction,
        # its symlinks and its files without write permissions are expected here.
        # The reason ends with the absolute paths, e.g. "[Errno 13] Permission denied: '/path'"
        failures = [
            os.path.relpath(source, src) + ": " + str(reason).split(": '")[0] for source, _, reason in e.args[0]
        ]
        if len(failures) > max_reported:
            failures[max_reported:] = [f"... and {len(failures) - max_reported} more"]
        logger.warning("\n  ".join([f"{len(e.args[0])} entries were not copied into {output}:", *failures]))


def _move_tree(src: Path, dst: Path) -> None:
    """Move the files of ``src`` into ``dst``, through the symlinks to directories ``dst`` already has."""
    for directory, directories, files in os.walk(src):
        target = dst / os.path.relpath(directory, src)
        target.mkdir(parents=True, exist_ok=True)
        # walk() does not go into a symlink to a directory: it is moved like a file
        for name in files + [name for name in directories if os.path.islink(os.path.join(directory, name))]:
            os.replace(os.path.join(directory, name), target / name)
    shutil.rmtree(src)


def _extract_dmg(
    dmg: Path,
    output: Path,
    sub_path: Optional[Path] = None,
    pem_db: Optional[str] = None,
    progress: Optional[Progress] = None,
    task: Optional[TaskID] = None,
) -> None:
    if progress is None or task is None:
        progress = Progress(disable=True)
        task = _start(progress, dmg.name, "")
    # darwin system statistically have problems cleaning up after detaching the mountpoint
    with TemporaryDirectory() as temp_dir_name:
        temp_dir = Path(temp_dir_name)
        mnt = temp_dir / "mnt"
        mnt.mkdir()

        with dmg.open("rb") as f:
            magic = f.read(len(AEA_MAGIC))
        if magic == AEA_MAGIC:
            logger.debug("Found Apple Encrypted Archive. Decrypting...")
            progress.update(task, phase="decrypting")
            aea_dmg = str(dmg.absolute()) + ".aea"
            dmg.rename(aea_dmg)
            dmg = temp_dir / Path(aea_dmg).name.rsplit(".", 1)[0]
            # `aea` reports a full disk as "Authentication failed", so it is told apart here. The image
            # is at least about as large as its archive (larger when its segments are compressed).
            no_space = f"not enough free space in {temp_dir} to decrypt {Path(aea_dmg).name}"
            if shutil.disk_usage(temp_dir).free < os.path.getsize(aea_dmg):
                raise OSError(errno.ENOSPC, no_space)
            try:
                run(
                    "aea",
                    "decrypt",
                    "-i",
                    aea_dmg,
                    "-o",
                    dmg,
                    "-key-value",
                    f"base64:{aea_key(Path(aea_dmg), pem_db)}",
                )
            except ProcessExecutionError as e:
                if "write error" in e.stderr:
                    raise OSError(errno.ENOSPC, no_space) from e
                raise

        progress.update(task, phase="mounting")
        run("hdiutil", "attach", "-mountpoint", mnt, dmg)

        # The files are counted by their size on disk, to add up to the used space of the volume
        progress.update(task, phase="copying", total=shutil.disk_usage(mnt).used)
        _copy_tree(
            mnt if sub_path is None else mnt / sub_path,
            output,
            copied=lambda size: progress.update(task, advance=size),
        )

        run("hdiutil", "detach", "-force", mnt)


def _decode_sandbox_profiles(kernel_output: Path, output: Path, profile_type: Optional[str] = None) -> None:
    """
    Decompile the sandbox profiles of a kernelcache, each into a file of its own.

    What cannot be decompiled (a kernelcache in a format which is not supported, or one of its profiles) is
    left to `ipsw`, if it is installed.
    """
    output.mkdir(exist_ok=True, parents=True)
    failed: dict[str, SandboxDecompileError] = {}
    try:
        data = find_sandbox_data(kernel_output.read_bytes())
        blob = data.protobox if profile_type == "protobox" else data.collection
        profiles = decompile_collection(blob, data.operations, failed) if blob else {}
    except ValueError as e:
        if shutil.which("ipsw") is None:
            raise
        logger.warning(f"decoding the sandbox profiles of {kernel_output.name} using ipsw: {e}")
        _decode_sandbox_profiles_using_ipsw(kernel_output, output, profile_type)
        return
    for name, sbpl in profiles.items():
        # Not with_suffix(): it would cut a dotted name short, and com.apple.cloudd would share
        # com.apple.sb with every other com.apple.* profile
        (output / f"{name}.sb").write_text(sbpl)
    if failed and shutil.which("ipsw") is not None:
        _decode_sandbox_profiles_using_ipsw(kernel_output, output, profile_type, list(failed))


def _decode_sandbox_profiles_using_ipsw(
    kernel_output: Path, output: Path, profile_type: Optional[str] = None, names: Optional[list[str]] = None
) -> None:
    """Decode the sandbox profiles of a kernelcache (only those of ``names``, if given) using `ipsw`, each in a process."""
    args: list[Union[str, Path]] = ["sb", "list", kernel_output]
    if profile_type is not None:
        args += ["--type", profile_type]

    output.mkdir(exist_ok=True, parents=True)
    # Not `sb dec --format json`, decoding them all in one process: on iOS 17.7, it takes 474 s where a
    # process for each profile, as many at a time as there are CPUs, takes 141 s
    profile_names = names or run("ipsw", *args).splitlines()

    def decode(name: str) -> Optional[str]:
        """Return the SBPL of a profile, or None when ipsw cannot decode it."""
        command: list[Union[str, Path]] = ["sb", "dec", kernel_output, name]
        if profile_type is not None:
            command += ["--type", profile_type]
        try:
            return run("ipsw", *command)
        except ProcessExecutionError as e:
            logger.warning(f"failed to decode sandbox profile {name}: {e}")
            return None

    # Each process parses the whole kernelcache: they keep a CPU busy
    with ThreadPoolExecutor(max_workers=os.cpu_count()) as executor:
        for name, sbpl in zip(profile_names, executor.map(decode, profile_names)):
            if sbpl is not None:
                # Not with_suffix(): it would cut a dotted name short, and com.apple.cloudd would share
                # com.apple.sb with every other com.apple.* profile
                (output / f"{name}.sb").write_text(sbpl)


def _index_sandbox(output: Path) -> None:
    """
    Write the profile of each executable of an extraction next to the profiles of each of its kernelcaches,
    with a page to browse their decision graphs, and the notes telling how to ask about them.
    """
    kernels = output / "Kernels"
    names = (
        sorted(entry.name for entry in kernels.iterdir() if (entry / entry.name).is_file()) if kernels.is_dir() else []
    )
    executables = None
    for name in names:
        try:
            graphs = load_graphs(find_sandbox_data((kernels / name / name).read_bytes()))
            executables = find_executables(output) if executables is None else executables
            processes = index_processes(executables, graphs["builtin"], graphs.get("protobox"), graphs["platform"])
            (kernels / name / "sandbox").mkdir(exist_ok=True)
            write_index(kernels / name / "sandbox" / INDEX_NAME, processes)
            write_html(kernels / name / "sandbox" / WEBUI_NAME, name, graphs)
        except (ValueError, KeyError, OSError) as e:
            # The sandbox profiles of this kernelcache are not in a format which is read
            logger.warning(f"the executables of {name} were not given their sandbox profiles: {e}")
    write_agents(output, names)


def _extract_kernelcache(build_identity: "BuildIdentity", output: Path) -> Path:
    kernel_component = build_identity.get_component("KernelCache")
    kernel_path = Path(kernel_component.path)
    kernel_output = output / kernel_path.parts[-1]
    output.mkdir(parents=True, exist_ok=True)

    logger.info(f"extracting kernel into: {kernel_output}")
    payload = im4p_payload(kernel_component.data)
    # In case the kernel is a FAT image, extract the arm64 macho
    with suppress(ValueError):
        payload = fat_slice(payload, "arm64")
    kernel_output.write_bytes(payload)

    return kernel_output


def kernel_identities(build_identity: "BuildIdentity") -> list["BuildIdentity"]:
    """
    Return a build identity for each kernelcache of the IPSW.

    An IPSW of several devices has a kernelcache for each of them, shared by its build identities.
    """
    kernels: dict[str, BuildIdentity] = {}
    for identity in build_identity.build_manifest.build_identities:
        if identity.has_component("KernelCache"):
            kernels.setdefault(identity.get_component_path("KernelCache"), identity)
    return list(kernels.values())


def im4p_payload(data: bytes) -> bytes:
    """Return the decompressed payload of an IM4P."""
    payload = IM4P(data).payload
    if payload is None:
        raise ValueError("The IM4P carries no payload.")
    payload.decompress()
    return payload.output().data


class BuildIdentity(UserDict[str, Any]):
    """Dictionary-backed wrapper for a single build identity."""

    def __init__(self, build_manifest: "BuildManifest", data: dict[str, Any]):
        """Wrap a single BuildIdentity entry from the manifest."""
        super().__init__(data)
        self.build_manifest = build_manifest

    @cached_property
    def device_class(self) -> str:
        """Return the normalized device class for this build identity."""
        return self["Info"]["DeviceClass"].lower()

    @cached_property
    def restore_behavior(self) -> Optional[str]:
        """Return the restore behavior declared by the build identity."""
        return self["Info"].get("RestoreBehavior")

    @cached_property
    def variant(self) -> Optional[str]:
        """Return the variant string for this build identity."""
        return self["Info"].get("Variant")

    @cached_property
    def macos_variant(self) -> Optional[str]:
        """Return the macOS restore variant, if present."""
        return self["Info"].get("MacOSVariant")

    @cached_property
    def manifest(self) -> dict[str, Any]:
        """Return the component manifest dictionary."""
        return self["Manifest"]

    @cached_property
    def minimum_system_partition(self) -> Optional[int]:
        """Return the minimum system partition requirement, if present."""
        return self["Info"].get("MinimumSystemPartition")

    def get_component_path(self, component: str) -> str:
        """Return the archive path for a named component."""
        return self.manifest[component]["Info"]["Path"]

    def has_component(self, name: str) -> bool:
        """Return whether the build identity contains a named component."""
        return name in self.manifest

    def get_component(
        self,
        name: str,
        tss: Optional[SupportsPathByEntry] = None,
        data: Optional[bytes] = None,
        path: Optional[str] = None,
    ) -> Component:
        """Return a component wrapper for a named manifest entry."""
        return Component(self, name, tss=tss, data=data, path=path)

    def extract_dsc(self, output: Path, pem_db: Optional[str] = None, split: bool = True) -> None:
        """Extract the system cryptex DSC payloads into ``output``."""
        build_identity = self.build_manifest.build_identities[0]
        if not build_identity.has_component("Cryptex1,SystemOS"):
            return

        device_support_symbols_path = output / "private/preboot/Cryptexes/OS/System"
        device_support_symbols_path.mkdir(parents=True, exist_ok=True)

        with TemporaryDirectory() as temp_dir:
            system_os = Path(temp_dir) / "system_os.dmg"
            system_os_component_path = build_identity.get_component_path("Cryptex1,SystemOS")
            extract_as(self.build_manifest.ipsw.archive, system_os_component_path, system_os)
            _extract_dmg(system_os, device_support_symbols_path, sub_path=Path("System"), pem_db=pem_db)
        if split:
            split_dsc(output)

    def get_kernelcache_payload(self, arch: Optional[str] = None) -> bytes:
        """Return the decompressed kernelcache payload, optionally sliced by arch."""
        payload = im4p_payload(self.build_manifest.build_identities[0].get_component("KernelCache").data)
        return payload if arch is None else fat_slice(payload, arch)

    def extract_sandbox_profiles(self, output: Path) -> None:
        """Decode the normal and protobox sandbox profiles of every kernelcache into a directory of its own."""

        def decode(kernel_identity: "BuildIdentity") -> None:
            profiles = output / Path(kernel_identity.get_component_path("KernelCache")).name
            with TemporaryDirectory() as temp_dir:
                kernel_output = _extract_kernelcache(kernel_identity, Path(temp_dir))
                _decode_sandbox_profiles(kernel_output, profiles)
                _decode_sandbox_profiles(kernel_output, profiles / "protobox", profile_type="protobox")

        with ThreadPoolExecutor() as executor:
            list(executor.map(decode, kernel_identities(self)))

    def component_digest(self, name: str) -> str:
        """Return the digest the manifest gives a component, in hex, or its path when it gives none."""
        digest = self.manifest[name].get("Digest")
        return digest.hex() if isinstance(digest, bytes) else self.get_component_path(name)

    def extract(
        self, output: Path, pem_db: Optional[str] = None, progress: Optional[Progress] = None, force: bool = False
    ) -> None:
        """
        Extract the build identity contents into a filesystem layout.

        ``progress`` gets a task for each part of the extraction, whose ``phase`` field names its current step.

        What an earlier extraction into ``output`` made from the same components is skipped, unless ``force``: an
        image when it is the same image (and :data:`IMAGE_FORMAT` did not change), a kernelcache and the index
        when they are also made by the same code. ``output/.ipsw-parser.json`` tells what was done, and by which
        version.
        """
        logger.info(f"extracting into: {output}")
        progress = progress or Progress(disable=True)

        build_identity = self.build_manifest.build_identities[0]
        archive = self.build_manifest.ipsw.archive
        output.mkdir(parents=True, exist_ok=True)
        state = _State(output, force)
        code = _code_digest()

        def skip(stage: str, key: str, name: str) -> bool:
            if not state.done(stage, key):
                state.start(stage)
                return False
            logger.info(f"{name} was extracted already, by ipsw-parser {state.stages[stage]['version']}")
            _done(progress, _start(progress, name, "extracted already"))
            return True

        def extract_image(name: str, image_output: Path, dsc_directory: Optional[str]) -> None:
            if skip(f"image:{name}", images_keys[name], name):
                return
            image_output.mkdir(parents=True, exist_ok=True)
            logger.info(f"extracting {name} into: {image_output}")
            task = _start(progress, name, "unpacking")
            with TemporaryDirectory() as temp_dir:
                dmg = Path(temp_dir) / f"{name}.dmg"
                extract_as(archive, build_identity.get_component_path(name), dmg)
                _extract_dmg(dmg, image_output, pem_db=pem_db, progress=progress, task=task)
            _done(progress, task)
            # The shared cache of an image is split as soon as it is there, whatever the other images are
            # doing. Not into the output yet: its libraries go through symlinks of the OS image (those of
            # WebKit lead to the cryptex, for instance), which have to be there first.
            if dsc_directory is not None and find_dsc(output / dsc_directory):
                task = _start(progress, f"{name} shared cache", "splitting")
                split_dsc(output, [dsc_directory], output=split_output)
                _done(progress, task)

        def extract_kernel(kernel_identity: "BuildIdentity") -> None:
            name = Path(kernel_identity.get_component_path("KernelCache")).name
            if skip(f"kernel:{name}", kernel_keys[name], name):
                return
            task = _start(progress, name, "decoding sandbox profiles")
            # Kernelcaches have sandbox profiles of the same names, so each one keeps its own next to it
            kernel_output = _extract_kernelcache(kernel_identity, output / "Kernels" / name)
            sandbox_profiles = output / "Kernels" / name / "sandbox/profiles"
            logger.info(f"decoding sandbox profiles into: {sandbox_profiles}")
            try:
                _decode_sandbox_profiles(kernel_output, sandbox_profiles)
            except (ProcessExecutionError, ValueError) as e:
                logger.error("Failed to extract sandbox profiles: %s", e)
            try:
                _decode_sandbox_profiles(kernel_output, sandbox_profiles / "protobox", profile_type="protobox")
            except (ProcessExecutionError, ValueError, OSError) as e:
                logger.error("Failed to extract sandbox profiles: %s", e)
            state.finish(f"kernel:{name}", kernel_keys[name])
            _done(progress, task)

        # On the volume of the output, for its files to be moved rather than copied
        split_output = output / ".shared-cache"

        # Each image, with the directory of its shared cache (the System/Cryptexes/OS symlink of the OS
        # image leads to the one of the cryptex)
        system_dsc, cryptex_dsc = DSC_DIRECTORIES[:2]
        images: dict[str, tuple[Path, Optional[str]]] = {"OS": (output, system_dsc)}
        for cryptex, name, dsc_directory in (("App", "Cryptex1,AppOS", None), ("OS", "Cryptex1,SystemOS", cryptex_dsc)):
            if build_identity.has_component(name):
                images[name] = (output / "private/preboot/Cryptexes" / cryptex, dsc_directory)
        images_keys = {name: f"{build_identity.component_digest(name)}:{IMAGE_FORMAT}" for name in images}
        kernel_keys = {
            Path(identity.get_component_path("KernelCache")).name: f"{identity.component_digest('KernelCache')}:{code}"
            for identity in kernel_identities(self)
        }

        # The images and the kernelcaches don't depend on each other, and each of them is mostly
        # waiting for an external tool
        with ThreadPoolExecutor() as executor:
            jobs = [executor.submit(extract_kernel, identity) for identity in kernel_identities(self)]
            jobs += [executor.submit(extract_image, name, *image) for name, image in images.items()]
            for job in jobs:
                job.result()
        if split_output.exists():
            _move_tree(split_output, output)
        # An image is done once its shared cache is moved into the output
        for name in images:
            if not state.done(f"image:{name}", images_keys[name]):
                state.finish(f"image:{name}", images_keys[name])
        # The index is made of the executables of the images, and the profiles of the kernelcaches
        index_key = hashlib.sha256(json.dumps([code, images_keys, kernel_keys], sort_keys=True).encode()).hexdigest()
        if not skip("index", index_key, "sandbox profiles"):
            task = _start(progress, "sandbox profiles", "indexing executables")
            _index_sandbox(output)
            state.finish("index", index_key)
            _done(progress, task)
