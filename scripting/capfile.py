from zipfile import is_zipfile, ZipFile
from cryptography.hazmat.primitives import hashes

component_map = {
    0x1: "Header.cap",
    0x2: "Directory.cap",
    0x3: "Applet.cap",
    0x4: "Import.cap",
    0x5: "ConstantPool.cap",
    0x6: "Class.cap",
    0x7: "Method.cap",
    0x8: "Staticfield.cap",
    0x9: "RefLocation.cap",
    0xA: "Export.cap",
    0xB: "Descriptor.cap",
    0xC: "Debug.cap",
}

component_order = [
    "Header.cap",
    "Directory.cap",
    "Import.cap",
    "Applet.cap",
    "Class.cap",
    "Method.cap",
    "Staticfield.cap",
    "Export.cap",
    "ConstantPool.cap",
    "RefLocation.cap",
    "Descriptor.cap"
]

magic = bytes([0xDE, 0xCA, 0xFF, 0xED])

def parse_manifest(data: str):
    manifest = {}
    section = {}
    lines = data.splitlines()
    line_index = 0

    manifest["__Main-Section"] = section

    while line_index < len(lines):
        line = lines[line_index].strip()
        if len(line) > 0:
            tokens = line.split(':', maxsplit=1)
            key = tokens[0].strip()
            value = tokens[1].strip()

            while len(line) >= 70:
                # is there a next line?
                if line_index + 1 < len(lines):
                    # ok, read the next line
                    line = lines[line_index + 1]
                    # if line starts with a leading space
                    # we append the value to the current value
                    # and check the next line
                    if line[0] == ' ':
                        value += line.strip()
                        line_index += 1
                        continue
                break

            if key == "Name":
                section = {}
                manifest[value] = section
            else:
                section[key] = value

        line_index += 1

    return manifest

class CapFile:

    def __init__(self, filename) -> None:
        self._components = {}
        self._code_data = None
        self._code_header = None
        self._package_aid: None
        self._applet_aids = []

        if not is_zipfile(filename):
            raise ValueError("file is not a archive")

        if not self._load_cap_file(filename):
            raise ValueError("file is not a valid cap file")

    @property
    def aid(self) -> bytes:
        return self._package_aid

    @property
    def applet_aids(self) -> list:
        return self._applet_aids

    def load_file_hash_sha1(self) -> bytes:
        digest = hashes.Hash(hashes.SHA1())
        digest.update(self._code_data)
        return digest.finalize()

    def load_file_hash_sha256(self) -> bytes:
        digest = hashes.Hash(hashes.SHA256())
        digest.update(self._code_data)
        return digest.finalize()

    def load_blocks(self, block_size: int, include_header: bool = True) -> list:
        blocks = list()
        if include_header:
            all_blocks = self._code_header + self._code_data
        else:
            all_blocks = self._code_data

        initial_offset = 0
        for index in range(initial_offset, len(all_blocks), block_size):
            blocks.append(all_blocks[index: index + block_size])

        return blocks

    def _load_cap_file(self, filename) -> bool:
        """Load and process a CAP File"""

        archive = ZipFile(filename)

        info_manifest = None

        # check for the manifest and signature bits
        for info in archive.infolist():
            match info.filename:
                case "META-INF/MANIFEST.MF":
                    # print("discovered MANIFEST.MF")
                    info_manifest = info
                case _:
                    pass

        if info_manifest is None:
            raise ValueError("MANIFEST.MF is missing")

        # let's read META-INF/MANIFEST.MF
        manifest = parse_manifest(archive.read(info_manifest).decode())


        # look for any applet packages
        package_name = None
        for section in manifest.keys():
            match section:
                case '__Main-Section':
                    pass
                case _:
                    if 'Java-Card-Package-Name' in manifest[section].keys():
                        package_name = manifest[section]['Java-Card-Package-Name']

        if package_name is None:
            raise ValueError("No valid JavaCard packages discovered in this archive")

        # try to grab all the components for the package
        package_path = package_name.replace('.', '/')
        for info in archive.infolist():
            if info.filename.startswith(f"{package_path}/javacard/"):
                # print("processing", info.filename, info.file_size, "bytes")
                data = archive.read(info)
                component_key = data[0]
                if component_key in component_map.keys():
                    self._components[component_map[component_key]] = data
            # else:
            #     print("skipped", info.filename, info.file_size, "bytes")

        valid = self.__process_component_header()

        self._code_data = bytearray()
        for name in component_order:
            if name in self._components.keys():
                self._code_data += self._components[name]

        self.__compute_code_header()
        self.__process_component_applets()

        return valid

    def __process_component_applets(self) -> None:
        if "Applet.cap" in self._components.keys():
            applet_component = self._components["Applet.cap"]
            applet_count = applet_component[3]
            offset = 4
            for i in range(0, applet_count):
                aid_len = applet_component[offset]
                offset = offset + 1
                aid = applet_component[offset: offset+aid_len]
                offset = offset + aid_len
                self._applet_aids.append(aid.hex().upper())
                offset = offset + 2

    def __process_component_header(self) -> bool:
        valid = False
        data = self._components["Header.cap"]
        if data[3:7] == magic:
            aid_len = data[12]
            self._package_aid = data[13:13+aid_len]
            valid = True

        return valid

    def __compute_code_header(self) -> None:
        self._code_header = bytearray([0xC4])
        code_len = len(self._code_data)
        if code_len < 128:
            self._code_header += int.to_bytes(code_len, 1)
        elif code_len < 256:
            self._code_header += bytes([0x81])
            self._code_header += int.to_bytes(code_len, 1)
        else:
            self._code_header += bytes([0x82])
            self._code_header += int.to_bytes(code_len, 2)