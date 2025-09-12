class PersoBuilder:
    def __init__(self) -> None:
        self.seq = 0
        self.commands = list()

    def add_single(self, last: bool, dgi: int, data: bytes) -> None:
        apdu = bytes.fromhex("80 E2")

        # P1
        if last:
            apdu += b'\x80'
        else:
            apdu += b'\x00'

            # P2
        apdu += int.to_bytes(self.seq, 1)

        # LC
        apdu += int.to_bytes(2 + 1 + len(data), 1)

        # DATA
        apdu += int.to_bytes(dgi, 2)
        apdu += int.to_bytes(len(data), 1)
        apdu += data

        # LE
        apdu += b'\x00'

        self.commands.append({
            "apdu": apdu,
            "description": "STORE DATA %02d, DGI %04X" % (self.seq, dgi)
        })

        self.seq += 1

    def add_multiple(self, last: bool, dgi: int, data: bytes) -> None:
        max_chunk = 232 - 3
        bytes_read = 0
        data_len = len(data)
        while bytes_read < data_len:
            data_slice = data[bytes_read : bytes_read + min(max_chunk, data_len - bytes_read)]
            data_slice_len = len(data_slice)

            apdu = bytes.fromhex("80 E2")
            # P1
            if last == True and bytes_read + data_slice_len == data_len:
                apdu += b'\x80'
            else:
                apdu += b'\x00'

            # P2
            apdu += int.to_bytes(self.seq, 1)

            apdu_data = int.to_bytes(dgi, 2)
            apdu_data += int.to_bytes(data_slice_len + 2, 1)

            if bytes_read == 0:
                apdu_data += int.to_bytes(data_len, 2)
            else:
                apdu_data += int.to_bytes(bytes_read, 2)

            apdu_data += data_slice

            # LC
            apdu += int.to_bytes(len(apdu_data), 1)

            # DATA
            apdu += apdu_data
            # LE
            apdu += b'\x00'

            bytes_read += data_slice_len

            self.commands.append({
                "apdu": apdu,
                "description": "STORE DATA %02d, DGI %04X" % (self.seq, dgi)
            })

            self.seq += 1