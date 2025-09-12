def pad_iso_9797_m1(data:bytes, block_size:int = 8) -> bytes:
    pad = b'\x00' * ((block_size - len(data)) % block_size)
    return data + pad

def left_pad_iso_9797_m1(data:bytes, block_size:int = 8) -> bytes:

    pad = b'\x00' * ((block_size - len(data)) % block_size)
    return pad + data

def pad_iso_9797_m2(data:bytes, block_size:int = 8) -> bytes:
    pad = b'\x00' * ((block_size - (len(data) + 1)) % block_size)
    return data + b'\x80' + pad