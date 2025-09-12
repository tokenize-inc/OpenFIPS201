import enum
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

DEFAULT_KEYSET_VERSION = 0x0
""" Select the default keyset version for the SD/AP """

DEFAULT_KEYSET_SCP11_VERSION = 0x18
"""The default keyset version for SCP11 on SLS52W """

DEFAULT_SCP11_KEY_ID_PK_CA_KLOC = 0x10
""" The default key id for selecting PK.CA_KLOC.ECDSA """

DEFAULT_SCP11_KEY_ID_SD_SK_ECKA = 0x15
""" The default key id for selecting SK.SD.ECKA """

class KeyLength(enum.Enum):
    AES_64  =  8
    AES_128 = 16
    """0x10, 16 bytes"""
    AES_192 = 24
    AES_256 = 32

class KeyType(enum.Enum):
    DES = 0x80
    """DES 0x80"""
    AES = 0x88
    """AES 0x88"""
    ECC_PK = 0xB0
    """ECC public key"""
    ECC_SK = 0xB1
    """ECC private key"""
    KPR = 0xF0
    """Key parameter reference"""

class KeyUsage(enum.Enum):
    C_MAC__R_MAC = 0x34
    C_MAC__R_MAC_ENC = 0x3C

    C_MAC__DEC = 0x1C
    """'0x1C' (secure messaging with C-MAC and DECRYPTION, only for SCP11c)"""

    C_MAC__R_MAC_DEC = 0x74
    """'0x74' (secure messaging with C-MAC, R-MAC, and DECRYPTION, only for SCP11c)"""

class Scp11KeySet():
    oce_cert: bytes = None
    """OCE certificate"""

    _oce_sk: ec.EllipticCurvePrivateKey = None
    """OCE secret key. Public Key (PK) is embedded in OCE Cert"""

    @property
    def oce_sk(self):
        return self._oce_sk
    
    @oce_sk.setter
    def oce_sk(self, value):
        if isinstance(value, bytes):
            self._oce_sk = load_pem_private_key(value, password=None)
        elif isinstance(value, ec.EllipticCurvePrivateKey):
            self._oce_sk = value

    _sd_pk: ec.EllipticCurvePublicKey = None
    """ISD SD (Security Domain) public key"""

    @property
    def sd_pk(self):
        return self._sd_pk
    
    @sd_pk.setter
    def sd_pk(self, value):
        if isinstance(value, bytes):
            self._sd_pk = load_pem_public_key(value)
        elif isinstance(value, ec.EllipticCurvePublicKey):
            self._sd_pk = value

    key_id_pk_ca_loc: int = DEFAULT_SCP11_KEY_ID_PK_CA_KLOC
    key_id_sd_sk_ecka: int = DEFAULT_SCP11_KEY_ID_SD_SK_ECKA
    key_usage: KeyUsage = KeyUsage.C_MAC__DEC

    def __init__(self):

        self.keyset_version = DEFAULT_KEYSET_SCP11_VERSION
        # self.security_level = SecurityLevel.C_DEC_C_MAC
        self.key_length = KeyLength.AES_128