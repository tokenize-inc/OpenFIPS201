# Using preparescript

## Overview

The python script `preparescript` is used to prepare an installation script for the FIDO applet
suitable for the SECORA Connect X (SLS52W) Secure Element (SE) used on the Token Ring 3. It can prepare
scripts for direct installation via the SE itself or via the Token Ring 3 OTA SE process. It takes as
input the JavaCard CAP file, required installation parameters and keys required to apply protocol
security.

## Layout and Files

### Preparing the environment

The script and it's supporting software is located in the `scripting` directory within the project.
The Python package dependencies are described in the file `requirements.txt`. This projects uses
Python's virtual environment module (venv) to install modules and locate a suitable Python executable. This
project currently requires the virtual environment directory be named `.venv`.

To prepare the environment:

```shell
# assume a working directory of <project>/FIDO2/scripting
% python -m venv .venv
% source .venv/bin/activate
% pip install -r requirements.txt
```

### Preparing Key Data and Configuration

The script requires access to one or more keys and configuration data. Much of this data is provided in
various files which are specified as arguments to the script. In general, files should be placed in the
`keys` directory within the project. The `keys` directory is included in the project's `.gitignore` but of course, 
`exercise caution when committing to the repository`.

Common parameters for either script generation mode are:

| Parameters                        | Description                                                                                                         |
|-----------------------------------|---------------------------------------------------------------------------------------------------------------------| 
| -p \<hex string>                  | The Package AID for FIDO, must be ```A0000006472F0000```                                                            |
| -a \<hex string>                  | The Applet AID for FIDO, must be ```A0000006472F0001```                                                             |
| -c \<file>                        | The path to CERT.OCE.ECKA, a client certificate to authenticate to the SE. This is a binary file.                   |
| -k \<file>                        | The path to SK.OCE.ECKA, the secret (private key) component of the client key-pair, in OpenSSL format, no password. |
| --sd_pk_ecka <file>               | The path to PK.SD.ECKA, the public key component of the SE's SD key-pair, in OpenSSL format.                        |
| --aaguid \<hex string, no dashes> | The FIDO2 AAGUID to be used by the FIDO Applet.                                                                     |
| --att_sk \<file>                  | The path to attestation secret (private) key, in OpenSSL format, no password.                                       |
| --att_cert \<file>                | The path to attestation certificate, in PEM format.                                                                 |
| --jwt_sk \<file>                  | The path to SK.JWT, the private key used to sign the JWT-encoded payload, in OpenSSL format.                        | 
| \<cap file path>                  | The path the FIDO CAP file, which contains the JavaCard Package and Applet for FIDO2.                               |
| \<output script path>             | The path to where the script will be written to.                                                                    |

### Generated Script files

The output file where the script is written is specified as input to the script. By convention, a script suitable
for direct SE installation is written to ```install_fido_script.json``` whereas a script suitable for installation
via TR3 MCU OTA is written to ```install_fido_fw_script.json```.

## Overview of the commands in the Generated Installation Script

The generated script performs installation and setup over the following steps:

1. Select the ISD and perform mutual authentication
2. Delete the FIDO Package and Applet (if previously installed).
3. Load the FIDO Package
4. Install the FIDO Applet and make it SELECTABLE (access over NFC is granted as well.)
5. Set the mode to Install for Personalization (prepare the SE to send configuration to the Applet)
6. Personalize the FIDO Applet, setting parameters such as the AAGUID, and Attestation Key and Certificate

The scripts are serialized to a JSON structure, with commands being collected within a JSON array.

## Warnings

These scripts are not transactional in nature (as this is not supported by the SE's SCP11 implementation). Unless noted, if any command does not complete successfully, the Applet is not considered in a working state. 
