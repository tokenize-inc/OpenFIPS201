# Oracle Javacard SDKs

This repo loosely follows and inspired by [Martin Paljak's repo](https://github.com/martinpaljak/oracle_javacard_sdks) with the intention of having our own local and reviewed copies of Javacard SDKs for our Applet projects.

## Usage

This project is intended to be used as a Git Submodule in an Applet's project.

### Submodule with SSH

To add the SDK's to your project, use ```git submodule``` with the recommended directory of ```sdks```.

```shell
git submodule add git@gitlab.com:token-team/engineering/software/applets/oracle-javacard-sdks.git sdks
```

### Submodule with HTTPS

```shell
git submodule add https://gitlab.com/token-team/engineering/software/applets/oracle-javacard-sdks.git sdks
```

### Updates

To pull in the latest changes from all submodules, try the following:

```shell
git submodule foreach git pull origin main
```

## Authors and acknowledgment

- Javacard SDKs are Copyright Oracle
- Acknowledgement that this is based off of [Martin Paljak's repo](https://github.com/martinpaljak/oracle_javacard_sdks).
