#!/bin/sh
# Run the chip-key SSH fixture against an emulated TPM in a disposable Debian
# container. Arguments: the repository directory and the built gc-passwordless
# binary, both mounted read-only. Installs packages in the container only.
set -eu
source_dir=$1
binary=$2
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends openssh-client openssh-server python3 \
    swtpm tpm2-tools libtpm2-pkcs11-1 libtpm2-pkcs11-tools libtss2-tcti-swtpm0t64 \
    tpm2-abrmd libtss2-tcti-tabrmd0 dbus >/dev/null
mkdir -p /run/sshd
useradd --create-home --shell /bin/sh fixture
ssh -V
runuser -u fixture -- mkdir -m 700 /home/fixture/tpm
runuser -u fixture -- swtpm socket --tpm2 --daemon --tpmstate dir=/home/fixture/tpm \
    --server type=tcp,port=2321,bindaddr=127.0.0.1 --ctrl type=tcp,port=2322,bindaddr=127.0.0.1 \
    --flags not-need-init,startup-clear
# An emulated chip has few key slots and no kernel resource manager, so tpm2-abrmd
# does that job on a private message bus.
# shellcheck disable=SC2016 # the inner shell expands these
runuser -u fixture -- dbus-run-session -- sh -euc '
    tpm2-abrmd --session --tcti=swtpm:host=127.0.0.1,port=2321 >/dev/null 2>&1 &
    manager=$!
    trap "kill $manager" EXIT
    sleep 2
    python3 -I -B "$1/tests/tpm_ssh_fixture.py" "$2" --emulated tabrmd:bus_type=session
' sh "$source_dir" "$binary"
