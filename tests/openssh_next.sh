#!/bin/sh
# Run the OpenSSH comparison fixtures inside a disposable Debian container.
# Arguments: the repository directory and the built gc-passwordless binary,
# both mounted read-only. Installs packages in the container only.
set -eu
source_dir=$1
binary=$2
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends openssh-client openssh-server openssl python3 >/dev/null
mkdir -p /run/sshd
useradd --create-home --shell /bin/sh fixture
ssh -V
for test in ssh_fixture radar_fixture known_hosts_fixture certificates_fixture external_signer_fixture; do
    # No pipe here: a pipe would hide a failed fixture from "set -e".
    runuser -u fixture -- python3 -I -B "$source_dir/tests/$test.py" "$binary" >/tmp/result 2>&1 || {
        cat /tmp/result
        echo "FAIL: $test"
        exit 1
    }
    tail -n 1 /tmp/result
done
echo "PASS: all fixtures on this OpenSSH version"
