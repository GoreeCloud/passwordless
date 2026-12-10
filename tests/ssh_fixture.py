#!/usr/bin/env python3
"""Real SSH certificate auth through an inetd-mode sshd on pipes; no listener."""
import json
import os
import pathlib
import pwd
import re
import subprocess
import sys
import tempfile

SSH="/usr/bin/ssh"
SSHD="/usr/sbin/sshd"
KEYGEN="/usr/bin/ssh-keygen"
ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C","TZ":"UTC"}

def run(args, **kwargs):
    return subprocess.run(args, env=ENV, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=12, **kwargs)

def require(args):
    result=run(args)
    if result.returncode:
        raise RuntimeError("fixture setup failed: "+pathlib.Path(args[0]).name)
    return result.stdout

def main(binary):
    if os.getuid()==0:
        raise RuntimeError("fixture must run as unprivileged user")
    user=pwd.getpwuid(os.getuid()).pw_name
    if not re.fullmatch(r"[a-zA-Z0-9_-]+",user):
        raise RuntimeError("unsupported fixture account")
    with tempfile.TemporaryDirectory(prefix="gc-pw-ssh-") as directory:
        d=pathlib.Path(directory)
        for name in ("ca","otherca","client","wrongclient","host","wronghost"):
            require([KEYGEN,"-q","-t","ed25519","-N","","-C","fixture","-f",str(d/name)])
        profile=d/"ssh.conf"
        profile.write_bytes(require([binary,"ssh","profile"]))
        profile.chmod(0o600)
        status=json.loads(require([binary,"--json","ssh","profile"]))
        assert status["network_connection"] is False
        known=d/"known_hosts"
        def host(name):
            known.write_text("fixture.invalid "+(d/(name+".pub")).read_text())
        host("host")
        conf=d/"sshd.conf"
        conf.write_text(f"""HostKey {d}/host
PidFile {d}/pid
AuthorizedKeysFile none
TrustedUserCAKeys {d}/ca.pub
RevokedKeys {d}/revoked
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
UsePAM no
PermitRootLogin no
DisableForwarding yes
PermitTTY no
PermitUserRC no
PermitUserEnvironment no
ForceCommand /bin/echo fixture-authenticated
AllowUsers {user}
LogLevel ERROR
""")
        def revocations(source="/dev/null"):
            target=d/"revoked"
            target.unlink(missing_ok=True)
            require([KEYGEN,"-q","-k","-f",str(target),str(source)])
        revocations()
        require([SSHD,"-t","-f",str(conf)])
        def sign(ca="ca",principal=user,valid="-1m:+5m"):
            path=d/"client-cert.pub"
            path.unlink(missing_ok=True)
            require([KEYGEN,"-q","-s",str(d/ca),"-I","fixture","-n",principal,
                     "-V",valid,"-O","clear",str(d/"client.pub")])
            return path
        def connection(name,success,identity="client",certificate=True,explicit_host=True):
            args=[SSH,"-F",str(profile),"-o",f"ProxyCommand={SSHD} -i -e -f {conf}",
                  "-o","LogLevel=ERROR","-i",str(d/identity),"-l",user]
            if explicit_host:
                args += ["-o",f"UserKnownHostsFile={known}"]
            if certificate:
                args += ["-o",f"CertificateFile={d}/client-cert.pub"]
            result=run(args+["fixture.invalid","ignored"])
            if success:
                assert result.returncode==0 and result.stdout==b"fixture-authenticated\n",name
            else:
                assert result.returncode==255 and b"fixture-authenticated" not in result.stdout,name
            print("PASS",name,flush=True)
        cert=sign()
        connection("valid certificate",True)
        connection("missing explicit known hosts",False,explicit_host=False)
        host("wronghost")
        connection("wrong host key",False)
        host("host")
        connection("wrong private key",False,identity="wrongclient")
        # Remove auto-discovered certificate before bare key test.
        cert.unlink()
        connection("bare public key not authorized",False,certificate=False)
        sign(ca="otherca")
        connection("wrong CA",False)
        sign(principal="not-the-fixture-account")
        connection("wrong principal",False)
        sign(valid="-10m:-5m")
        connection("expired certificate",False)
        sign(valid="+5m:+10m")
        connection("future certificate",False)
        cert=sign()
        revocations(cert)
        connection("revoked certificate",False)
        revocations(d/"ca.pub")
        connection("revoked CA",False)
        revocations()
        connection("valid certificate after fixture reset",True)
        (d/"revoked").unlink()
        connection("missing revocation file",False)
        print("13 isolated SSH scenarios passed; no network listener",flush=True)

if __name__=="__main__":
    main(str(pathlib.Path(sys.argv[1]).resolve(strict=True)))
