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
        revocations()
        policy=d/"policy"
        policy.mkdir(mode=0o700)
        def invoke(args,data):
            return subprocess.run([binary,*args],env=ENV,input=data,capture_output=True,timeout=20)
        template=require([binary,"policy","default"])
        assert invoke(["policy","save",str(policy)],template).returncode==0
        public=(d/"client.pub").read_bytes()
        def issue(principal=user,ttl="60",data=public,store=policy):
            return invoke(["--json","signer","fixture",str(store),principal,ttl],data)
        first=issue()
        assert first.returncode==0
        record=json.loads(first.stdout)
        assert record["ttl_seconds"]==60 and record["production_authority"] is False and record["authorized"] is False
        second=issue()
        assert second.returncode==0 and json.loads(second.stdout)["ca_public_key"]!=record["ca_public_key"]
        assert "PRIVATE KEY" not in first.stdout.decode()
        (d/"ca.pub").write_text(record["ca_public_key"]+"\n")
        (d/"client-cert.pub").write_text(record["certificate"]+"\n")
        connection("PassSigner certificate accepted by isolated SSH",True)
        trust=d/"trust"
        trust.mkdir(mode=0o700)
        assert invoke(["trust","anchor",str(trust),user],(d/"ca.pub").read_bytes()).returncode==0
        assert invoke(["trust","krl",str(trust)],(d/"revoked").read_bytes()).returncode==0
        challenge="a"*64
        sig=subprocess.run([KEYGEN,"-Y","sign","-f",str(d/"client-cert.pub"),"-n","goreecloud-passwordless-cert-v1"],env=ENV,input=f"principal={user}\nchallenge={challenge}\n".encode(),capture_output=True,timeout=12,check=True).stdout
        checked=invoke(["--json","cert","verify",str(trust),user,challenge],sig)
        assert checked.returncode==0 and json.loads(checked.stdout)["authorized"] is False
        print("PASS PassSigner and CertGuard interoperability",flush=True)
        subprocess.run([KEYGEN,"-q","-t","ecdsa","-b","256","-N","","-C","fixture","-f",str(d/"p256")],env=ENV,stdin=subprocess.DEVNULL,capture_output=True,timeout=12,check=True)
        third=issue(data=(d/"p256.pub").read_bytes())
        assert third.returncode==0
        record=json.loads(third.stdout)
        assert record["certificate"].startswith("ecdsa-sha2-nistp256-cert-v01@openssh.com ")
        saved=(d/"ca.pub").read_text()
        (d/"ca.pub").write_text(record["ca_public_key"]+"\n")
        (d/"client-cert.pub").write_text(record["certificate"]+"\n")
        connection("P-256 certificate accepted by isolated SSH",True,identity="p256")
        connection("P-256 certificate with another private key",False,identity="wrongclient")
        revocations(d/"p256.pub")
        connection("P-256 certificate revoked by key",False,identity="p256")
        revocations()
        (d/"ca.pub").write_text(saved)
        # New fixture CA is independent; its certificate is rejected by prior snapshot.
        (d/"client-cert.pub").write_text(json.loads(second.stdout)["certificate"]+"\n")
        connection("separate ephemeral CA certificate rejected",False)
        for principal,ttl,data in [("*","60",public),("-option","60",public),(user,"59",public),(user,"901",public),(user,"60",b"ssh-ed25519 AAAA"),(user,"60",(d/"client").read_bytes())]:
            r=issue(principal,ttl,data)
            assert r.returncode==2 and "PRIVATE KEY" not in r.stdout.decode() and "PRIVATE KEY" not in r.stderr.decode()
        print("PASS six rejected signer inputs",flush=True)
        offline=d/"offline"
        offline.mkdir(mode=0o700)
        assert invoke(["policy","save",str(offline)],template.replace(b"offline_ttl_seconds=0",b"offline_ttl_seconds=60")).returncode==0
        assert issue(store=offline).returncode==2
        print("PASS offline policy rejected",flush=True)
        short=d/"short"
        short.mkdir(mode=0o700)
        assert invoke(["policy","save",str(short)],template.replace(b"certificate_ttl_seconds=900",b"certificate_ttl_seconds=60")).returncode==0
        assert issue(ttl="61",store=short).returncode==2
        print("PASS stored policy TTL enforced",flush=True)
        print("18 isolated SSH scenarios and signer input/independence checks passed; no network listener",flush=True)

if __name__=="__main__":
    main(str(pathlib.Path(sys.argv[1]).resolve(strict=True)))
