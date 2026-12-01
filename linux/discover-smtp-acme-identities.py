#!/usr/bin/env python3
"""Bounded read-only DNS-name and public certificate observations."""
import ipaddress
import json
from pathlib import Path
import re
import stat
import subprocess

def dns(value):
    value=value.strip().rstrip(".").lower()
    if len(value)>253 or "." not in value or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in value.split(".")):
        return None
    try:
        ipaddress.ip_address(value)
        return None
    except ValueError:
        return value

def run(*args):
    try:
        p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=8,check=False,
                         env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
        if p.returncode==0 and len(p.stdout)<=65536:
            return p.stdout.decode("utf-8",errors="strict").strip()
    except (OSError,UnicodeError,subprocess.SubprocessError):
        pass
    return ""

def trusted_public_cert(path,root):
    try:
        real=path.resolve(strict=True)
        if root not in real.parents or (real.name!="cert.pem" and not re.fullmatch(r"cert[0-9]+\.pem",real.name)):
            return None
        for part in (real,*real.parents):
            s=part.stat()
            if s.st_uid!=0 or s.st_mode & 0o022:
                return None
        s=real.stat()
        return real if stat.S_ISREG(s.st_mode) and 0<s.st_size<=1048576 else None
    except (OSError,RuntimeError):
        return None

def certificate_names(value):
    eku=re.search(r"X509v3 Extended Key Usage:[^\n]*\n([^\n]+)",value)
    client="explicit" if eku and any(x.strip() in ("TLS Web Client Authentication","1.3.6.1.5.5.7.3.2") for x in eku.group(1).split(",")) else "not_explicit"
    san=re.search(r"X509v3 Subject Alternative Name:[^\n]*\n([^\n]+)",value)
    names=[] if not san else [x for v in re.findall(r"(?:^|,\s*)\s*DNS:([^,\s]+)",san.group(1)) if (x:=dns(v))]
    return names,client

def collect():
    result=[];seen=set()
    def add(source,name,eku="unknown"):
        name=dns(name)
        if name and (source,name) not in seen and len(result)<256:
            seen.add((source,name));result.append(dict(source=source,name=name,client_auth=eku))
    for source,args in (("hostname -f",("/usr/bin/hostname","-f")),
        ("Postfix myhostname",("/usr/sbin/postconf","-h","myhostname")),
        ("Postfix mydomain",("/usr/sbin/postconf","-h","mydomain"))):
        add(source,run(*args))
    def cert(source,path,root):
        real=trusted_public_cert(path,root)
        if real is None:return
        value=run("/usr/bin/openssl","x509","-in",str(real),"-noout","-ext","subjectAltName,extendedKeyUsage")
        if not value:return
        names,eku=certificate_names(value)
        for name in names:add(source,name,eku)
    managed=Path("/etc/postfix/lmr365-smtp-tls")
    cert("active certificate",managed/"active/cert.pem",managed)
    try:
        for directory in sorted(Path("/etc/letsencrypt/live").iterdir())[:12]:
            if not directory.is_symlink() and directory.is_dir():
                cert("ACME certificate",directory/"cert.pem",Path("/etc/letsencrypt/archive"))
    except OSError:
        pass
    return dict(version=1,changes_applied=False,candidates=result)

if __name__=="__main__":
    print(json.dumps(collect(),separators=(",",":")))
