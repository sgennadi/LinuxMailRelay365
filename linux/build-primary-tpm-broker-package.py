#!/usr/bin/env python3
"""Produce reproducible, unsigned candidate artifacts from the checkout.

Build-only. Does not deploy to a host, sign, publish a release, or invoke
any candidate code beyond the independent manifest builder.
"""
import argparse
import gzip
import importlib.util
import io
from pathlib import Path
import stat
import tarfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "primary_broker_package_verifier", str(HERE/"verify-primary-tpm-broker-package.py"))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)


def payloads(source):
    result = {}
    for name in V.FILES:
        path = source/name
        for parent in (path.parent,) + tuple(path.parent.parents):
            if parent == source.parent:
                break
            V.need(stat.S_ISDIR(parent.lstat().st_mode),"candidate_build_source_directory")
        info = path.lstat()
        V.need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and
               0<info.st_size<=V.MAX_FILE,"candidate_build_source_file")
        data=path.read_bytes()
        V.need(len(data)==info.st_size and V.stamp(path.lstat())==V.stamp(info),
               "candidate_build_source_changed")
        result[name]=data
    return result


def build(source, output):
    data=payloads(source)
    raw=V.canonical(V.make_manifest(data))
    data[V.MANIFEST]=raw
    output.mkdir(parents=True,exist_ok=False)
    archive=output/"primary-tpm-broker-candidate.tar.gz"
    with archive.open("xb") as stream:
        with gzip.GzipFile(filename="",mode="wb",fileobj=stream,mtime=0) as zipped:
            with tarfile.open(fileobj=zipped,mode="w",format=tarfile.USTAR_FORMAT) as tar:
                for name in sorted({p.split("/")[0] for p in data if "/" in p}):
                    info=tarfile.TarInfo(name)
                    info.type=tarfile.DIRTYPE
                    info.mode=0o755
                    tar.addfile(info)
                for name,content in sorted(data.items()):
                    info=tarfile.TarInfo(name)
                    info.mode=0o644
                    info.size=len(content)
                    tar.addfile(info,io.BytesIO(content))
    (output/"manifest.json").write_bytes(raw)
    (output/"candidate-sha256.txt").write_text(
        V.sha(raw)+"  manifest.json\n"+V.sha(archive.read_bytes())+
        "  "+archive.name+"\n",encoding="ascii")
    return V.sha(raw)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--output",required=True,type=Path)
    args=parser.parse_args()
    print(build(HERE,args.output))
