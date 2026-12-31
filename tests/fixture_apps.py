"""Build sealed synthetic source bundles. Inputs are our fixture and test dylib only."""
from pathlib import Path
import hashlib
import plistlib
import shutil
import subprocess
import sys
import struct
import os

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def old_pack():
    """A valid, synthetic v4 source pack. Four reserved bytes distinguish the export."""
    resources = ['plum_clock.gdextension','arena.tscn','arena.gd','replay.gd','service.gd']
    items = {'project.binary':b'ECFG PTM isolated configuration',
             '.godot/extension_list.cfg':b'res://plum_clock.gdextension\n'}
    items.update({name:f'PTM isolated resource {name}\n'.encode() for name in resources})
    header = bytearray(104)
    payload = bytearray()
    table = bytearray(struct.pack('<I',len(items)))
    for key,value in items.items():
        name = key.encode()
        width = (len(name)+3) & ~3
        table += struct.pack('<I',width)+name.ljust(width,b'\0')
        table += struct.pack('<QQ16sI',len(payload),len(value),
                             hashlib.md5(value,usedforsecurity=False).digest(),0)
        payload += value
    struct.pack_into('<4sIIIIIQQ',header,0,b'GDPC',4,4,8,0,2,104,104+len(payload))
    header[40:44] = b'R10!'
    return header+payload+table


def main(out):
    os.umask(0o077)
    dirs = out / 'Plum Test Monitor.app/Contents'
    lib = out / 'libplum_clock.dylib'
    if out.name not in ("Debug", "Release") or out.stat().st_mode & 0o077:
        raise ValueError("expected private fixture build directory")
    for file in (lib, dirs/'MacOS/ptm-fixture'):
        if (file.resolve(strict=True) != file or not file.is_file() or
                file.stat().st_nlink != 1 or file.stat().st_uid != os.getuid()):
            raise ValueError("expected isolated build inputs")
    (dirs/'Helpers').mkdir(mode=0o700)
    def sign_fixture(role):
        if role == 'clock':
            path = lib
        elif role in ('A', 'C'):
            path = dirs/'Helpers'/('PTM-'+role+'.app')
        else:
            raise ValueError("unknown fixture")
        subprocess.run(['/usr/bin/codesign', '--force', '--sign', '-', '--timestamp=none', path],
                       check=True, timeout=30)
        subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', path],
                       check=True, timeout=30)
    sign_fixture("clock")
    pins = {'CLOCK': sha(lib)}
    for side in 'AC':
        app = dirs / 'Helpers' / ('PTM-' + side + '.app')
        root = app / 'Contents'
        for part in ['Frameworks','MacOS','Resources']:
            (root / part).mkdir(parents=True, exist_ok=True)
        info = dict(CFBundleExecutable='PlumRTS',CFBundleName='PTM Fixture '+side,
                    CFBundleIdentifier='org.plumlab.fixture.'+side,CFBundlePackageType='APPL',
                    CFBundleVersion='1',LSMinimumSystemVersion='26.0')
        (root/'Info.plist').write_bytes(plistlib.dumps(info))
        (root/'Resources/PlumRTS.pck').write_bytes(old_pack())
        shutil.copyfile(lib,root/'Frameworks/libplum_clock.dylib')
        exe = root/'MacOS/PlumRTS'
        shutil.copyfile(dirs/'MacOS/ptm-fixture',exe)
        exe.chmod(0o700)
        sign_fixture(side)
        pins[side] = sha(exe)
    if pins['A'] == pins['C']:
        raise ValueError('synthetic sides must have distinct identities')
    with (out/'fixture_pins.h').open('x') as header:
        header.write(''.join(
            f'#define PTM_FIXTURE_{label} "{value}"\n' for label,value in pins.items()))

if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve(strict=True))
