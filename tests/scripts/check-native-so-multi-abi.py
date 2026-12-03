#!/usr/bin/env python3
"""四种 Android ABI 的真实 Packer PSO4 区域加密/密钥流隔离检查。"""
import argparse
import os
import platform
import secrets
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ABIS = {
    'arm64-v8a': 'aarch64-linux-android21',
    'armeabi-v7a': 'armv7a-linux-androideabi21',
    'x86': 'i686-linux-android21',
    'x86_64': 'x86_64-linux-android21',
}


def file_offset(elf, address, size):
    if elf[4] == 2:
        phoff = struct.unpack_from('<Q', elf, 32)[0]
        phsize, phnum = struct.unpack_from('<HH', elf, 54)
        fmt = '<IIQQQQQQ'
    else:
        phoff = struct.unpack_from('<I', elf, 28)[0]
        phsize, phnum = struct.unpack_from('<HH', elf, 42)
        fmt = '<IIIIIIII'
    for index in range(phnum):
        values = struct.unpack_from(fmt, elf, phoff + phsize * index)
        kind, offset, virtual, length = values[0], values[2], values[3], values[5]
        if kind == 1 and virtual <= address and address + size <= virtual + length:
            return offset + address - virtual
    raise AssertionError('符号未映射到文件')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ndk', type=Path,
                        default=os.environ.get('ANDROID_NDK_ROOT'))
    args = parser.parse_args()
    if args.ndk is None:
        parser.error('请通过 --ndk 或 ANDROID_NDK_ROOT 指定 NDK 根目录')
    host = {'Darwin': 'darwin-x86_64', 'Linux': 'linux-x86_64',
            'Windows': 'windows-x86_64'}[platform.system()]
    bindir = args.ndk / 'toolchains/llvm/prebuilt' / host / 'bin'
    clang = bindir / ('clang.exe' if platform.system() == 'Windows' else 'clang')
    llvm_nm = bindir / ('llvm-nm.exe' if platform.system() == 'Windows' else 'llvm-nm')
    if not clang.is_file():
        raise SystemExit(f'未找到 NDK clang：{clang}')
    with tempfile.TemporaryDirectory(prefix='shellsmith-multi-abi-') as directory:
        work = Path(directory)
        assembly = work / 'fixture.S'
        assembly.write_text('''.text
.p2align 9
.global known
.type known,%function
known:
.rept 64
nop
.endr
#if defined(__arm__)
bx lr
#else
ret
#endif
.size known,.-known
.p2align 9
.global business
.type business,%function
business:
.rept 64
nop
.endr
#if defined(__arm__)
bx lr
#else
ret
#endif
.size business,.-business
''')
        symbols = {}
        for abi, target in ABIS.items():
            lib = work / 'lib' / abi / 'libreview.so'
            lib.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([clang, f'--target={target}', '-shared', '-nostdlib', '-fPIC',
                            '-Wl,-soname,libreview.so', assembly, '-o', lib], check=True)
            before = lib.read_bytes()
            values = {}
            for line in subprocess.check_output(
                    [llvm_nm, '-D', '-S', '--defined-only', lib], text=True).splitlines():
                address, size, _, name = line.split()
                values[name] = (file_offset(before, int(address, 16), int(size, 16)),
                                int(size, 16))
            symbols[abi] = (before, values)
        env = dict(os.environ, MOCIKA_NATIVE_SO_KEY_HEX=secrets.token_hex(16))
        output = subprocess.check_output([
            'java', '-jar', ROOT / 'tools/xop-pvm2-packer.jar', 'native-so-transform',
            '--apk-dir', work], text=True, env=env)
        if 'encrypted_files=4' not in output:
            raise AssertionError(output)
        for abi, (before, values) in symbols.items():
            after = (work / 'lib' / abi / 'libreview.so').read_bytes()
            known_offset, known_size = values['known']
            target_offset, target_size = values['business']
            stream = bytes(p ^ c for p, c in zip(
                before[known_offset:known_offset + known_size],
                after[known_offset:known_offset + known_size]))
            recovered = bytes(c ^ k for c, k in zip(
                after[target_offset:target_offset + target_size], stream))
            assert recovered != before[target_offset:target_offset + target_size], abi
        table = (work / 'assets/protector/mocika-sokeys.bin').read_bytes()
        assert table[:4] == b'PSO4'
        print('四 ABI PSO4 加密与区域密钥流隔离通过：' + ', '.join(ABIS))


if __name__ == '__main__':
    main()
