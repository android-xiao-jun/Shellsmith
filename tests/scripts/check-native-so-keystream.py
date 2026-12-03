#!/usr/bin/env python3
"""回归检查：真实 Packer 不得在两个函数区域复用同一 ChaCha20 密钥流。"""
import argparse
import os
import platform
import secrets
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def file_offset(elf, address, size):
    phoff = struct.unpack_from('<Q', elf, 32)[0]
    phsize, phnum = struct.unpack_from('<HH', elf, 54)
    for index in range(phnum):
        kind, _, offset, virtual, _, length, _, _ = struct.unpack_from(
            '<IIQQQQQQ', elf, phoff + phsize * index)
        if kind == 1 and virtual <= address and address + size <= virtual + length:
            return offset + address - virtual
    raise AssertionError('符号未映射到文件')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--ndk',
        type=Path,
        default=Path(os.environ.get('ANDROID_NDK_ROOT', ROOT.parent.parent /
                                    'android/sdk/ndk/29.0.14206865')),
        help='NDK 根目录（默认 ANDROID_NDK_ROOT 或本机 android/sdk/ndk/29.0.14206865）',
    )
    args = parser.parse_args()
    host = {'Darwin': 'darwin-x86_64', 'Linux': 'linux-x86_64',
            'Windows': 'windows-x86_64'}[platform.system()]
    bindir = args.ndk / 'toolchains/llvm/prebuilt' / host / 'bin'
    clang = bindir / ('clang.exe' if platform.system() == 'Windows' else 'clang')
    llvm_nm = bindir / ('llvm-nm.exe' if platform.system() == 'Windows' else 'llvm-nm')
    if not clang.is_file():
        raise SystemExit(f'未找到 NDK clang：{clang}')

    with tempfile.TemporaryDirectory(prefix='shellsmith-keystream-') as directory:
        work = Path(directory)
        lib = work / 'lib/arm64-v8a/libreview.so'
        lib.parent.mkdir(parents=True)
        assembly = work / 'fixture.S'
        assembly.write_text('''.text
.p2align 9
.global known
.type known,%function
known:
.rept 64
nop
.endr
ret
.size known,.-known
.p2align 9
.global business
.type business,%function
business:
.rept 64
add x0,x0,#17
.endr
ret
.size business,.-business
''', encoding='utf-8')
        subprocess.run([
            clang, '--target=aarch64-linux-android21', '-shared', '-nostdlib', '-fPIC',
            '-Wl,-soname,libreview.so', assembly, '-o', lib,
        ], check=True)
        before = lib.read_bytes()
        symbols = {}
        for line in subprocess.check_output(
                [llvm_nm, '-D', '-S', '--defined-only', lib], text=True).splitlines():
            address, size, _, name = line.split()
            length = int(size, 16)
            symbols[name] = (file_offset(before, int(address, 16), length), length)
        env = dict(os.environ, MOCIKA_NATIVE_SO_KEY_HEX=secrets.token_hex(16))
        output = subprocess.check_output([
            'java', '-jar', ROOT / 'tools/xop-pvm2-packer.jar', 'native-so-transform',
            '--apk-dir', work, '--report-out', work / 'report.json',
        ], text=True, env=env)
        assert 'function-granular regions=2' in output, output
        assert 'cipher=chacha20-region-v2' in output, output
        after = lib.read_bytes()
        known_offset, known_size = symbols['known']
        target_offset, target_size = symbols['business']
        assert known_size == target_size == 260
        stream = bytes(p ^ c for p, c in zip(
            before[known_offset:known_offset + known_size],
            after[known_offset:known_offset + known_size]))
        target_plain = before[target_offset:target_offset + target_size]
        target_cipher = after[target_offset:target_offset + target_size]
        recovered = bytes(c ^ k for c, k in zip(target_cipher, stream))
        assert target_cipher != target_plain, '第二区域未加密'
        # 同一密钥流会让两段密文满足 C1 XOR C2 = P1 XOR P2；修复后必须不成立。
        assert recovered != target_plain, '仍可用第一区域密钥流恢复第二区域'
        assert after[known_offset:known_offset + known_size] != target_cipher, \
            '两段相同长度区域产生了相同密文'
        assert Path(work / 'assets/protector/mocika-sokeys.bin').read_bytes()[:4] == b'PSO4'
        print('真实 Packer：两段函数区域密钥流独立，已知明文无法恢复另一区域。')


if __name__ == '__main__':
    main()
