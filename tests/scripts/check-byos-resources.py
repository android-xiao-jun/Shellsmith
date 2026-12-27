#!/usr/bin/env python3
"""核对真正分发的三个 ZIP，拒绝授权模式或 Google 依赖混入错误产物。"""
import json
from pathlib import Path
import sys
import zipfile


def check_standard_factory(filename, metadata, dex):
    factory = metadata.get('file_component_factory')
    if not factory or metadata.get('memory_dex') is not False:
        raise ValueError(f'{filename} 缺少标准组件工厂或模式不符，请重建配套资源')
    descriptor = ('L' + factory.replace('.', '/') + ';').encode()
    if descriptor not in dex or factory == metadata.get('stub_application'):
        raise ValueError(f'{filename} 的组件工厂与 DEX 不匹配')


def check_no_recovery_activity(filename, dex):
    for marker in (b'Ldev/mocika/shield/loader/ByosRecoveryActivity;', b':shellsmith_recovery'):
        assert marker not in dex, (filename, marker)


root = Path(__file__).resolve().parents[2]
resources = Path(sys.argv[1]) if len(sys.argv) > 1 else root / 'shield-stub/build/outputs/resources'
for filename, mode, play in [('resources.zip', None, False), ('resources-byos.zip', 'device_approval', False), ('resources-byos-play.zip', 'play_integrity', True)]:
    with zipfile.ZipFile(resources / filename) as archive:
        metadata = json.loads(archive.read('metadata.json'))
        dex = archive.read('stub-classes.dex')
        check_standard_factory(filename, metadata, dex)
        check_no_recovery_activity(filename, dex)
        assert dex.startswith(b'dex\n'), filename
        assert bool(metadata.get('byos_remote_key')) == bool(mode), filename
        assert metadata.get('native_so_format') == 4, filename
        assert metadata.get('native_archive_refs') is True, filename
        assert b'archiveLibrary' in dex and b'Ldev/mocika/shield/loader/MocikaNativeLibraries;' in dex, filename
        assert bool(metadata.get('risk_events_v1')) == (mode == 'device_approval'), filename
        assert bool(metadata.get('business_login_proof_v1')) == (mode == 'device_approval'), filename
        assert (b'createBusinessLoginProof' in dex) == (mode == 'device_approval'), filename
        if mode:
            assert metadata['byos_auth'] == mode and metadata['byos_fetch_protocol'] == 2, filename
            assert metadata['min_android_api'] == (29 if play else 24), filename
        assert (b'com.google.android.play.core.integrityservice.BIND_INTEGRITY_SERVICE' in dex) == play, filename
        assert b'Lcom/google/android/' not in dex, filename
        for marker in (b'shellsmith-risk-event-v1', b'shellsmith-risk-event-v2', b'risk_events_v2',
                       b'/v1/risk-events/challenge', b'/v1/risk-events/report'):
            assert (marker in dex) == (mode == 'device_approval'), (filename, marker)
        for abi in ('arm64-v8a', 'armeabi-v7a', 'x86', 'x86_64'):
            assert archive.read(f'lib/{abi}/libmocikashield.so').startswith(b'\x7fELF'), filename
    print(f'{filename}: OK')
for filename in ('resources-api19.zip', 'resources-memory-required.zip', 'resources-byos-memory-required.zip',
                 'resources-byos-play-memory-required.zip', 'resources-byos-native-memory-required.zip'):
    with zipfile.ZipFile(resources / filename) as archive:
        metadata = json.loads(archive.read('metadata.json'))
        assert metadata.get('native_archive_refs') is (filename != 'resources-api19.zip'), filename
        dex = archive.read('stub-classes.dex')
        check_no_recovery_activity(filename, dex)
        if filename == 'resources-api19.zip':
            check_standard_factory(filename, metadata, dex)
        else:
            assert b'archiveLibrary' in dex, filename
config = json.loads((root / 'apps/shield-gui/src-tauri/tauri.conf.json').read_text())
for name in ('resources-byos.zip', 'resources-byos-play.zip'):
    assert f'resources/{name}' in config['bundle']['resources'].values(), name
