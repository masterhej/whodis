"""Offline regression tests for the Arch and Artix desktop packages."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest


GUI = 'usr/bin/whodis-gui'
ENGINE = 'usr/lib/whodis/whodis-gui-engine'
LICENSES = 'usr/share/licenses/whodis-gui'
FILES = (
    'usr/share/applications/net.cyberbrand.whodis.desktop',
    'usr/share/metainfo/net.cyberbrand.whodis.appdata.xml',
    'usr/share/icons/hicolor/512x512/apps/net.cyberbrand.whodis.png',
    f'{LICENSES}/LICENSE',
    f'{LICENSES}/THIRD_PARTY_NOTICES.md',
    f'{LICENSES}/Unicode-3.0.txt',
)


@unittest.skipUnless(all(shutil.which(tool) for tool in ('sh', 'bsdtar', 'gzip', 'zstd')),
                     'Arch packages require sh, bsdtar, gzip and zstd')
class ArchPackageTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.build = self.root / 'build gui'
        self.output = self.root / 'release assets'
        self.script = self.root / 'package-gui-arch.sh'
        shutil.copy2(Path(__file__).with_name(self.script.name), self.script)
        self.env = dict(os.environ, PATH=f"{self.root}{os.pathsep}{os.environ['PATH']}",
                        SOURCE_DATE_EPOCH='1700000000', MACHINE='amd64')
        self.tool('uname', 'echo "$MACHINE"')
        self.tool('cmake', """
if [ "$1" != --install ]; then
    test "${ALLOW_BUILD:-}" = yes
    printf '%s\\n' "$@" >> cmake-args
    exit 0
fi
test "$#" = 4 && test "$3" = --prefix && test "$4" = /usr
cp -R "$2/usr" "$DESTDIR/"
""")
        self.tool('collect-go-licenses.sh', """
mkdir -p "$1"
echo modules > "$1/MODULES.txt"
echo license > "$1/example-LICENSE"
""")
        self.tool('desktop-file-validate', 'test -s "$1"')
        self.tool('appstreamcli', 'test "$1" = validate && test "$2" = --no-net && test -s "$3"')
        for name in (*FILES, GUI, ENGINE):
            path = self.build / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'fixture\x00payload\n')
            if name in (GUI, ENGINE):
                path.chmod(0o755)
        (self.build / 'usr/lib').rename(self.build / 'usr/libexec')

    def tool(self, name, body):
        path = self.root / name
        path.write_text('#!/bin/sh\nset -eu\n' + body + '\n')
        path.chmod(0o755)

    def package(self, version='v2.7.0', *, from_build=True, success=True):
        command = [self.script]
        if from_build:
            command.append('--from-build')
        result = subprocess.run([*command, version, self.build, self.output], cwd=self.root,
                                env=self.env, text=True, capture_output=True)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(list(self.output.glob('.whodis-arch.*')), [])
        return result

    def unpack(self, filename):
        package = self.output / filename
        subprocess.run(['zstd', '-qt', package], check=True)
        raw = subprocess.check_output(['zstd', '-dc', package])
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
            names = archive.getnames()
            self.assertEqual(names[:2], ['.PKGINFO', '.MTREE'])
            self.assertEqual(names[2:], sorted(set(names[2:])))
            self.assertTrue(all(name.startswith('usr/') or name == 'usr' for name in names[2:]))
            self.assertFalse(any(name.startswith('usr/libexec') for name in names))
            for entry in archive:
                self.assertEqual((entry.uid, entry.gid, entry.uname, entry.gname), (0, 0, 'root', 'root'))
                self.assertEqual(entry.mtime, int(self.env['SOURCE_DATE_EPOCH']))
            for name in (GUI, ENGINE):
                self.assertTrue(archive.getmember(name).mode & 0o111)
            return {entry.name: archive.extractfile(entry).read() for entry in archive if entry.isfile()}

    def test_stable_package_metadata_and_manifest(self):
        self.package()
        files = self.unpack('whodis-gui-2.7.0-1-x86_64.pkg.tar.zst')
        for name in (*FILES, GUI, ENGINE, f'{LICENSES}/Go-Licenses/MODULES.txt'):
            self.assertTrue(files[name])
        mtree = gzip.decompress(files.pop('.MTREE')).decode()
        info = files['.PKGINFO'].decode()
        size = sum(len(data) for name, data in files.items() if name.startswith('usr/'))
        self.assertNotIn('systemd', info)
        fields = info.splitlines()
        for field in ('pkgname = whodis-gui', 'pkgbase = whodis-gui', 'xdata = pkgtype=pkg',
                      'pkgver = 2.7.0-1', 'arch = x86_64', 'license = MIT', f'size = {size}',
                      'builddate = 1700000000', 'url = https://cyberbrand.net/whodis/',
                      'packager = Aleksandr Oreshkin <alex@cyberbrand.net>',
                      'pkgdesc = Native interface for evidence-backed domain investigation with Whodis'):
            self.assertIn(field, fields)
        self.assertCountEqual([line for line in fields if line.startswith('depend = ')],
                              ['depend = gcc-libs', 'depend = glibc', 'depend = hicolor-icon-theme'])
        self.assertCountEqual([line.split()[2].rstrip(':') for line in fields if line.startswith('optdepend = ')],
                              ['ttf-dejavu', 'vulkan-icd-loader', 'wayland', 'libxcb', 'libxkbcommon'])
        self.assertTrue(mtree.startswith('#mtree'))
        self.assertIn('uid=0', mtree)
        self.assertIn('gid=0', mtree)
        entries = [line for line in mtree.splitlines() if line.startswith('./')]
        self.assertEqual(len(entries), len({line.split()[0] for line in entries}))
        for name, data in files.items():
            matches = [line for line in entries if line.startswith(f'./{name} ')]
            self.assertEqual(len(matches), 1, name)
            self.assertIn('sha256digest=' + hashlib.sha256(data).hexdigest(), matches[0])

    def test_prerelease_and_architecture_aliases_with_native_layout(self):
        (self.build / 'usr/libexec').rename(self.build / 'usr/lib')
        for machine, arch in [('arm64', 'aarch64'), ('aarch64', 'aarch64'), ('x86_64', 'x86_64')]:
            with self.subTest(machine=machine):
                self.env['MACHINE'] = machine
                self.package('2.7.0-rc-2.1')
                files = self.unpack(f'whodis-gui-2.7.0.rc.2.1-1-{arch}.pkg.tar.zst')
                fields = files['.PKGINFO'].decode().splitlines()
                self.assertIn('pkgver = 2.7.0.rc.2.1-1', fields)
                self.assertIn(f'arch = {arch}', fields)

    def test_standalone_build_options(self):
        self.env.update(ALLOW_BUILD='yes', NUSKI_SOURCE_DIR='nuski source')
        self.package('v2.7.0-rc1', from_build=False)
        args = (self.root / 'cmake-args').read_text().splitlines()
        for option in ('desktop', 'Ninja', '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_INSTALL_PREFIX=/usr',
                       '-DCMAKE_INSTALL_LIBEXECDIR=lib', '-DWHODIS_VERSION=2.7.0-rc1',
                       '-DWHODIS_REQUIRE_PINNED_NUSKI=ON', '-DBUILD_TESTING=OFF',
                       '-DNUSKI_SOURCE_DIR=nuski source', '--build', '--parallel'):
            self.assertIn(option, args)

    def test_invalid_inputs(self):
        for version in ('', 'v1.2', 'vv1.2.3', '1.2.3-', '1.2.3+build', '1.2.3/4', '1.2.3\n4.5.6'):
            with self.subTest(version=version):
                self.assertEqual(self.package(version, success=False).returncode, 2)
        self.env['SOURCE_DATE_EPOCH'] = 'invalid'
        self.assertEqual(self.package(success=False).returncode, 2)
        self.env.update(SOURCE_DATE_EPOCH='0', MACHINE='ppc64le')
        self.assertIn('unsupported', self.package(success=False).stderr)
        self.assertFalse(self.output.exists())

    def test_incomplete_install_and_libexec_conflicts(self):
        for name in (*FILES, GUI, ENGINE.replace('/lib/', '/libexec/')):
            with self.subTest(name=name):
                path = self.build / name
                original = path.read_bytes()
                path.write_bytes(b'')
                self.package(success=False)
                path.write_bytes(original)
        (self.build / GUI).chmod(0o644)
        self.package(success=False)
        (self.build / GUI).chmod(0o755)
        (self.build / 'usr/libexec/unexpected').touch()
        self.package(success=False)
        (self.build / 'usr/libexec/unexpected').unlink()
        (self.build / ENGINE).parent.mkdir(parents=True)
        (self.build / ENGINE).touch()
        self.package(success=False)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_reject_forbidden_elf_dependencies(self):
        (self.build / GUI).write_bytes(b'\x7fELFfixture')
        self.tool('readelf', 'echo " (NEEDED) Shared library: [$LIBRARY]"')
        for library in ('libsystemd.so.0', 'libQt6Gui.so.6'):
            with self.subTest(library=library):
                self.env['LIBRARY'] = library
                self.assertIn(library, self.package(success=False).stderr)
        self.env['LIBRARY'] = 'libc.so.6'
        self.package()

    def test_reproducible_and_atomic_replacement(self):
        self.package()
        path = self.output / 'whodis-gui-2.7.0-1-x86_64.pkg.tar.zst'
        expected = path.read_bytes()
        self.package()
        self.assertEqual(path.read_bytes(), expected)
        (self.build / GUI).write_text('updated')
        self.tool('zstd', 'exit 1')
        self.package(success=False)
        self.assertEqual(path.read_bytes(), expected)


if __name__ == '__main__':
    unittest.main()
