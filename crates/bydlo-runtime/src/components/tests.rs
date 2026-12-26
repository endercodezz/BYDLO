use super::*;
use std::io::Write;

fn zip(files: &[(&str, &str)]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in files {
        writer
            .start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(data.as_bytes()).unwrap();
    }
    writer.finish().unwrap().into_inner()
}
fn fixture(bytes: &[u8]) -> Package {
    let mut c = Package::for_target(Id::Xray, "windows-x86_64".into()).unwrap();
    c.asset.sha256 = sha256_hex(bytes);
    c.asset.size = bytes.len() as u64;
    c
}
#[test]
fn component_writers_exclude_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let bytes = zip(&[("xray.exe", "test")]);
    let package = fixture(&bytes);
    let current = package.directory(data).unwrap();
    let old = current.parent().unwrap().join("b".repeat(64));
    fs::create_dir_all(&old).unwrap();
    let lock = component_lock(data).unwrap();
    assert!(matches!(
        package.install(data, &bytes),
        Err(Error::Storage(_))
    ));
    assert!(old.is_dir());
    drop(lock);
    let binary = package.install(data, &bytes).unwrap();
    assert!(!old.exists());
    assert_eq!(package.install(data, &bytes).unwrap(), binary);
    assert_eq!(fs::read(binary.path()).unwrap(), b"test");
}

#[test]
fn offline_install_update_and_pruning_are_scoped() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let bundle = tmp.path().join("bundle");
    fs::create_dir_all(bundle.join("components")).unwrap();
    let bytes = zip(&[("xray.exe", "old"), ("../escape", "bad"), ("a.cmd", "bad")]);
    let component = fixture(&bytes);
    assert!(matches!(
        component.resolve(&data, None),
        Err(Error::Missing)
    ));
    fs::write(bundle.join("components").join(component.filename()), &bytes).unwrap();
    let binary = component.install_offline(&data, &bundle).unwrap();
    assert_eq!(fs::read(binary.path()).unwrap(), b"old");
    assert!(!binary.path().parent().unwrap().join("a.cmd").exists());
    assert!(
        !binary
            .path()
            .ancestors()
            .nth(2)
            .unwrap()
            .join("escape")
            .exists()
    );
    let new = zip(&[("xray.exe", "new")]);
    let update = fixture(&new);
    let mut tampered = new.clone();
    tampered[0] ^= 1;
    assert!(matches!(
        update.install(&data, &tampered),
        Err(Error::Integrity)
    ));
    assert!(matches!(
        update.install(&data, &new[..10]),
        Err(Error::Integrity)
    ));
    assert_eq!(fs::read(binary.path()).unwrap(), b"old");
    let root = data.join("components").join(component.id.as_str());
    let other = data.join("components").join("another").join("c".repeat(64));
    let foreign = root.join("g".repeat(64));
    let regular = root.join("a".repeat(64));
    fs::create_dir_all(&other).unwrap();
    fs::create_dir(&foreign).unwrap();
    fs::write(&regular, b"keep").unwrap();
    let installed = update.install(&data, &new).unwrap();
    assert!(!binary.path().exists());
    assert!(other.is_dir() && foreign.is_dir() && regular.is_file());
    assert_eq!(fs::read(installed.path()).unwrap(), b"new");
    let own = tmp.path().join("own.exe");
    fs::write(&own, b"custom").unwrap();
    assert!(matches!(
        component.resolve(&data, Some(&own)),
        Ok(Binary::Custom(_))
    ));
    assert!(installed.path().exists() && own.exists());
}

#[test]
fn busy_release_is_retried_and_does_not_block_other_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = zip(&[("xray.exe", "current")]);
    let package = fixture(&bytes);
    let binary = package.install(dir.path(), &bytes).unwrap();
    let current = package.directory(dir.path()).unwrap();
    let root = current.parent().unwrap();
    let busy = root.join("b".repeat(64));
    let stale = root.join("c".repeat(64));
    fs::create_dir(&busy).unwrap();
    fs::create_dir(&stale).unwrap();
    package.prune_releases(root, |path| {
        if path == busy {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        fs::remove_dir_all(path)
    });
    assert!(binary.path().exists() && busy.exists() && !stale.exists());
    assert_eq!(package.install(dir.path(), &bytes).unwrap(), binary);
    assert!(!busy.exists());
}

#[cfg(unix)]
#[test]
fn cleanup_ignores_digest_named_links() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = zip(&[("xray.exe", "current")]);
    let package = fixture(&bytes);
    let current = package.directory(dir.path()).unwrap();
    let root = current.parent().unwrap();
    fs::create_dir_all(root).unwrap();
    let target = dir.path().join("outside");
    fs::create_dir(&target).unwrap();
    let link = root.join("D".repeat(64));
    std::os::unix::fs::symlink(&target, &link).unwrap();
    package.install(dir.path(), &bytes).unwrap();
    assert!(link.is_symlink() && target.is_dir());
}
#[test]
fn invalid_or_missing_executable_never_publishes() {
    let dir = tempfile::tempdir().unwrap();
    for bytes in [
        vec![0; 30],
        zip(&[("../xray.exe", "oops")]),
        zip(&[("xray.exe", "")]),
    ] {
        let c = fixture(&bytes);
        assert!(c.install(dir.path(), &bytes).is_err());
        assert!(!c.directory(dir.path()).unwrap().exists());
    }
}
#[test]
fn bundled_archive_is_verified_before_unpacking() {
    let data = tempfile::tempdir().unwrap();
    let bundle = tempfile::tempdir().unwrap();
    let bytes = zip(&[("xray.exe", "test")]);
    let c = fixture(&bytes);
    // No archive next to the program: nothing to unpack, no network fallback.
    assert!(matches!(
        c.install_offline(data.path(), bundle.path()),
        Err(Error::Missing)
    ));
    fs::create_dir(bundle.path().join("components")).unwrap();
    let archive = bundle.path().join("components").join(c.filename());
    let mut tampered = bytes.clone();
    tampered[0] ^= 1;
    fs::write(&archive, &tampered).unwrap();
    assert!(matches!(
        c.install_offline(data.path(), bundle.path()),
        Err(Error::Integrity)
    ));
    assert!(matches!(c.resolve(data.path(), None), Err(Error::Missing)));
    fs::write(&archive, &bytes).unwrap();
    let binary = c.install_offline(data.path(), bundle.path()).unwrap();
    assert!(matches!(binary, Binary::Managed(_)));
    assert_eq!(c.resolve(data.path(), None).unwrap(), binary);
    // A custom path is used as is and never unpacked from the bundle.
    let custom = data.path().join("custom");
    fs::write(&custom, b"x").unwrap();
    assert!(matches!(
        c.bundled(data.path(), Some(&custom)).unwrap(),
        Binary::Custom(_)
    ));
}

#[test]
fn tar_installs_only_regular_members() {
    for link in [false, true] {
        let mut c = Package::for_target(Id::SingBox, "linux-aarch64".into()).unwrap();
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        if link {
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_link_name("../escape").unwrap();
        }
        tar.append_data(
            &mut header,
            "sing-box-1.14.9-linux-arm64/sing-box",
            &b"test"[..],
        )
        .unwrap();
        let bytes = tar.into_inner().unwrap().finish().unwrap();
        c.asset.size = bytes.len() as u64;
        c.asset.sha256 = sha256_hex(&bytes);
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(c.install(dir.path(), &bytes).is_ok(), !link);
    }
}
#[test]
fn desktop_catalog_is_complete() {
    for os in ["linux", "windows", "macos"] {
        for arch in ["x86_64", "aarch64"] {
            for engine in [Engine::SingBox, Engine::Xray] {
                let component = Component::for_target(engine, format!("{os}-{arch}")).unwrap();
                let c = component.package();
                assert!(c.url().starts_with("https://github.com/"));
                assert!(c.url().contains(&format!("/v{}/", c.version())));
                assert!(
                    c.size() > 0
                        && c.sha256().len() == 64
                        && c.sha256().bytes().all(|b| b.is_ascii_hexdigit())
                );
            }
        }
    }
}

fn package(id: Id, platform: &str, bytes: &[u8]) -> Package {
    let mut p = Package::for_target(id, platform.into()).unwrap();
    p.asset.sha256 = sha256_hex(bytes);
    p.asset.size = bytes.len() as u64;
    p
}

#[test]
fn zapret2_installs_only_the_host_binaries_and_lua() {
    let bytes = zip(&[
        ("zapret2-v1.0.7/binaries/linux-x86_64/nfqws2", "x64"),
        ("zapret2-v1.0.7/binaries/linux-arm64/nfqws2", "arm"),
        ("zapret2-v1.0.7/binaries/linux-x86_64/mdig", "tool"),
        ("zapret2-v1.0.7/docs/LICENSE.txt", "MIT"),
        ("zapret2-v1.0.7/lua/zapret-lib.lua", "lib"),
        ("zapret2-v1.0.7/lua/.hidden.lua", "bad"),
        ("zapret2-v1.0.7/lua/nested/evil.lua", "bad"),
        ("zapret2-v1.0.7/lua/../escape.lua", "bad"),
        ("zapret2-v1.0.7/lua/notes.txt", "bad"),
        ("zapret2-v1.0.7/install_easy.sh", "bad"),
    ]);
    let p = package(Id::Zapret2, "linux-x86_64", &bytes);
    let dir = tempfile::tempdir().unwrap();
    let binary = p.install(dir.path(), &bytes).unwrap();
    assert!(binary.path().ends_with("nfqws2"));
    assert_eq!(fs::read(binary.path()).unwrap(), b"x64");
    let root = p.root(dir.path()).unwrap();
    let mut found: Vec<_> = walk(&root);
    found.sort();
    assert_eq!(found, ["LICENSE", "lua/zapret-lib.lua", "nfqws2"]);
}

#[test]
fn tpws_installs_only_the_macos_program() {
    let bytes = tar_gz(&[
        ("zapret-v72.13/binaries/mac64/tpws", "mac"),
        ("zapret-v72.13/binaries/mac64/mdig", "tool"),
        ("zapret-v72.13/binaries/linux-arm64/tpws", "arm"),
        ("zapret-v72.13/docs/LICENSE.txt", "MIT"),
        ("zapret-v72.13/init.d/macos/zapret", "bad"),
        ("zapret-v72.13/install_easy.sh", "bad"),
    ]);
    let p = package(Id::Tpws, "macos-aarch64", &bytes);
    let dir = tempfile::tempdir().unwrap();
    let binary = p.install(dir.path(), &bytes).unwrap();
    assert_eq!(fs::read(binary.path()).unwrap(), b"mac");
    let mut found = walk(&p.root(dir.path()).unwrap());
    found.sort();
    assert_eq!(found, ["LICENSE", "tpws"]);
}

#[test]
fn flowseal_installs_strategy_data_without_programs() {
    let bytes = zip(&[
        ("zapret-discord-youtube-2.0.0/bin/winws2.exe", "bad"),
        ("zapret-discord-youtube-2.0.0/bin/WinDivert64.sys", "bad"),
        ("zapret-discord-youtube-2.0.0/bin/stun.bin", "blob"),
        (
            "zapret-discord-youtube-2.0.0/lists/list-general.txt",
            "hosts",
        ),
        (
            "zapret-discord-youtube-2.0.0/lists/ipset-all.txt.backup",
            "bad",
        ),
        ("zapret-discord-youtube-2.0.0/lua/blobs.lua", "lua"),
        ("zapret-discord-youtube-2.0.0/utils/test zapret.ps1", "bad"),
        ("zapret-discord-youtube-2.0.0/service.bat", "bad"),
    ]);
    let p = package(Id::FlowsealZapret, "windows-x86_64", &bytes);
    let dir = tempfile::tempdir().unwrap();
    p.install(dir.path(), &bytes).unwrap();
    let mut found = walk(&p.root(dir.path()).unwrap());
    found.sort();
    assert_eq!(
        found,
        ["bin/stun.bin", "lists/list-general.txt", "lua/blobs.lua"]
    );
}

#[test]
fn tool_catalog_matches_supported_platforms() {
    for (id, platforms) in [
        (
            Id::Zapret2,
            &["windows-x86_64", "linux-x86_64", "linux-aarch64"][..],
        ),
        (Id::FlowsealZapret, &["windows-x86_64"][..]),
        (Id::Tpws, &["macos-aarch64"][..]),
        (
            Id::AmneziaWg,
            &[
                "windows-x86_64",
                "windows-aarch64",
                "linux-x86_64",
                "linux-aarch64",
                "macos-aarch64",
            ][..],
        ),
    ] {
        for os in ["linux", "windows", "macos"] {
            for arch in ["x86_64", "aarch64"] {
                let platform = format!("{os}-{arch}");
                let p = Package::for_target(id, platform.clone());
                assert_eq!(p.is_ok(), platforms.contains(&platform.as_str()));
                if let Ok(p) = p {
                    assert!(p.url().starts_with("https://github.com/"));
                    assert!(p.url().contains(p.version()));
                    assert_eq!(p.license(), "MIT");
                }
            }
        }
    }
    for os in ["linux", "windows", "macos"] {
        for arch in ["x86_64", "aarch64"] {
            let p = Package::for_target(Id::OpenVpn, format!("{os}-{arch}"));
            if os == "linux" || (os == "macos" && arch == "aarch64") {
                assert_eq!(p.unwrap().filename(), format!("openvpn-{os}-{arch}.tar.gz"));
                continue;
            }
            assert_eq!(p.is_ok(), os == "windows", "{os}-{arch}");
            if let Ok(p) = p {
                assert!(
                    p.url()
                        .starts_with("https://build.openvpn.net/downloads/releases/")
                );
                assert!(p.url().contains(&format!("OpenVPN-{}-", p.version())));
                assert!(p.filename().ends_with(".msi"));
                assert_eq!(p.license(), "GPL-2.0-only");
            }
        }
    }
}

fn msi(stream: &str, files: &[(&str, &str)]) -> Vec<u8> {
    let mut builder = cab::CabinetBuilder::new();
    let folder = builder.add_folder(cab::CompressionType::MsZip);
    for (name, _) in files {
        folder.add_file(*name);
    }
    let mut writer = builder.build(Cursor::new(Vec::new())).unwrap();
    let mut data = files.iter();
    while let Some(mut file) = writer.next_file().unwrap() {
        file.write_all(data.next().unwrap().1.as_bytes()).unwrap();
    }
    let cabinet = writer.finish().unwrap().into_inner();
    let mut package =
        msi::Package::create(msi::PackageType::Installer, Cursor::new(Vec::new())).unwrap();
    package
        .write_stream(stream)
        .unwrap()
        .write_all(&cabinet)
        .unwrap();
    package.flush().unwrap();
    package.into_inner().unwrap().into_inner()
}

#[test]
fn openvpn_installs_only_the_engine_libraries_and_dco_from_the_msi() {
    let dco = "1057B5BE_89F7_469C_A3FD_D6662CD1D229";
    let names = [
        ("bin.openvpn.exe", "engine"),
        ("libcrypto_3_x64.dll", "crypto"),
        ("libcrypto_3_arm64.dll", "wrong arch"),
        ("libssl_3_x64.dll", "ssl"),
        ("libpkcs11_helper_1.dll", "pkcs11"),
        ("vcruntime140.dll", "runtime"),
        ("tapctl.exe", "tapctl"),
        ("license.txt", "GPL"),
        ("bin.openvpn_gui.exe", "gui"),
        ("openvpnserv.exe", "service"),
        ("sh.exe", "shell"),
        ("easyrsa", "script"),
    ];
    let mut files: Vec<(String, String)> = names
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    for (key, inf) in [("nx20", "ovpndco"), ("nx21", "ovpndco_nx21")] {
        files.push((format!("{inf}.inf.{dco}"), format!("{key} inf")));
        files.push((format!("ovpndco_{key}.sys.{dco}"), format!("{key} sys")));
        files.push((format!("ovpndco_{key}.cat.{dco}"), format!("{key} cat")));
    }
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let bytes = msi("openvpn.cab", &files);
    let tmp = tempfile::tempdir().unwrap();
    let p = package(Id::OpenVpn, "windows-x86_64", &bytes);
    let binary = p.install(tmp.path(), &bytes).unwrap();
    assert!(binary.path().ends_with("openvpn.exe"));
    let root = p.root(tmp.path()).unwrap();
    let mut found = walk(&root);
    found.sort();
    assert_eq!(
        found,
        [
            "LICENSE.txt",
            "dco/win10/ovpn-dco.cat",
            "dco/win10/ovpn-dco.inf",
            "dco/win10/ovpn-dco.sys",
            "dco/win11/ovpn-dco.cat",
            "dco/win11/ovpn-dco.inf",
            "dco/win11/ovpn-dco.sys",
            "libcrypto-3-x64.dll",
            "libpkcs11-helper-1.dll",
            "libssl-3-x64.dll",
            "openvpn.exe",
            "tapctl.exe",
            "vcruntime140.dll",
        ]
    );
    assert_eq!(
        fs::read_to_string(root.join("dco/win11/ovpn-dco.sys")).unwrap(),
        "nx21 sys"
    );
    // A package without the expected cabinet or engine never publishes a directory.
    for bad in [
        msi("other.cab", &files),
        msi("openvpn.cab", &[("tapctl.exe", "x")]),
        b"not an msi".to_vec(),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let p = package(Id::OpenVpn, "windows-x86_64", &bad);
        assert!(matches!(p.install(tmp.path(), &bad), Err(Error::Archive)));
        assert!(p.root(tmp.path()).is_err());
    }
}

fn tar_gz(files: &[(&str, &str)]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, name, data.as_bytes()).unwrap();
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar.into_inner().unwrap()).unwrap();
    gz.finish().unwrap()
}

#[test]
fn amneziawg_layout_keeps_daemon_wintun_and_licenses_only() {
    for (platform, exe, wintun) in [
        ("windows-x86_64", "amneziawg-go.exe", true),
        ("linux-aarch64", "amneziawg-go", false),
        ("macos-aarch64", "amneziawg-go", false),
    ] {
        let mut p = Package::for_target(Id::AmneziaWg, platform.into()).unwrap();
        assert_eq!(p.license(), "MIT");
        assert!(p.filename().ends_with(&format!("{platform}.tar.gz")));
        let prefix = format!("amneziawg-go-{}-{platform}", p.version());
        let names = [
            format!("{prefix}/{exe}"),
            format!("{prefix}/LICENSE"),
            format!("{prefix}/wintun.dll"),
            format!("{prefix}/LICENSE-Wintun"),
            format!("{prefix}/awg-quick"),
            format!("{prefix}/sub/evil.exe"),
        ];
        let bytes = tar_gz(&names.iter().map(|n| (n.as_str(), "x")).collect::<Vec<_>>());
        p.asset.sha256 = sha256_hex(&bytes);
        p.asset.size = bytes.len() as u64;
        let dir = tempfile::tempdir().unwrap();
        let binary = p.install(dir.path(), &bytes).unwrap();
        let root = binary.path().parent().unwrap();
        let mut got = walk(root);
        got.sort();
        let mut want = vec![exe, "LICENSE"];
        if wintun {
            want.extend(["LICENSE-Wintun", "wintun.dll"]);
        }
        want.sort();
        assert_eq!(got, want);
    }
}

fn walk(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().unwrap().is_dir() {
            out.extend(
                walk(&entry.path())
                    .into_iter()
                    .map(|n| format!("{name}/{n}")),
            );
        } else {
            out.push(name);
        }
    }
    out
}

#[test]
fn helper_wire_names_match_catalog_identifiers() {
    use bydlo_ipc::TunEngine;
    for (engine, id) in [
        (TunEngine::SingBox, Id::SingBox),
        (TunEngine::Xray, Id::Xray),
        (TunEngine::AmneziaWg, Id::AmneziaWg),
        (TunEngine::OpenVpn, Id::OpenVpn),
    ] {
        assert_eq!(serde_json::to_value(engine).unwrap(), id.as_str());
    }
}

#[test]
fn built_openvpn_extracts_only_the_binary_and_licenses() {
    let bytes = tar_gz(&[
        ("openvpn", "engine"),
        ("LICENSE.txt", "vpn"),
        ("LICENSE-OpenSSL", "ssl"),
        ("up.sh", "bad"),
    ]);
    let p = package(Id::OpenVpn, "macos-aarch64", &bytes);
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        p.install(dir.path(), b"wrong"),
        Err(Error::Integrity)
    ));
    let binary = p.install(dir.path(), &bytes).unwrap();
    let root = binary.path().parent().unwrap();
    assert_eq!(fs::read(binary.path()).unwrap(), b"engine");
    assert_eq!(fs::read(root.join("LICENSE-OpenSSL")).unwrap(), b"ssl");
    assert!(!root.join("up.sh").exists());
}

#[test]
fn built_assets_are_platform_specific() {
    for id in [
        Id::SingBox,
        Id::Xray,
        Id::Zapret2,
        Id::FlowsealZapret,
        Id::AmneziaWg,
        Id::OpenVpn,
    ] {
        for platform in ["windows-x86_64", "linux-x86_64", "macos-aarch64"] {
            if let Ok(p) = Package::for_target(id, platform.into()) {
                assert_eq!(
                    p.is_built(),
                    id == Id::AmneziaWg || (id == Id::OpenVpn && platform != "windows-x86_64"),
                    "{id:?} {platform}"
                );
            }
        }
    }
}

#[test]
fn only_a_macos_application_uses_the_installed_bundle() {
    let app = Path::new("/Applications/BYDLO.app/Contents/MacOS");
    assert_eq!(bundle_for(app, true), Path::new(MACOS_BUNDLE));
    assert_eq!(bundle_for(app, false), app);
    let unpacked = Path::new("/Users/a/bydlo");
    assert_eq!(bundle_for(unpacked, true), unpacked);
}

#[test]
fn verified_archive_repairs_an_incomplete_digest_directory() {
    let data = tempfile::tempdir().unwrap();
    let bundle = tempfile::tempdir().unwrap();
    let bytes = zip(&[("xray.exe", "binary"), ("geoip.dat", "data")]);
    let package = fixture(&bytes);
    let archives = bundle.path().join("components");
    fs::create_dir(&archives).unwrap();
    let archive = archives.join(package.filename());
    let dest = package.directory(data.path()).unwrap();
    fs::create_dir_all(&dest).unwrap();
    let sidecar = dest.join("geoip.dat");
    fs::write(&sidecar, "old").unwrap();
    fs::write(&archive, b"bad").unwrap();
    assert!(matches!(
        package.install_offline(data.path(), bundle.path()),
        Err(Error::Integrity)
    ));
    assert_eq!(fs::read(&sidecar).unwrap(), b"old");
    fs::write(&archive, &bytes).unwrap();
    let binary = package.install_offline(data.path(), bundle.path()).unwrap();
    assert_eq!(fs::read(binary.path()).unwrap(), b"binary");
    assert_eq!(fs::read(&sidecar).unwrap(), b"data");
    fs::write(binary.path(), b"").unwrap();
    package.install_offline(data.path(), bundle.path()).unwrap();
    assert_eq!(fs::read(binary.path()).unwrap(), b"binary");
}

#[test]
fn failed_publication_restores_the_previous_directory() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("release");
    fs::create_dir(&dest).unwrap();
    fs::write(dest.join("leftover"), b"old").unwrap();
    // Simulate a staged directory that disappeared before publication.
    assert!(matches!(
        publish_release(&dir.path().join("gone"), &dest),
        Err(Error::Storage(_))
    ));
    assert_eq!(fs::read(dest.join("leftover")).unwrap(), b"old");
}
