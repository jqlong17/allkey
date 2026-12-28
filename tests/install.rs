use allkey::update::platform_asset_for;
use sha2::{Digest, Sha256};
use std::env::consts;
use std::fs;
use std::process::Command;

#[test]
fn installer_checks_candidate_before_replacing_and_prints_absolute_path() {
    let Ok(asset) = platform_asset_for(consts::OS, consts::ARCH) else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let bin = dir.join("test bin");
    let dest = bin.join(format!("allkey{}", consts::EXE_SUFFIX));
    let archive = dir.join(asset.archive_name);
    let version = env!("CARGO_PKG_VERSION");

    #[cfg(unix)]
    let mut install = {
        use std::os::unix::fs::PermissionsExt;
        let curl = dir.join("curl");
        fs::write(
            &curl,
            r#"#!/bin/sh
set -eu
case " $* " in *" --proto =https "*"--tlsv1.2 "*) ;; *) exit 1 ;; esac
while [ "$1" != -o ]; do url=$1; shift; done
cp "${url##*/}" "$2"
"#,
        )
        .unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            dir.join(asset.inner_binary),
            format!("#!/bin/sh\necho allkey {version}\nexit \"${{TEST_EXIT:-0}}\"\n"),
        )
        .unwrap();
        assert!(Command::new("tar")
            .current_dir(dir)
            .args(["-czf", asset.archive_name, asset.inner_binary])
            .status()
            .unwrap()
            .success());
        let mut cmd = Command::new("sh");
        cmd.arg(concat!(env!("CARGO_MANIFEST_DIR"), "/install.sh"))
            .env(
                "PATH",
                format!("{}:{}", dir.display(), std::env::var("PATH").unwrap()),
            )
            .env_remove("TEST_EXIT");
        cmd
    };

    #[cfg(windows)]
    let mut install = {
        fs::copy(env!("CARGO_BIN_EXE_allkey"), dir.join(asset.inner_binary)).unwrap();
        let compress = "Compress-Archive *.exe $env:ARCHIVE -CompressionLevel NoCompression";
        assert!(Command::new("powershell.exe")
            .current_dir(dir)
            .args(["-NoProfile", "-NonInteractive", "-Command", compress])
            .env("ARCHIVE", &archive)
            .status()
            .unwrap()
            .success());
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
            function Invoke-WebRequest($Uri, $OutFile, [switch]$UseBasicParsing) {
                Copy-Item -LiteralPath (Split-Path $Uri -Leaf) -Destination $OutFile
            }
            Get-Content -LiteralPath $env:INSTALLER -Raw | Invoke-Expression
        "#,
        ])
        .env(
            "INSTALLER",
            concat!(env!("CARGO_MANIFEST_DIR"), "/install.ps1"),
        );
        cmd
    };

    let sums = dir.join("SHA256SUMS.txt");
    let digest = Sha256::digest(fs::read(&archive).unwrap());
    fs::create_dir(&bin).unwrap();
    fs::write(&dest, b"previous").unwrap();
    install
        .current_dir(dir)
        .env("ALLKEY_INSTALL_DIR", "test bin");
    let run = |cmd: &mut Command, tag: &str, error: Option<&str>| {
        let out = cmd.env("ALLKEY_VERSION", tag).output().unwrap();
        assert_eq!(out.status.success(), error.is_none(), "{out:?}");
        if let Some(message) = error {
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(message),
                "{out:?}"
            );
        }
        assert_eq!(fs::read_dir(&bin).unwrap().count(), 1);
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    fs::write(&sums, format!("{:064}  {}\n", 0, asset.archive_name)).unwrap();
    run(&mut install, "latest", Some("SHA-256 mismatch"));
    assert_eq!(fs::read(&dest).unwrap(), b"previous");
    fs::write(&sums, format!("{digest:x}  {}\n", asset.archive_name)).unwrap();
    run(&mut install, "v99.99.99", Some("expected allkey 99.99.99"));
    assert_eq!(fs::read(&dest).unwrap(), b"previous");
    #[cfg(unix)]
    {
        run(
            install.env("TEST_EXIT", "42"),
            "latest",
            Some("candidate failed"),
        );
        install.env_remove("TEST_EXIT");
        assert_eq!(fs::read(&dest).unwrap(), b"previous");
    }
    let log = run(&mut install, &format!("v{version}"), None);
    let hint = log.trim_end().lines().last().unwrap();
    #[cfg(unix)]
    let path = hint
        .split('"')
        .nth(1)
        .unwrap()
        .strip_suffix(":$PATH")
        .unwrap();
    #[cfg(windows)]
    let path = hint
        .split_once("';")
        .unwrap()
        .1
        .strip_suffix("', 'User')")
        .unwrap();
    let path = std::path::Path::new(path);
    assert!(path.is_absolute(), "{log}");
    // Windows can expand an 8.3 TEMP path when resolving the install directory.
    assert_eq!(path.canonicalize().unwrap(), bin.canonicalize().unwrap());
    assert!(fs::read(&dest).unwrap() == fs::read(dir.join(asset.inner_binary)).unwrap());
    fs::remove_file(&dest).unwrap();
    run(&mut install, "latest", None);
    fs::remove_file(&dest).unwrap();
    fs::create_dir(&dest).unwrap();
    run(&mut install, version, Some("refusing directory"));
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
}
