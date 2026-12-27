use super::*;
use std::os::unix::fs::PermissionsExt;

fn helper(dir: &Path, name: &str, script: &str) {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{script}")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn isolated_keyring_lifecycle() {
    // Re-exec only this unit test to isolate the mock tools and home from concurrent tests.
    let Some(dir) = std::env::var_os("ALLKEY_TEST_HELPERS") else {
        assert_eq!(
            keyring_tool(SECRET_TOOL).get_program(),
            "/usr/bin/secret-tool"
        );
        assert_eq!(keyring_tool(KEYCTL).get_program(), "/usr/bin/keyctl");
        let home = tempfile::tempdir().unwrap();
        let fixture = home.path().join("fixture");
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "session::linux_tests::isolated_keyring_lifecycle",
            ])
            .env("ALLKEY_HOME", &fixture)
            .env("ALLKEY_TEST_HELPERS", &fixture)
            .env_remove("ALLKEY_DISABLE_KEYRING")
            .env_remove("ALLKEY_PASSPHRASE")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
        assert!(fixture.join("done").exists());
        return;
    };
    assert_eq!(std::env::var_os("ALLKEY_HOME").as_ref(), Some(&dir));
    let dir = Path::new(&dir);
    fs::create_dir(dir).unwrap();
    let vault = dir.join("vault.age");
    let pass = "synthetic-session";
    crate::vault::save_vault(&vault, &mut crate::vault::VaultData::new(), pass).unwrap();
    let load = || {
        crate::prompt::load_for_run(
            &vault,
            crate::prompt::PromptMode::Never,
            "test",
            &[],
            &[],
            true,
            None,
        )
    };
    helper(
        dir,
        "secret-tool",
        r#"
case "$1" in
  store) cat >/dev/null ;;
  search)
    touch "$ALLKEY_HOME/queried"
    [ "$#" = 5 ] && [ "$2" = service ] && [ "$3" = allkey-vault ] && [ "$4" = account ] || exit 1
    printf '[/1]\nlabel = allkey vault session\n'
    if [ ! -e "$ALLKEY_HOME/locked" ]; then printf 'secret = synthetic-session\n'; fi
    printf 'created = 2026-01-01 00:00:00\nmodified = \n' ;;
  *) touch "$ALLKEY_HOME/unexpected"; exit 1 ;;
esac
"#,
    );
    helper(dir, "keyctl", "exit 1");
    assert!(load_cached_passphrase(&vault).unwrap().is_none());
    assert!(!dir.join("queried").exists());
    let status = store_passphrase(&vault, pass, 900, false).unwrap();
    assert_eq!(status.backend, "linux-secret-tool");
    load().unwrap();
    fs::write(dir.join("locked"), "").unwrap();
    assert_eq!(load().err().unwrap().code, "vault_locked");
    assert!(!dir.join("unexpected").exists());

    helper(dir, "secret-tool", "exit 1");
    helper(
        dir,
        "keyctl",
        r#"
cd "$ALLKEY_HOME"
case "$1" in
  padd) printf '%s' "$3" > desc; cat > payload; echo 987654321 ;;
  timeout) [ ! -e fail ]; echo "$2:$3" > timeout ;;
  search) [ -f desc ] && [ "$(cat desc)" = "$4" ] || exit 1; echo 987654321 ;;
  pipe) [ "$2" = 987654321 ]; cat payload ;;
  revoke|unlink) rm -f desc payload timeout ;;
  *) exit 1 ;;
esac
"#,
    );
    let cache = cache_dir().unwrap();
    fs::write(cache.join("session-legacy.json"), "{}").unwrap();
    let status = store_passphrase(&vault, pass, 7200, false).unwrap();
    assert_eq!(status.backend, "linux-keyctl");
    assert_eq!(fs::read_dir(cache).unwrap().count(), 0);
    assert_eq!(
        fs::read_to_string(dir.join("timeout")).unwrap().trim(),
        "987654321:7200"
    );
    assert_eq!(
        load_cached_passphrase(&vault).unwrap().unwrap().as_str(),
        pass
    );
    assert_eq!(clear_passphrase(&vault).unwrap().backend, "linux-keyctl");
    assert!(!dir.join("payload").exists());

    fs::write(dir.join("fail"), "").unwrap();
    assert_eq!(
        store_passphrase(&vault, pass, 900, false).unwrap_err().code,
        "keyring_unavailable"
    );
    assert!(!dir.join("payload").exists());
    fs::write(dir.join("done"), "").unwrap();
}
