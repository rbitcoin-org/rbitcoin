use rbitcoin_rpc::auth::*;
use std::fs;
use std::path::{Path, PathBuf};

fn with_dir(f: impl FnOnce(&Path)) {
    let dir = rbitcoin_store::testutil::fresh_path("rpc-auth");
    fs::create_dir_all(&dir).unwrap();
    f(&dir);
    let _ = fs::remove_dir_all(&dir);
}

fn chmod_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[test]
fn auth_parsing_token_files_and_cookie_rules() {
    // Debug redacts the secret token.
    let auth = RpcAuth::new("secret-token");
    let shown = format!("{auth:?}");
    assert!(!shown.contains("secret-token"), "{shown}");
    assert!(shown.contains("redacted"), "{shown}");

    // Scheme matching (case-insensitive), bearer/basic parsing, ct_eq, and default paths.
    for (hdr, want) in [
        ("Bearer abc", Some("abc")),
        ("bearer xyz", Some("xyz")),
        ("BEARER abc", Some("abc")),
        ("bEaReR abc", Some("abc")),
        ("Bearer ", None),
        ("Basic abc", None),
        ("Bearerabc", None),
    ] {
        assert_eq!(parse_bearer_auth(hdr), want, "{hdr}");
    }
    for (hdr, want) in [
        ("Basic dXNlcjpwYXNz", Some("user:pass")),
        ("BASIC dXNlcjpwYXNz", Some("user:pass")),
        ("BaSiC dXNlcjpwYXNz", Some("user:pass")),
        ("Basic !!!", None),
        ("Basicdxnlcjpwyxnz", None),
        ("Bearer dXNlcjpwYXNz", None),
    ] {
        assert_eq!(parse_basic_auth(hdr).as_deref(), want, "{hdr}");
    }
    let a = RpcAuth::new("s3cret");
    assert!(a.matches_token("s3cret"));
    assert!(!a.matches_token("nope"));
    assert!(a.matches_token("s3cret"));
    let mut one_bit = a.token.clone().into_bytes();
    one_bit[0] ^= 0x01;
    let one_bit = String::from_utf8(one_bit).unwrap();
    assert!(!a.matches_token(&one_bit));
    assert!(ct_eq(b"s3cret", b"s3cret"));
    assert!(!ct_eq(b"s3cret", one_bit.as_bytes()));
    assert!(
        !ct_eq(b"s3cret", b"s3cre"),
        "shorter equal prefix is not the token"
    );
    assert!(
        !ct_eq(b"s3cret", b"s3cret!"),
        "longer equal prefix is not the token"
    );
    assert!(ct_eq(b"", b""));
    assert!(!ct_eq(b"", b"x"));
    assert_eq!(
        default_socket_path(Path::new("/d")),
        PathBuf::from("/d/rpc.sock")
    );
    assert_eq!(
        default_token_path(Path::new("/d")),
        PathBuf::from("/d/rpc.token")
    );

    // Token file roundtrip, write refusal on existing file, and CSPRNG uniqueness.
    with_dir(|dir| {
        let path = dir.join("rpc.token");
        let a = write_token_file(&path).unwrap();
        let b = read_token_file(&path).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.token.len(), 64);
        assert!(a
            .token
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert!(write_token_file(&path).is_err());
        assert_eq!(read_token_file(&path).unwrap(), a);
    });
    with_dir(|dir| {
        let mut seen = std::collections::HashSet::new();
        for i in 0..32 {
            let a = write_token_file(&dir.join(format!("rpc.token-{i}"))).unwrap();
            assert_eq!(a.token.len(), 64);
            assert!(seen.insert(a.token.clone()));
        }
    });

    // resolve_rpc_auth: reuse existing, mint over zero-length, refuse blank, drop staged crash file.
    with_dir(|dir| {
        let path = dir.join("rpc.token");
        fs::write(&path, "fixed-token\n").unwrap();
        chmod_owner_only(&path);
        let (a, p) = resolve_rpc_auth(dir, None).unwrap();
        assert_eq!(a.token, "fixed-token");
        assert_eq!(p, path);
    });
    with_dir(|dir| {
        let path = dir.join("rpc.token");
        fs::write(&path, "  \n").unwrap();
        chmod_owner_only(&path);
        let err = read_token_file(&path).unwrap_err();
        assert!(err.contains("empty"), "{err}");
        let err = resolve_rpc_auth(dir, None).unwrap_err();
        assert!(err.contains("empty"), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "  \n");
    });
    with_dir(|dir| {
        let path = dir.join("rpc.token");
        fs::write(&path, "").unwrap();
        let (a, p) = resolve_rpc_auth(dir, None).unwrap();
        assert_eq!(p, path);
        assert_eq!(a.token.len(), 64);
        assert_eq!(read_token_file(&path).unwrap(), a);
        let (again, _) = resolve_rpc_auth(dir, None).unwrap();
        assert_eq!(again, a);
    });
    with_dir(|dir| {
        let staged = dir.join("rpc.token.tmp");
        fs::write(&staged, "partial").unwrap();
        let (a, p) = resolve_rpc_auth(dir, None).unwrap();
        assert_eq!(read_token_file(&p).unwrap(), a);
        assert!(!staged.exists());
    });

    // Cookie file requires one nonempty credential line with no line ending.
    with_dir(|dir| {
        let path = dir.join(".cookie");
        fs::write(&path, "mempool:secret").unwrap();
        chmod_owner_only(&path);
        let cookie = read_cookie_file(&path, RpcCookiePerms::Owner).unwrap();
        assert!(cookie.matches_credentials("mempool:secret"));
        assert!(!cookie.matches_credentials("mempool:wrong"));
        for contents in [
            "",
            "\n",
            "mempool",
            ":secret",
            "mempool:",
            "mempool:secret\nnext",
        ] {
            fs::write(&path, contents).unwrap();
            assert!(
                read_cookie_file(&path, RpcCookiePerms::Owner).is_err(),
                "{contents:?}"
            );
        }
        for contents in ["mempool:secret\n", "mempool:secret\r\n", "mempool:secret\r"] {
            fs::write(&path, contents).unwrap();
            let err = read_cookie_file(&path, RpcCookiePerms::Owner)
                .err()
                .expect("line ending rejected");
            assert!(err.contains("line ending"), "{contents:?}: {err}");
        }
    });
}

#[cfg(unix)]
#[test]
fn auth_unix_token_and_cookie_permissions() {
    use std::os::unix::fs::PermissionsExt;

    // Newly written token file is owner-only (0600).
    with_dir(|dir| {
        let path = dir.join("rpc.token");
        let _ = write_token_file(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "token file mode {mode:o}");
    });

    // Token file refuses group/world permission bits.
    with_dir(|dir| {
        let path = dir.join("rpc.token");
        fs::write(&path, "pass").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_token_file(&path).unwrap_err();
        assert!(err.contains("0600"), "{err}");
        assert!(err.contains("Delete the file"), "{err}");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_token_file(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_token_file(&path).unwrap().token, "pass");
    });

    // Cookie mode must match declared RpcCookiePerms.
    with_dir(|dir| {
        let path = dir.join(".cookie");
        fs::write(&path, "mempool:secret").unwrap();
        let chmod = |mode: u32| {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        };
        chmod(0o644);
        let err = read_cookie_file(&path, RpcCookiePerms::Owner)
            .err()
            .expect("0644 is wider than owner");
        assert!(err.contains("644"), "{err}");
        assert!(err.contains("--rpc-cookie-perms owner"), "{err}");
        chmod(0o600);
        assert!(read_cookie_file(&path, RpcCookiePerms::Owner).is_ok());
        chmod(0o640);
        assert!(read_cookie_file(&path, RpcCookiePerms::Group).is_ok());
        let err = read_cookie_file(&path, RpcCookiePerms::Owner)
            .err()
            .expect("0640 is wider than owner");
        assert!(err.contains("--rpc-cookie-perms owner"), "{err}");
        chmod(0o644);
        let err = read_cookie_file(&path, RpcCookiePerms::Group)
            .err()
            .expect("0644 is wider than group");
        assert!(err.contains("--rpc-cookie-perms group"), "{err}");
        chmod(0o660);
        let err = read_cookie_file(&path, RpcCookiePerms::Group)
            .err()
            .expect("0660 is group-writable");
        assert!(err.contains("--rpc-cookie-perms group"), "{err}");
        chmod(0o666);
        let err = read_cookie_file(&path, RpcCookiePerms::All)
            .err()
            .expect("0666 is wider than world-read");
        assert!(err.contains("--rpc-cookie-perms all"), "{err}");
        chmod(0o644);
        assert!(read_cookie_file(&path, RpcCookiePerms::All).is_ok());
        assert_eq!(
            RpcCookiePerms::parse("owner").unwrap(),
            RpcCookiePerms::Owner
        );
        assert_eq!(
            RpcCookiePerms::parse("group").unwrap(),
            RpcCookiePerms::Group
        );
        assert_eq!(RpcCookiePerms::parse("all").unwrap(), RpcCookiePerms::All);
        assert!(RpcCookiePerms::parse("0640").is_err());
    });
}
