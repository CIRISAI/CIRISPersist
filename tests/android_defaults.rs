//! v62.12.0 -- the Android SQLite defaults, and that the env knobs still win on
//! that path. The platform is a parameter, so this runs on every host.
#![cfg(feature = "sqlite")]

use ciris_persist::store::sqlite_conn_model::{readers_from, resolve_tuning_for};

#[test]
fn the_env_override_wins_on_the_android_path() {
    // The env override wins ON the Android path, and so does a bad one (a
    // refusal, never the Android default).
    let t = resolve_tuning_for(Some("0"), None, None, true).unwrap();
    assert_eq!(t.mmap_bytes, 0);
    let t = resolve_tuning_for(Some("268435456"), None, Some(1 << 40), true).unwrap();
    assert_eq!(t.mmap_bytes, 256 << 20);
    assert!(resolve_tuning_for(Some("lots"), None, None, true).is_err());
    assert_eq!(
        resolve_tuning_for(None, None, None, true)
            .unwrap()
            .mmap_bytes,
        64 << 20
    );
    assert_eq!(readers_from(None, 8, true), 4);
    assert_eq!(
        readers_from(Some("7"), 8, true),
        7,
        "READERS env wins on Android"
    );
    assert_eq!(
        readers_from(Some("x"), 8, true),
        4,
        "an unparsable value is the default"
    );
    assert_eq!(readers_from(Some("1"), 8, false), 1);
    assert_eq!(
        resolve_tuning_for(None, None, None, true)
            .unwrap()
            .mmap_bytes,
        64 << 20,
        "no knob: the Android default"
    );
    assert_eq!(readers_from(None, 8, true), 4);
}
