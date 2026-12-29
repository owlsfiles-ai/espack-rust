use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_espack-rust")
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("espack-rust-test-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn make_tree(root: &Path) {
    fs::create_dir_all(root.join("EFI/BOOT")).unwrap();
    fs::write(root.join("EFI/BOOT/BOOTX64.EFI"), vec![0x4Du8; 100_000]).unwrap();
    fs::create_dir_all(root.join("EFI/tools")).unwrap();
    fs::write(root.join("EFI/tools/a very long file name for lfn.txt"), b"hello lfn").unwrap();
    fs::create_dir_all(root.join("empty-dir")).unwrap();
    fs::write(root.join("zero.bin"), b"").unwrap();
    fs::write(root.join("README"), b"readme contents").unwrap();
}

#[test]
fn pack_verify_list_extract_roundtrip() {
    let d = tmpdir("roundtrip");
    let src = d.join("ESP");
    make_tree(&src);
    let img = d.join("esp.img");
    let o = run(&[
        "pack",
        "-r",
        src.to_str().unwrap(),
        "-o",
        img.to_str().unwrap(),
        "--deterministic",
        "--require-boot",
    ]);
    assert!(o.status.success(), "pack failed: {}", stderr(&o));
    assert!(img.exists());

    let o = run(&["verify", img.to_str().unwrap()]);
    assert!(o.status.success(), "verify failed: {}", stdout(&o));
    assert!(stdout(&o).contains("verify: OK"));
    assert!(stdout(&o).contains("fallback boot file: present"));

    let o = run(&["list", img.to_str().unwrap()]);
    assert!(o.status.success());
    let s = stdout(&o);
    assert!(s.contains("EFI/BOOT/BOOTX64.EFI"), "{s}");
    assert!(s.contains("a very long file name for lfn.txt"), "{s}");
    assert!(s.contains("empty-dir/"), "{s}");

    let dest = d.join("out");
    let o = run(&["extract", img.to_str().unwrap(), "--to", dest.to_str().unwrap()]);
    assert!(o.status.success(), "extract: {}", stderr(&o));
    assert_eq!(
        fs::read(dest.join("EFI/BOOT/BOOTX64.EFI")).unwrap(),
        vec![0x4Du8; 100_000]
    );
    assert_eq!(
        fs::read(dest.join("EFI/tools/a very long file name for lfn.txt")).unwrap(),
        b"hello lfn"
    );
    assert!(dest.join("empty-dir").is_dir());
    assert_eq!(fs::read(dest.join("zero.bin")).unwrap().len(), 0);
}

#[test]
fn deterministic_images_are_identical() {
    let d = tmpdir("deterministic");
    let src = d.join("ESP");
    make_tree(&src);
    let a = d.join("a.img");
    let b = d.join("b.img");
    for img in [&a, &b] {
        let o = run(&[
            "-r",
            src.to_str().unwrap(),
            "-o",
            img.to_str().unwrap(),
            "--deterministic",
        ]);
        assert!(o.status.success(), "{}", stderr(&o));
    }
    assert_eq!(fs::read(&a).unwrap(), fs::read(&b).unwrap());
}

#[test]
fn mbr_and_fat32_modes_verify() {
    let d = tmpdir("modes");
    let src = d.join("ESP");
    make_tree(&src);
    let mbr = d.join("mbr.img");
    let o = run(&[
        "pack", "-r", src.to_str().unwrap(), "-o", mbr.to_str().unwrap(), "-m",
        "--deterministic",
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = run(&["verify", mbr.to_str().unwrap()]);
    assert!(o.status.success(), "{}", stdout(&o));
    assert!(stdout(&o).contains("table: MBR"));

    let f32 = d.join("f32.img");
    let o = run(&[
        "pack", "-r", src.to_str().unwrap(), "-o", f32.to_str().unwrap(), "--fat", "32",
        "--deterministic",
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = run(&["verify", f32.to_str().unwrap()]);
    assert!(o.status.success(), "{}", stdout(&o));
    assert!(stdout(&o).contains("FAT32"));
}

#[test]
fn errors_are_hard_not_silent() {
    let d = tmpdir("errors");
    // Missing value must not crash (upstream dereferenced argv[++i]).
    let o = run(&["pack", "-r"]);
    assert_eq!(o.status.code(), Some(2));
    // Unknown flag.
    let o = run(&["pack", "--bogus"]);
    assert_eq!(o.status.code(), Some(2));
    // Case-insensitive collision.
    let src = d.join("ESP");
    fs::create_dir_all(src.join("EFI")).unwrap();
    fs::create_dir_all(src.join("efi")).unwrap();
    let img = d.join("x.img");
    let o = run(&["pack", "-r", src.to_str().unwrap(), "-o", img.to_str().unwrap()]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("collision"), "{}", stderr(&o));
    assert!(!img.exists(), "failed pack left an image behind");
    // Refuse overwrite without --force.
    let src2 = d.join("ESP2");
    make_tree(&src2);
    let o = run(&["pack", "-r", src2.to_str().unwrap(), "-o", img.to_str().unwrap()]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = run(&["pack", "-r", src2.to_str().unwrap(), "-o", img.to_str().unwrap()]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--force"));
    // Corrupted image fails verification.
    let mut bytes = fs::read(&img).unwrap();
    bytes[512 + 20] ^= 0xFF; // GPT header field -> CRC mismatch
    let bad = d.join("bad.img");
    fs::write(&bad, &bytes).unwrap();
    let o = run(&["verify", bad.to_str().unwrap()]);
    assert!(!o.status.success());
    assert!(stdout(&o).contains("problem:"), "{}", stdout(&o));
}

#[test]
fn fat12_and_crafted_corrupt_images() {
    let d = tmpdir("adv");
    let src = d.join("ESP");
    make_tree(&src);
    let img = d.join("f12.img");
    let o = run(&[
        "pack", "-r", src.to_str().unwrap(), "-o", img.to_str().unwrap(),
        "--fat", "12", "--size-mib", "4", "--deterministic",
    ]);
    assert!(o.status.success(), "fat12 pack: {}", stderr(&o));
    let o = run(&["verify", img.to_str().unwrap()]);
    assert!(o.status.success(), "fat12 verify: {}", stdout(&o));
    assert!(stdout(&o).contains("FAT12"));

    let orig = fs::read(&img).unwrap();
    // GPT entries LBA pointing outside the image.
    let mut bad = orig.clone();
    bad[512 + 72..512 + 80].copy_from_slice(&1_000_000_000_000u64.to_le_bytes());
    let p = d.join("bad1.img");
    fs::write(&p, &bad).unwrap();
    assert!(!run(&["verify", p.to_str().unwrap()]).status.success());
    // Absurd GPT entry count (must not try to allocate it).
    let mut bad = orig.clone();
    bad[512 + 80..512 + 84].copy_from_slice(&u32::MAX.to_le_bytes());
    let p = d.join("bad2.img");
    fs::write(&p, &bad).unwrap();
    assert!(!run(&["verify", p.to_str().unwrap()]).status.success());
    // Partition start outside the image.
    let mut bad = orig.clone();
    bad[1024 + 32..1024 + 40].copy_from_slice(&1_000_000_000_000u64.to_le_bytes());
    bad[1024 + 40..1024 + 48].copy_from_slice(&1_000_000_000_100u64.to_le_bytes());
    let p = d.join("bad3.img");
    fs::write(&p, &bad).unwrap();
    assert!(!run(&["verify", p.to_str().unwrap()]).status.success());
    // Truncated image.
    let p = d.join("trunc.img");
    fs::write(&p, &orig[..3000]).unwrap();
    assert!(!run(&["verify", p.to_str().unwrap()]).status.success());
    // Extra space cap.
    let o = run(&["pack", "-r", src.to_str().unwrap(), "-e", "999999999"]);
    assert_eq!(o.status.code(), Some(2));
}
