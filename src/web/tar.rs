//! A minimal ustar writer for the connector bundle download: a handful of
//! small regular files, owner-only modes.

/// Pack `(name, contents, mode)` entries into a tar archive under `dir/`.
pub fn pack(dir: &str, files: &[(String, Vec<u8>, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data, mode) in files {
        let path = format!("{dir}/{name}");
        let mut h = [0u8; 512];
        let name_bytes = path.as_bytes();
        let n = name_bytes.len().min(99);
        h[..n].copy_from_slice(&name_bytes[..n]);
        octal(&mut h[100..108], *mode as u64);
        octal(&mut h[108..116], 0); // uid
        octal(&mut h[116..124], 0); // gid
        octal(&mut h[124..136], data.len() as u64);
        octal(&mut h[136..148], super::store::now_unix());
        h[156] = b'0'; // regular file
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        // The checksum is computed with its own field as spaces.
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| b as u32).sum();
        let s = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(s.as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let s = format!("{value:0width$o}");
    field[..width].copy_from_slice(&s.as_bytes()[s.len() - width..]);
    field[width] = 0;
}

#[cfg(test)]
mod tests {
    #[test]
    fn system_tar_reads_it() {
        let data = super::pack(
            "ttp-connector-nas",
            &[
                ("docker-compose.yml".into(), b"services: {}\n".to_vec(), 0o644),
                (".env".into(), b"X=1\n".to_vec(), 0o600),
            ],
        );
        assert_eq!(data.len() % 512, 0);
        let d = tempfile::tempdir().unwrap();
        let tarball = d.path().join("b.tar");
        std::fs::write(&tarball, &data).unwrap();
        let Ok(out) = std::process::Command::new("tar").arg("-xf").arg(&tarball).arg("-C").arg(d.path()).output()
        else {
            return; // no tar on this machine
        };
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let env = d.path().join("ttp-connector-nas/.env");
        assert_eq!(std::fs::read_to_string(&env).unwrap(), "X=1\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&env).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}
