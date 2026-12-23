use std::{fs, process::Command};

#[test]
#[cfg(any(windows, target_os = "linux"))]
fn resource_csv_tracks_completed_work_and_preserves_existing_files() {
    let path = std::env::temp_dir().join(format!("axp-resources-{}.csv", std::process::id()));
    let seconds = if cfg!(target_os = "linux") { "7" } else { "2" };
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_axp-lab"))
            .args(["soak", seconds, "2", "--csv"])
            .arg(&path)
            .output()
            .unwrap()
    };
    let result = run();
    assert!(result.status.success(), "{result:?}");
    let data = fs::read_to_string(&path).unwrap();
    assert!(!run().status.success());
    assert_eq!(fs::read_to_string(&path).unwrap(), data);
    fs::remove_file(path).unwrap();
    let mut lines = data.lines();
    assert_eq!(
        lines.next().unwrap(),
        "elapsed_ms,cpu_pct,rss_kib,threads,completed,failed,probes,payload_bytes,growth_warning"
    );
    let rows: Vec<_> = lines
        .map(|line| line.split(',').collect::<Vec<_>>())
        .collect();
    assert!(rows.len() >= 3);
    assert_eq!(rows[0][1], "");
    for row in &rows[1..] {
        assert_eq!(row.len(), 9);
        assert!(row[1].parse::<f64>().unwrap() >= 0.0);
        assert!(row[2].parse::<usize>().unwrap() > 0);
        assert!(row[3].parse::<usize>().unwrap() > 0);
    }
    let last = rows.last().unwrap();
    let completed = last[4].parse::<usize>().unwrap();
    assert!(completed > 0);
    assert_eq!(last[5], "0");
    assert_eq!(last[6].parse::<usize>().unwrap(), 32 * completed);
    assert_eq!(last[7].parse::<usize>().unwrap(), 38400 * completed);
    let out = String::from_utf8(result.stdout).unwrap();
    assert!(out.contains(&format!("completed={completed} failed=0")));
    assert!(out.contains("RESOURCES peak_cpu_pct="));
    #[cfg(target_os = "linux")]
    for phase in ["baseline", "warm", "idle"] {
        assert!(
            out.lines().any(|line| {
                line.starts_with(&format!("SOAK_CHECKPOINT phase={phase} "))
                    && line.contains(" fds=")
            }),
            "{out}"
        );
    }
}
