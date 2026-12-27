use std::{fs, process::Command};

#[test]
#[cfg(any(windows, target_os = "linux"))]
fn resource_csv_tracks_completed_work_and_preserves_existing_files() {
    let path = std::env::temp_dir().join(format!("axp-resources-{}.csv", std::process::id()));
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_axp-lab"))
            .args(["soak", "7", "2", "--csv"])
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
        "elapsed_ms,cpu_pct,rss_kib,threads,completed,failed,probes,payload_bytes,growth_warning,phase,fds,handles"
    );
    let rows: Vec<_> = lines
        .map(|line| line.split(',').collect::<Vec<_>>())
        .collect();
    assert!(rows.len() >= 3);
    assert_eq!(rows[0][1], "");
    assert_eq!(rows[0][9], "baseline");
    let (count, other, label) = if cfg!(windows) {
        (11, 10, "handles=")
    } else {
        (10, 11, "fds=")
    };
    for row in &rows {
        assert_eq!(row.len(), 12);
        assert!(row[count].parse::<usize>().unwrap() > 0);
        assert!(row[other].is_empty());
    }
    for row in &rows[1..] {
        assert!(row[1].parse::<f64>().unwrap() >= 0.0);
        assert!(row[2].parse::<usize>().unwrap() > 0);
        assert!(row[3].parse::<usize>().unwrap() > 0);
    }
    let last = rows.last().unwrap();
    assert_eq!(last[9], "idle");
    assert_eq!(rows.iter().filter(|row| row[9] == "warm").count(), 1);
    assert!(last[count].parse::<usize>().unwrap() <= rows[0][count].parse::<usize>().unwrap());
    let completed = last[4].parse::<usize>().unwrap();
    assert!(completed > 0);
    assert_eq!(last[5], "0");
    assert_eq!(last[6].parse::<usize>().unwrap(), 32 * completed);
    assert_eq!(last[7].parse::<usize>().unwrap(), 38400 * completed);
    let out = String::from_utf8(result.stdout).unwrap();
    assert!(out.contains(&format!("completed={completed} failed=0")));
    assert!(out.contains("RESOURCES peak_cpu_pct="));
    for phase in ["baseline", "warm", "idle"] {
        assert!(
            out.lines().any(|line| {
                line.starts_with(&format!("SOAK_CHECKPOINT phase={phase} ")) && line.contains(label)
            }),
            "{out}"
        );
    }
}
