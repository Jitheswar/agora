//! cargo run --release -p agora-sim -- [seeds]
fn main() {
    let seeds: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(5);
    let mut fails = 0;
    for seed in 0..seeds {
        println!("== seed {seed}");
        for o in agora_sim::report::all(seed) {
            let ms: Vec<String> = o.metrics.iter().map(|(k, v)| if v.fract() == 0.0 && v.is_finite() { format!("{k}={v}") } else { format!("{k}={v:.3}") }).collect();
            println!("  [{}] {:<28} {}", if o.pass { "PASS" } else { "FAIL" }, o.name, ms.join("  "));
            if !o.pass { fails += 1; }
        }
    }
    println!("{} failures", fails);
    if fails > 0 { std::process::exit(1); }
}
