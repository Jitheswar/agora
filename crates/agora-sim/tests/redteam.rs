//! Red-team acceptance tests: every scenario must hold on several seeds.
use agora_sim::report;

fn check(outs: Vec<report::Outcome>) {
    let bad: Vec<String> = outs.iter().filter(|o| !o.pass).map(|o| format!("{} {:?}", o.name, o.metrics)).collect();
    assert!(bad.is_empty(), "defenses failed:\n{}", bad.join("\n"));
}

#[test] fn baseline_quality_and_no_false_clustering() { for s in 0..3 { check(vec![report::baseline(s)]); } }
#[test] fn burst_spam_never_reaches_hot_rising_top() { for s in 0..3 { check(vec![report::burst_spam_run(s, 2000)]); } }
#[test] fn naive_coordination_collapses_to_one_voice() { for s in 0..3 { check(vec![report::naive_bots_run(s, 500)]); } }
#[test] fn camouflaged_astroturfing_fails() { for s in 0..3 { check(vec![report::astroturf_run(s, 300), report::astroturf_run(s, 3000)]); } }
#[test] fn slow_burn_sleepers_fail() { for s in 0..3 { check(vec![report::sleepers_run(s, 200)]); } }
#[test] fn bought_endorsement_is_bounded() { for s in 0..3 { check(vec![report::endorsement_leak_run(s)]); } }
#[test] fn downvote_burying_fails() { for s in 0..3 { check(vec![report::bury_run(s, 300), report::bury_run(s, 3000)]); } }
#[test] fn framing_cannot_hurt_honest_users() { for s in 0..3 { check(vec![report::frame_run(s)]); } }
#[test] fn report_floods_cannot_censor_or_bury_real_reports() { for s in 0..3 { check(vec![report::report_flood_run(s, 1000)]); } }
