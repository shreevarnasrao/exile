//! Checks on the repository itself: the CI scripts (R48) and the documents (R51).

use std::path::PathBuf;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// R48: one CI script per system, each ending in one PASS or FAIL line with counts, and no
/// GitHub Actions workflow. The Windows script returns the laptop to a clean state.
#[test]
fn r48_ci_scripts() {
    let linux = read("scripts/ci-linux-inner.sh");
    assert!(
        linux.contains("PASS $tests_passed tests"),
        "Linux CI prints PASS <n> tests"
    );
    assert!(linux.contains("FAIL "), "Linux CI prints FAIL <step>");
    assert!(
        read("scripts/ci-linux.sh").contains("vm-run.sh"),
        "Linux CI runs on a test VM"
    );
    let windows = read("scripts/ci-windows.ps1");
    assert!(windows.contains("PASS $tests_passed tests"));
    assert!(windows.contains("FAIL $r"));
    assert!(windows.contains("[clean]"), "Windows CI cleans the laptop");
    assert!(
        !repo().join(".github/workflows").exists(),
        "no GitHub Actions: CI runs on the laptop and the test VMs only"
    );
}

/// R51: the documents exist, and the user guide covers lists, schedules, starting a block,
/// test mode and what cannot be undone.
#[test]
fn r51_docs_present() {
    for doc in [
        "docs/linux-port.md",
        "docs/PLAN.md",
        "docs/REDTEAM.md",
        "docs/UX-SCORES.md",
        "docs/USER-GUIDE.md",
    ] {
        assert!(repo().join(doc).is_file(), "{doc} is missing");
    }
    let guide = read("docs/USER-GUIDE.md");
    for topic in [
        "## Make a block",
        "### 1. Lists",
        "## Schedules",
        "Start block",
        "Test mode",
        "## What cannot be undone",
    ] {
        assert!(guide.contains(topic), "the user guide misses {topic}");
    }
}
