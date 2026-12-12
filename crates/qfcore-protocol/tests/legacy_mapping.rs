//! P1-17: docs/LEGACY-MAPPING.md references must resolve — every
//! `impl:<path>` exists in the repo and every `test:<fn>` appears in
//! crates/ sources. Keeps the legacy mapping from rotting silently.

use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    // crates/qfcore-protocol/tests -> repo root
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("repo root")
        .to_path_buf()
}

fn collect_rs(dir: &Path, out: &mut String) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            if let Ok(text) = std::fs::read_to_string(&path) {
                out.push_str(&text);
                out.push('\n');
            }
        }
    }
}

#[test]
fn legacy_mapping_references_resolve() {
    let root = workspace_root();
    let doc = std::fs::read_to_string(root.join("docs/LEGACY-MAPPING.md"))
        .expect("docs/LEGACY-MAPPING.md must exist");
    let mut sources = String::new();
    collect_rs(&root.join("crates"), &mut sources);

    let mut impl_count = 0;
    let mut test_count = 0;
    for token in doc.split('`') {
        if let Some(path) = token.strip_prefix("impl:") {
            impl_count += 1;
            assert!(
                root.join(path).exists(),
                "LEGACY-MAPPING impl path missing: {path}"
            );
        } else if let Some(name) = token.strip_prefix("test:") {
            test_count += 1;
            assert!(
                sources.contains(&format!("fn {name}(")),
                "LEGACY-MAPPING test fn missing: {name}"
            );
        }
    }
    assert!(impl_count >= 20, "mapping too thin: {impl_count} impl refs");
    assert!(test_count >= 20, "mapping too thin: {test_count} test refs");
}
