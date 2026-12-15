use std::collections::{BTreeSet, HashSet};

use grist_cli::registry;

const SPEC: &str = include_str!("../spec/grist.yml");
const METHODS: [&str; 8] = [
    "get", "put", "post", "patch", "delete", "head", "options", "trace",
];

fn spec_operations() -> BTreeSet<(String, String)> {
    let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(SPEC).unwrap();
    let mut set = BTreeSet::new();
    for (path, item) in doc["paths"].as_mapping().unwrap() {
        for m in METHODS {
            if item.get(m).is_some() {
                set.insert((m.to_uppercase(), path.as_str().unwrap().to_string()));
            }
        }
    }
    set
}

#[test]
fn each_spec_method_path_has_exactly_one_registry_entry() {
    let reg = registry::load();
    let mut seen = HashSet::new();
    for o in &reg.operations {
        assert!(
            seen.insert((o.method.clone(), o.path.clone())),
            "duplicate registry entry for {} {}",
            o.method,
            o.path
        );
    }
    let registered: BTreeSet<_> = seen.into_iter().collect();
    let spec = spec_operations();
    let missing: Vec<_> = spec.difference(&registered).collect();
    let extra: Vec<_> = registered.difference(&spec).collect();
    assert!(missing.is_empty(), "in spec, not in registry: {missing:?}");
    assert!(extra.is_empty(), "in registry, not in spec: {extra:?}");
    assert_eq!(reg.operations.len(), spec.len());
}

#[test]
fn ids_are_unique_and_registry_is_sorted() {
    let reg = registry::load();
    let ids: HashSet<_> = reg.operations.iter().map(|o| &o.id).collect();
    assert_eq!(ids.len(), reg.operations.len(), "duplicate ids");
    let keys: Vec<_> = reg
        .operations
        .iter()
        .map(|o| (&o.path, &o.method))
        .collect();
    assert!(
        keys.windows(2).all(|w| w[0] < w[1]),
        "registry not sorted by path, method"
    );
    assert_eq!(reg.spec_revision, registry::SPEC_REVISION);
}
