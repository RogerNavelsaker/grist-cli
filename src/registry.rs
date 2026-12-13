use serde::Deserialize;

pub const SPEC_REVISION: &str = "37cec9a3d1b0e0cc6af78e068663234eb4f6a1e7";
const RAW: &str = include_str!("../registry/operations.json");

#[derive(Debug, Deserialize)]
pub struct Registry {
    pub spec_revision: String,
    pub operations: Vec<Operation>,
}

#[derive(Debug, Deserialize, serde::Serialize)]
pub struct Operation {
    pub id: String,
    pub method: String,
    pub path: String,
    pub tag: String,
    pub summary: String,
    pub deprecated: bool,
    pub path_params: Vec<String>,
    pub query_params: Vec<String>,
    pub has_request_body: bool,
    pub request_body_required: bool,
    pub request_content_types: Vec<String>,
    pub required_query_params: Vec<String>,
    pub header_params: Vec<String>,
}

pub fn load() -> Registry {
    serde_json::from_str(RAW).expect("embedded registry/operations.json is invalid")
}

pub fn find<'a>(reg: &'a Registry, id: &str) -> Option<&'a Operation> {
    reg.operations.iter().find(|o| o.id == id)
}
