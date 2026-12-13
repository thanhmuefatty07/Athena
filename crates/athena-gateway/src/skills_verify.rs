#![forbid(unsafe_code)]

use crate::error::{GatewayError, GatewayResult};
use crate::http::GatewayHttpState;
use athena_legal::crypto::{constant_time_eq, hex_encode, sha256};
use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

const FORBIDDEN_HOOK_EXTENSIONS: &[&str] = &[
    "sh", "bash", "zsh", "ps1", "psm1", "py", "js", "cjs", "mjs", "ts", "bat", "cmd", "exe",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSkillIndexEntry {
    pub name: String,
    pub version: String,
    pub description: String,
    #[serde(default)]
    pub triggers: Vec<String>,
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSkillsIndex {
    #[serde(alias = "schema_version")]
    pub version: String,
    pub skills: Vec<AgentSkillIndexEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillDigestCheck {
    pub path: String,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillVerificationReport {
    pub verified: bool,
    pub hook_free: bool,
    pub skills_count: usize,
    pub digests_checked: usize,
    pub index: AgentSkillsIndex,
    pub checked_files: Vec<SkillDigestCheck>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillsVerifyRequest {
    #[serde(default)]
    pub root: Option<String>,
}

fn validate_safe_rel_path(rel: &str) -> GatewayResult<PathBuf> {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') {
        return Err(GatewayError::Forbidden(format!(
            "SKILL_PATH_UNSAFE: invalid relative path `{rel}`"
        )));
    }
    let p = Path::new(rel);
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(GatewayError::Forbidden(format!(
                    "SKILL_PATH_UNSAFE: disallowed path component in `{rel}`"
                )));
            }
        }
    }
    Ok(p.to_path_buf())
}

fn scan_for_hooks(dir: &Path, root: &Path) -> GatewayResult<()> {
    let entries = fs::read_dir(dir).map_err(|e| {
        GatewayError::Forbidden(format!("SKILL_DIR_UNREADABLE: {}: {e}", dir.display()))
    })?;
    for entry in entries {
        let entry =
            entry.map_err(|e| GatewayError::Forbidden(format!("SKILL_DIR_ENTRY_ERROR: {e}")))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            GatewayError::Forbidden(format!("SKILL_METADATA_ERROR: {}: {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(GatewayError::Forbidden(format!(
                "SKILL_SYMLINK_FORBIDDEN: symlinks disallowed in skills tree (`{}`)",
                path.strip_prefix(root).unwrap_or(&path).display()
            )));
        }
        let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if meta.is_dir() {
            if name_lower == "hooks" || name_lower == ".git" {
                return Err(GatewayError::Forbidden(format!(
                    "SKILL_HOOK_FORBIDDEN: disallowed directory `{name_lower}`"
                )));
            }
            scan_for_hooks(&path, root)?;
        } else {
            if name_lower == "postinstall"
                || name_lower == "preinstall"
                || name_lower == "pre-commit"
            {
                return Err(GatewayError::Forbidden(format!(
                    "SKILL_HOOK_FORBIDDEN: disallowed hook file `{name_lower}`"
                )));
            }
            if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
                let ext_lower = ext.to_ascii_lowercase();
                if FORBIDDEN_HOOK_EXTENSIONS.contains(&ext_lower.as_str()) {
                    return Err(GatewayError::Forbidden(format!(
                        "SKILL_HOOK_FORBIDDEN: disallowed executable extension `.{ext_lower}` in `{name_lower}`"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Locates the repository root containing `skills/digests.sha256`.
#[must_use]
pub fn discover_skills_root() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(env_root) = std::env::var("ATHENA_SKILLS_ROOT") {
        let trimmed = env_root.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.clone());
        if let Some(p) = cwd.parent() {
            candidates.push(p.to_path_buf());
        }
    }
    let manifest_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    candidates.push(manifest_root);

    candidates.into_iter().find(|cand| {
        cand.join("skills/digests.sha256").is_file()
            && cand.join(".well-known/agent-skills/index.json").is_file()
    })
}

/// Strictly verifies `.well-known/agent-skills/index.json`, `skills/digests.sha256`,
/// SHA-256 digests of every listed file, and absence of any hooks/scripts.
pub fn verify_skills_tree(repo_root: &Path) -> GatewayResult<SkillVerificationReport> {
    let canonical_root = fs::canonicalize(repo_root).map_err(|e| {
        GatewayError::NotFound(format!(
            "skills root `{}` not found: {e}",
            repo_root.display()
        ))
    })?;
    let skills_dir = canonical_root.join("skills");
    if !skills_dir.is_dir() {
        return Err(GatewayError::NotFound(format!(
            "skills directory missing under `{}`",
            canonical_root.display()
        )));
    }
    scan_for_hooks(&skills_dir, &canonical_root)?;

    let digests_path = skills_dir.join("digests.sha256");
    let digests_raw = fs::read_to_string(&digests_path).map_err(|e| {
        GatewayError::Forbidden(format!(
            "SKILL_DIGESTS_MISSING: {}: {e}",
            digests_path.display()
        ))
    })?;

    let mut digest_map: BTreeMap<String, String> = BTreeMap::new();
    let mut checked_files = Vec::new();
    for (idx, line) in digests_raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((hex_digest, rest)) = trimmed.split_once(char::is_whitespace) else {
            return Err(GatewayError::Forbidden(format!(
                "SKILL_DIGEST_SYNTAX: malformed line {} in digests.sha256",
                idx + 1
            )));
        };
        let expected_hex = hex_digest.trim().to_ascii_lowercase();
        if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GatewayError::Forbidden(format!(
                "SKILL_DIGEST_SYNTAX: invalid sha256 hex on line {}",
                idx + 1
            )));
        }
        let rel = rest.trim_start().trim_start_matches('*');
        let safe_rel = validate_safe_rel_path(rel)?;
        let full_path = canonical_root.join(&safe_rel);
        let canonical_file = fs::canonicalize(&full_path)
            .map_err(|e| GatewayError::Forbidden(format!("SKILL_FILE_MISSING: `{rel}`: {e}")))?;
        if !canonical_file.starts_with(&canonical_root) {
            return Err(GatewayError::Forbidden(format!(
                "SKILL_PATH_ESCAPE: `{rel}` escapes root"
            )));
        }
        let bytes = fs::read(&canonical_file)
            .map_err(|e| GatewayError::Forbidden(format!("SKILL_FILE_UNREADABLE: `{rel}`: {e}")))?;
        let actual_hex = hex_encode(&sha256(&bytes));
        if !constant_time_eq(actual_hex.as_bytes(), expected_hex.as_bytes()) {
            return Err(GatewayError::Forbidden(format!(
                "SKILL_DIGEST_MISMATCH: `{rel}` expected {expected_hex}, got {actual_hex}"
            )));
        }
        digest_map.insert(rel.replace('\\', "/"), actual_hex.clone());
        checked_files.push(SkillDigestCheck {
            path: rel.replace('\\', "/"),
            sha256: actual_hex,
            bytes: bytes.len(),
        });
    }

    if checked_files.is_empty() {
        return Err(GatewayError::Forbidden(
            "SKILL_DIGESTS_EMPTY: skills/digests.sha256 verified 0 files".to_owned(),
        ));
    }

    let index_rel = ".well-known/agent-skills/index.json";
    if !digest_map.contains_key(index_rel) {
        return Err(GatewayError::Forbidden(format!(
            "SKILL_INDEX_UNPINNED: `{index_rel}` is missing from skills/digests.sha256"
        )));
    }
    let index_raw = fs::read_to_string(canonical_root.join(index_rel))
        .map_err(|e| GatewayError::Forbidden(format!("SKILL_INDEX_MISSING: {e}")))?;
    let index: AgentSkillsIndex = serde_json::from_str(&index_raw)
        .map_err(|e| GatewayError::Forbidden(format!("SKILL_INDEX_INVALID_JSON: {e}")))?;

    if index.skills.is_empty() {
        return Err(GatewayError::Forbidden(
            "SKILL_INDEX_EMPTY: no skills declared in index.json".to_owned(),
        ));
    }

    for entry in &index.skills {
        let norm_path = entry.path.replace('\\', "/");
        let safe_rel = validate_safe_rel_path(&norm_path)?;
        let expected = entry.sha256.trim().to_ascii_lowercase();
        let pinned_digest = digest_map.get(&norm_path).ok_or_else(|| {
            GatewayError::Forbidden(format!(
                "SKILL_UNPINNED: `{norm_path}` listed in index.json is missing from digests.sha256"
            ))
        })?;
        if !constant_time_eq(pinned_digest.as_bytes(), expected.as_bytes()) {
            return Err(GatewayError::Forbidden(format!(
                "SKILL_DIGEST_MISMATCH: index.json sha256 for `{norm_path}` does not match file digest"
            )));
        }
        let disk_bytes = fs::read(canonical_root.join(safe_rel)).map_err(|e| {
            GatewayError::Forbidden(format!("SKILL_FILE_UNREADABLE: `{norm_path}`: {e}"))
        })?;
        let actual_hex = hex_encode(&sha256(&disk_bytes));
        if !constant_time_eq(actual_hex.as_bytes(), expected.as_bytes()) {
            return Err(GatewayError::Forbidden(format!(
                "SKILL_DIGEST_MISMATCH: `{norm_path}` content modified"
            )));
        }
    }

    Ok(SkillVerificationReport {
        verified: true,
        hook_free: true,
        skills_count: index.skills.len(),
        digests_checked: checked_files.len(),
        index,
        checked_files,
    })
}

pub(crate) fn resolve_server_skills_root(state: &GatewayHttpState) -> GatewayResult<PathBuf> {
    state
        .skills_root
        .clone()
        .or_else(discover_skills_root)
        .ok_or_else(|| {
            GatewayError::NotFound("skills/digests.sha256 not found from workspace root".to_owned())
        })
}

pub async fn handle_skills_list(
    State(state): State<Arc<GatewayHttpState>>,
) -> GatewayResult<Json<SkillVerificationReport>> {
    let root = resolve_server_skills_root(&state)?;
    let report = tokio::task::spawn_blocking(move || verify_skills_tree(&root))
        .await
        .map_err(|e| GatewayError::Internal(format!("skills join error: {e}")))??;
    Ok(Json(report))
}

pub async fn handle_skills_verify(
    State(state): State<Arc<GatewayHttpState>>,
    Json(req): Json<SkillsVerifyRequest>,
) -> GatewayResult<Json<SkillVerificationReport>> {
    if req.root.is_some() {
        return Err(GatewayError::Forbidden(
            "SKILLS_ROOT_OVERRIDE_FORBIDDEN: HTTP clients cannot override server skills_root"
                .to_owned(),
        ));
    }
    let root = resolve_server_skills_root(&state)?;
    let report = tokio::task::spawn_blocking(move || verify_skills_tree(&root))
        .await
        .map_err(|e| GatewayError::Internal(format!("skills join error: {e}")))??;
    Ok(Json(report))
}
