#![forbid(unsafe_code)]

/// Launches the standalone Athena Studio Tauri v2 shell.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running Athena Studio shell");
}

#[cfg(test)]
mod tests {
    #[test]
    fn tauri_config_embeds_hardened_csp() {
        let conf: &str = include_str!("../tauri.conf.json");
        assert!(conf.contains("dev.athena.omega.studio"));
        assert!(conf.contains("object-src 'none'"));
        assert!(conf.contains("script-src 'self'"));
    }
}
